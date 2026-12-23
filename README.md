# willitboot

**Reboot dile system uthbe to?** — *Will it boot?*

`willitboot` is a pre-reboot safety checker for Ubuntu / Debian / Kali.
Before you reboot a server, it checks the things that actually stop
machines from coming back — a stale UUID in `/etc/fstab`, a kernel
without an initrd, a full `/boot`, a broken `sshd_config`, SSH not
enabled at boot (the classic VPS lockout) — and gives a plain-language
verdict with a fix hint for every problem.

It is **strictly read-only**: it never modifies your system.
Python 3 standard library only, no dependencies.

## Install

```bash
sudo apt install ./willitboot_0.2.0_all.deb
```

Or from source:

```bash
sudo make install        # installs /usr/bin/willitboot + man page
make test                # run the unit tests
make deb                 # build dist/willitboot_0.2.0_all.deb
```

## Usage

```bash
sudo willitboot                  # full check
willitboot --quiet               # warnings/critical only (cron-friendly)
willitboot --json                # machine-readable output
willitboot --only fstab,ssh      # subset of checks
willitboot --root /mnt           # check a disk mounted from a rescue system
willitboot --quiet && systemctl reboot   # gate a scripted reboot
```

### Exit codes

| Code | Verdict | Meaning |
|------|---------|---------|
| 0 | SAFE TO REBOOT | No warnings or criticals |
| 1 | RISKY | Warnings found; will probably boot |
| 2 | DO NOT REBOOT | Critical problems; may not come back |

### Example: a machine that would NOT come back

Real output against a demo rootfs with a dead data disk, a kernel
missing its initrd, and SSH lockout risk:

```
willitboot 0.2.0 — pre-reboot safety check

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
✓ [disk] / 0% used (508 MB free)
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
– [packages] Package state
    dpkg not available / fixture root.

Verdict: DO NOT REBOOT  (4 critical, 1 warning(s))
Fix the ✗ items before rebooting — this machine may not come back.
```

### Example: healthy run

Real output in a container VM (boot checks skip gracefully — the host
boots this system):

```
willitboot 0.2.0 — pre-reboot safety check

– [fstab] fstab
    Empty /etc/fstab (container or GPT auto-discovery).
– [crypttab] crypttab
    No /etc/crypttab (no LUKS volumes configured).
– [boot] Bootloader/kernel
    No kernels in /boot and no grub.cfg/EFI — likely a container; host boots this system.
– [efi] EFI / Secure Boot
    No /sys/firmware/efi — legacy BIOS boot (or container); nothing to verify.
✓ [disk] / 0% used (7619 MB free)
– [storage] LVM/ZFS/mdadm health
    No pvs/zpool tools and no mdadm arrays found.
✓ [systemd] systemd units look sane
– [services] Service config tests
    No sshd/nginx/apache/bind/postfix config found.
– [ssh] SSH access
    No sshd_config — SSH server not installed.
✓ [network] Network config basics OK
✓ [certs] 1 TLS certificate(s) valid 30+ days (soonest: ACCVRAIZ1 in 1468d)
✓ [packages] dpkg database clean

Verdict: SAFE TO REBOOT  (0 critical, 0 warning(s))
```

## What it checks

| Check | What can go wrong at reboot |
|-------|------------------------------|
| `fstab` | Missing UUID/LABEL devices, duplicate mountpoints, non-root mounts without `nofail` (90s wait → emergency mode), missing root entry |
| `crypttab` | LUKS entries pointing at devices that no longer exist |
| `boot` | Kernel without initrd, grub.cfg referencing deleted kernels, no grub.cfg, newer kernel pending |
| `efi` | Empty/missing EFI BootOrder, BootOrder entries that no longer exist, current entry not in BootOrder, Secure Boot state (legacy BIOS skips cleanly) |
| `disk` | `/`, `/boot`, `/var` space and inode exhaustion |
| `storage` | LVM missing PVs / partial VGs and LVs, ZFS pools DEGRADED/FAULTED/UNAVAIL or with data errors, degraded mdadm RAID |
| `systemd` | Failed units, enabled units whose ExecStart binary is gone, wrong default target, `systemd-analyze verify` errors |
| `services` | `sshd -t`, `nginx -t`, `apache2ctl configtest`, `named-checkconf`, `postfix check` — only if installed |
| `ssh` | sshd not enabled at boot, password auth off with no `authorized_keys` (lockout), PermitRootLogin summary |
| `network` | Tabs in netplan YAML, duplicate netplan keys, unknown netplan renderer, malformed interfaces lines, hostname missing from /etc/hosts, dangling resolv.conf |
| `certs` | TLS certificates in `/etc/letsencrypt/live`, `/etc/nginx/ssl`, `/etc/ssl/certs` expiring in <30 days (critical if expired/<7 days) |
| `packages` | `/var/run/reboot-required`, `dpkg --audit` problems |

Checks that cannot run (missing tool, container, no root) report
`SKIP` with a reason instead of guessing.

## Run it on a schedule

Catch problems *before* reboot day — a daily systemd timer:

```ini
# /etc/systemd/system/willitboot.service
[Unit]
Description=Pre-reboot safety check
[Service]
Type=oneshot
ExecStart=/usr/bin/willitboot --quiet
```

```ini
# /etc/systemd/system/willitboot.timer
[Unit]
Description=Daily willitboot check
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now willitboot.timer
```

Or cron: `0 8 * * * root /usr/bin/willitboot --quiet || echo "willitboot found problems" | mail -s willitboot admin@example.com`

## Safety

- Read-only: no file writes, no service restarts, no package changes.
- Service config tests use each daemon's own test mode (`sshd -t`, `nginx -t`, ...).
- Every external command runs with a timeout.
- `--root` mode never runs host commands against the fixture rootfs.

## Limitations

- EFI check reads efivars directly; it does not verify firmware settings,
  systemd-boot loader entries, or that the ESP filesystem is intact.
- Netplan check is structural (tabs/duplicate keys/renderer), not a full
  YAML parse or `netplan generate`.
- LVM/ZFS checks parse `pvs`/`vgs`/`lvs`/`zpool status` output; thin-pool
  usage and snapshot space are not covered yet.
- Certificate scan covers the common directories and the first cert in
  each PEM file; CA-bundle symlinks in `/etc/ssl/certs` are skipped
  (managed by ca-certificates).
- A SAFE verdict is not a guarantee — hardware can still fail. Keep backups.

## Roadmap

- systemd-boot loader entry verification, ESP free-space check
- DKMS module rebuild prediction for the pending kernel
- LVM thin-pool usage, ZFS snapshot space
- Sister tool: **apt-try** — trial-install packages that auto-remove if unused

## Author

Shuvo Halder — system engineer running Linux, Kubernetes and ISP
infrastructure in Dhaka, Bangladesh.

## License

MIT — see [LICENSE](LICENSE).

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
sudo apt install ./willitboot_0.1.0_all.deb
```

Or from source:

```bash
sudo make install        # installs /usr/bin/willitboot + man page
make test                # run the unit tests
make deb                 # build dist/willitboot_0.1.0_all.deb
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
willitboot 0.1.0 — pre-reboot safety check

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
✓ [disk] / 2% used (499 MB free)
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
– [packages] Package state
    dpkg not available / fixture root.

Verdict: DO NOT REBOOT  (4 critical, 1 warning(s))
Fix the ✗ items before rebooting — this machine may not come back.
```

### Example: healthy run

Real output in a container VM (boot checks skip gracefully — the host
boots this system):

```
willitboot 0.1.0 — pre-reboot safety check

– [fstab] fstab
    Empty /etc/fstab (container or GPT auto-discovery).
– [crypttab] crypttab
    No /etc/crypttab (no LUKS volumes configured).
– [boot] Bootloader/kernel
    No kernels in /boot and no grub.cfg/EFI — likely a container; host boots this system.
✓ [disk] / 0% used (7602 MB free)
✓ [systemd] systemd units look sane
– [services] Service config tests
    No sshd/nginx/apache/bind/postfix config found.
– [ssh] SSH access
    No sshd_config — SSH server not installed.
✓ [network] Network config basics OK
✓ [packages] dpkg database clean

Verdict: SAFE TO REBOOT  (0 critical, 0 warning(s))
```

## What it checks

| Check | What can go wrong at reboot |
|-------|------------------------------|
| `fstab` | Missing UUID/LABEL devices, duplicate mountpoints, non-root mounts without `nofail` (90s wait → emergency mode), missing root entry |
| `crypttab` | LUKS entries pointing at devices that no longer exist |
| `boot` | Kernel without initrd, grub.cfg referencing deleted kernels, no grub.cfg, newer kernel pending |
| `disk` | `/`, `/boot`, `/var` space and inode exhaustion |
| `systemd` | Failed units, enabled units whose ExecStart binary is gone, wrong default target, `systemd-analyze verify` errors |
| `services` | `sshd -t`, `nginx -t`, `apache2ctl configtest`, `named-checkconf`, `postfix check` — only if installed |
| `ssh` | sshd not enabled at boot, password auth off with no `authorized_keys` (lockout), PermitRootLogin summary |
| `network` | Tabs in netplan YAML, malformed interfaces lines, hostname missing from /etc/hosts, dangling resolv.conf |
| `packages` | `/var/run/reboot-required`, `dpkg --audit` problems, degraded mdadm RAID |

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

- Does not verify EFI boot entries (`efibootmgr`), Secure Boot state, or firmware.
- Netplan check is structural (tabs/keys), not a full YAML parse or `netplan generate`.
- LVM thin-pool / ZFS pool health not covered yet.
- A SAFE verdict is not a guarantee — hardware can still fail. Keep backups.

## Roadmap

- EFI/systemd-boot entry verification
- Certificate expiry scan for local services
- LVM/ZFS health, DKMS module rebuild prediction
- Sister tool: **apt-try** — trial-install packages that auto-remove if unused

## Author

Shuvo Halder — system engineer running Linux, Kubernetes and ISP
infrastructure in Dhaka, Bangladesh.

## License

MIT — see [LICENSE](LICENSE).

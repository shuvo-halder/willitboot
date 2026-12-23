#!/usr/bin/env python3
"""willitboot - pre-reboot safety checker for Ubuntu/Debian/Kali.

Answers one question before you reboot a server: will it come back up?
Read-only: never modifies the system. Python 3 stdlib only.
"""
import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

__version__ = "0.1.0"

SEVERITIES = ("ok", "info", "skip", "warn", "critical")


@dataclass
class Finding:
    check: str
    severity: str  # ok | info | skip | warn | critical
    title: str
    detail: str = ""
    fix: str = ""


@dataclass
class Context:
    root: Path = field(default_factory=lambda: Path("/"))
    runner: object = None          # callable(argv, timeout) -> (rc, stdout, stderr)
    disk_usage: object = None      # callable(path) -> (total, used, free)
    statvfs: object = None         # callable(path) -> object with f_files/f_favail

    @property
    def is_host(self):
        return str(self.root) == "/"

    def p(self, *parts):
        """Path under root, parts given without leading slash."""
        return self.root.joinpath(*parts)

    def read(self, *parts):
        try:
            return self.p(*parts).read_text(errors="replace")
        except OSError:
            return None

    def exists(self, *parts):
        return self.p(*parts).exists() or self.p(*parts).is_symlink()

    def run(self, argv, timeout=10):
        if self.runner is not None:
            return self.runner(argv, timeout)
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return r.returncode, r.stdout, r.stderr
        except (OSError, subprocess.TimeoutExpired) as e:
            return 127, "", str(e)

    def which(self, name):
        return shutil.which(name) if self.is_host else None

    def usage(self, path):
        if self.disk_usage is not None:
            return self.disk_usage(path)
        u = shutil.disk_usage(path)
        return u.total, u.used, u.free

    def vfs(self, path):
        if self.statvfs is not None:
            return self.statvfs(path)
        return os.statvfs(path)


def skip(check, title, reason):
    return Finding(check, "skip", title, reason)


# ---------------------------------------------------------------- fstab
def parse_fstab(text):
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            entries.append({"raw": line, "bad": True})
            continue
        entries.append({
            "spec": parts[0], "mount": parts[1], "fstype": parts[2],
            "options": parts[3].split(",") if len(parts) > 3 else [],
            "bad": False,
        })
    return entries


def device_exists(ctx, spec):
    """True/False if we can tell, None if unknown (network fs, tmpfs...)."""
    if spec.startswith(("UUID=", "LABEL=", "PARTUUID=", "PARTLABEL=")):
        kind, _, value = spec.partition("=")
        sub = {"UUID": "by-uuid", "LABEL": "by-label",
               "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel"}[kind]
        d = ctx.p("dev/disk", sub)
        if d.is_dir():
            return (d / value).exists() or (d / value).is_symlink()
        return None
    if spec.startswith("/dev/"):
        return ctx.exists(spec.lstrip("/"))
    return None  # tmpfs, proc, nfs host:path, etc.


def check_fstab(ctx):
    out = []
    text = ctx.read("etc/fstab")
    if text is None:
        return [Finding("fstab", "warn", "No /etc/fstab found",
                        "System may rely on systemd-gpt-auto-generator or a container rootfs.",
                        "On a normal install, create /etc/fstab with at least the root entry.")]
    entries = parse_fstab(text)
    mounts = {}
    has_root = False
    for e in entries:
        if e["bad"]:
            out.append(Finding("fstab", "warn", "Malformed fstab line", e["raw"],
                               "Fix or comment out this line in /etc/fstab."))
            continue
        if e["mount"] == "/":
            has_root = True
        if e["fstype"] != "swap":
            if e["mount"] in mounts:
                out.append(Finding("fstab", "warn",
                                   f"Duplicate mountpoint {e['mount']}",
                                   f"{mounts[e['mount']]} and {e['spec']} both mount here; last one wins.",
                                   "Remove the stale entry from /etc/fstab."))
            mounts[e["mount"]] = e["spec"]
        exists = device_exists(ctx, e["spec"])
        if exists is False:
            nofail = "nofail" in e["options"]
            if e["mount"] == "/":
                out.append(Finding("fstab", "critical",
                                   f"Root device {e['spec']} does not exist",
                                   "The kernel/initramfs will not find the root filesystem.",
                                   "Fix the UUID in /etc/fstab (see `blkid`) before rebooting."))
            elif e["fstype"] == "swap":
                out.append(Finding("fstab", "warn",
                                   f"Swap device {e['spec']} does not exist",
                                   "Boot continues, but swap will be missing.",
                                   "Fix the UUID or remove the swap line from /etc/fstab."))
            elif nofail:
                out.append(Finding("fstab", "warn",
                                   f"Device {e['spec']} for {e['mount']} missing (nofail set)",
                                   "Boot will continue without this mount.",
                                   "Reconnect the disk or remove the entry."))
            else:
                out.append(Finding("fstab", "critical",
                                   f"Device {e['spec']} for {e['mount']} missing, no 'nofail'",
                                   "systemd will wait ~90s then drop to emergency mode.",
                                   f"Add 'nofail' to the {e['mount']} entry or fix/remove it in /etc/fstab."))
    if entries and not has_root:
        out.append(Finding("fstab", "warn", "No root (/) entry in fstab",
                           "May be fine with GPT auto-discovery, unusual on Ubuntu/Debian.",
                           "Add the root filesystem entry (UUID from `blkid`)."))
    if not out:
        if entries:
            out.append(Finding("fstab", "ok", f"fstab OK ({len(entries)} entries)"))
        else:
            out.append(skip("fstab", "fstab", "Empty /etc/fstab (container or GPT auto-discovery)."))
    return out


def check_crypttab(ctx):
    text = ctx.read("etc/crypttab")
    if text is None or not text.strip():
        return [skip("crypttab", "crypttab", "No /etc/crypttab (no LUKS volumes configured).")]
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            exists = device_exists(ctx, parts[1])
            if exists is False:
                out.append(Finding("crypttab", "critical",
                                   f"LUKS device for '{parts[0]}' missing: {parts[1]}",
                                   "Boot will stop waiting for a passphrase/device that is not there.",
                                   "Fix the UUID in /etc/crypttab (see `blkid`) before rebooting."))
    if not out:
        out.append(Finding("crypttab", "ok", "crypttab devices present"))
    return out


# ---------------------------------------------------------------- boot / kernel
def check_boot(ctx):
    out = []
    boot = ctx.p("boot")
    if not boot.is_dir():
        return [skip("boot", "Bootloader/kernel", "No /boot directory (container?).")]
    kernels = sorted(p.name[len("vmlinuz-"):] for p in boot.glob("vmlinuz-*")
                     if not p.name.endswith(".old"))
    initrds = {p.name[len("initrd.img-"):] for p in boot.glob("initrd.img-*")}
    if not kernels:
        # Container / cloud images often boot from outside the rootfs.
        if ctx.is_host and not ctx.exists("boot/grub/grub.cfg") and not ctx.exists("sys/firmware/efi"):
            return [skip("boot", "Bootloader/kernel",
                         "No kernels in /boot and no grub.cfg/EFI — likely a container; host boots this system.")]
        out.append(Finding("boot", "critical", "No kernel image in /boot",
                           "Nothing for the bootloader to load.",
                           "Install a kernel: apt install linux-image-generic (Ubuntu) / linux-image-amd64 (Debian)."))
        return out
    for k in kernels:
        if k not in initrds:
            sev = "critical" if k == kernels[-1] else "warn"
            out.append(Finding("boot", sev, f"Kernel {k} has no initrd",
                               f"/boot/initrd.img-{k} is missing; boot may fail to mount root.",
                               f"Run: update-initramfs -c -k {k}"))
    if ctx.is_host:
        running = platform.release()
        if running not in kernels:
            out.append(Finding("boot", "info",
                               f"Running kernel {running} not in /boot",
                               "Normal in containers/VMs with external kernel, or after kernel removal.",
                               ""))
        elif kernels and running != kernels[-1]:
            out.append(Finding("boot", "info",
                               f"Newer kernel {kernels[-1]} installed (running {running})",
                               "Reboot will switch kernels — that is presumably the point.",
                               ""))
    # grub.cfg references
    grub = ctx.read("boot/grub/grub.cfg")
    if grub is None:
        if ctx.exists("sys/firmware/efi") or ctx.exists("boot/efi"):
            out.append(Finding("boot", "info", "No grub.cfg, EFI present",
                               "May boot via systemd-boot/EFI stub — not verified here.", ""))
        else:
            out.append(Finding("boot", "warn", "No /boot/grub/grub.cfg",
                               "GRUB may show a rescue prompt instead of booting.",
                               "Run: update-grub"))
    else:
        refs = set(re.findall(r"(?:linux|initrd)\s+(?:\S+/)?(vmlinuz-[\w.\-+]+|initrd\.img-[\w.\-+]+)", grub))
        missing = [r for r in sorted(refs) if not (boot / r).exists()]
        # Only the first (default) entry really matters; flag all, severity by position.
        first_linux = re.search(r"linux\s+(?:\S+/)?(vmlinuz-[\w.\-+]+)", grub)
        for m in missing:
            sev = "critical" if first_linux and m == first_linux.group(1) else "warn"
            out.append(Finding("boot", sev, f"grub.cfg references missing {m}",
                               "That boot entry will fail.",
                               "Run: update-grub"))
        if not missing:
            out.append(Finding("boot", "ok",
                               f"Kernel + initrd + grub.cfg OK ({len(kernels)} kernel(s))"))
    return out


# ---------------------------------------------------------------- disk
def check_disk(ctx):
    out = []
    seen_dev = set()
    for label, rel in (("/", ""), ("/boot", "boot"), ("/var", "var")):
        path = ctx.p(rel) if rel else ctx.root
        if rel and not path.is_dir():
            continue
        if True:
            try:
                dev = os.stat(path).st_dev
            except OSError:
                dev = None
            if dev in seen_dev:
                continue
            seen_dev.add(dev)
        try:
            total, used, free = ctx.usage(str(path))
        except OSError as e:
            out.append(skip("disk", f"Disk {label}", str(e)))
            continue
        if total == 0:
            continue
        pct = used * 100 // total
        free_mb = free // (1024 * 1024)
        if pct >= 98 or (label == "/boot" and free_mb < 50):
            out.append(Finding("disk", "critical", f"{label} is {pct}% full ({free_mb} MB free)",
                               "Services may fail to start; kernel/initramfs updates will fail.",
                               f"Free space: apt autoremove, journalctl --vacuum-size=200M, check du -sh {label}/*"))
        elif pct >= 90 or (label == "/boot" and free_mb < 150):
            out.append(Finding("disk", "warn", f"{label} is {pct}% full ({free_mb} MB free)",
                               "Getting tight; a kernel update or log burst could fill it.",
                               "Clean old kernels/logs: apt autoremove; journalctl --vacuum-time=7d"))
        else:
            out.append(Finding("disk", "ok", f"{label} {pct}% used ({free_mb} MB free)"))
        try:
            v = ctx.vfs(str(path))
            if getattr(v, "f_files", 0):
                ipct = (v.f_files - v.f_favail) * 100 // v.f_files
                if ipct >= 95:
                    out.append(Finding("disk", "critical", f"{label} inodes {ipct}% used",
                                       "New files cannot be created even with free space.",
                                       "Find inode hogs: df -i; du --inodes -d1 " + label))
                elif ipct >= 85:
                    out.append(Finding("disk", "warn", f"{label} inodes {ipct}% used", "",
                                       "Check for millions of small files (cache/sessions/mail queue)."))
        except OSError:
            pass
    return out


# ---------------------------------------------------------------- systemd
def parse_unit_execstart(text):
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("ExecStart=", "ExecStartPre=")):
            cmd = line.split("=", 1)[1].strip().lstrip("-+!@:").strip()
            if cmd:
                paths.append(cmd.split()[0])
    return paths


def check_systemd(ctx):
    out = []
    wants = ctx.p("etc/systemd/system/multi-user.target.wants")
    enabled = []
    if wants.is_dir():
        enabled = sorted(p.name for p in wants.iterdir())
    # Bad ExecStart paths in locally-defined enabled units (works on fixtures too)
    for unit in enabled:
        text = ctx.read("etc/systemd/system", unit)
        if text is None:
            continue
        for exe in parse_unit_execstart(text):
            if exe.startswith("/") and not ctx.exists(exe.lstrip("/")):
                out.append(Finding("systemd", "warn",
                                   f"{unit}: ExecStart binary missing: {exe}",
                                   "This service will fail at boot.",
                                   f"Fix the path in /etc/systemd/system/{unit} or disable the unit."))
    if ctx.is_host and ctx.which("systemctl"):
        rc, stdout, _ = ctx.run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=10)
        failed = [l.split()[0] for l in stdout.splitlines() if l.strip()]
        if failed:
            out.append(Finding("systemd", "warn",
                               f"{len(failed)} failed unit(s) right now: {', '.join(failed[:5])}",
                               "They will likely fail again after reboot; find out why first.",
                               f"systemctl status {failed[0]}; journalctl -u {failed[0]} -b"))
        rc, stdout, _ = ctx.run(["systemctl", "get-default"], timeout=5)
        target = stdout.strip()
        if target and target not in ("multi-user.target", "graphical.target", "default.target"):
            out.append(Finding("systemd", "warn", f"Default target is {target}",
                               "System may boot to rescue/emergency instead of normal services.",
                               "systemctl set-default multi-user.target"))
        if ctx.which("systemd-analyze") and enabled:
            unit_files = [str(ctx.p("etc/systemd/system", u)) for u in enabled[:20]
                          if ctx.p("etc/systemd/system", u).exists()]
            if unit_files:
                rc, stdout, stderr = ctx.run(["systemd-analyze", "verify"] + unit_files, timeout=15)
                errs = [l for l in (stdout + stderr).splitlines()
                        if "Failed" in l or "not found" in l or "Invalid" in l]
                for e in errs[:5]:
                    out.append(Finding("systemd", "warn", "systemd-analyze verify: " + e.strip()[:160],
                                       "", "Fix the unit file, then: systemctl daemon-reload"))
    elif not enabled:
        out.append(skip("systemd", "systemd units", "No enabled units found / not a systemd host."))
    if out and not any(f.severity in ("warn", "critical", "skip") for f in out):
        out.append(Finding("systemd", "ok", "systemd units look sane"))
    elif not out:
        out.append(Finding("systemd", "ok", "systemd units look sane"))
    return out


# ---------------------------------------------------------------- service configs
SERVICE_TESTS = [
    ("sshd", ["sshd", "-t"], "etc/ssh/sshd_config", "sshd -t to see the error; fix /etc/ssh/sshd_config"),
    ("nginx", ["nginx", "-t"], "etc/nginx/nginx.conf", "nginx -t to see the error; fix the config before reboot"),
    ("apache2", ["apache2ctl", "configtest"], "etc/apache2/apache2.conf", "apache2ctl configtest to see the error"),
    ("named", ["named-checkconf"], "etc/bind/named.conf", "named-checkconf to see the error"),
    ("postfix", ["postfix", "check"], "etc/postfix/main.cf", "postfix check to see the error"),
]


def check_services(ctx):
    out = []
    for name, argv, cfg, fix in SERVICE_TESTS:
        if not ctx.exists(cfg):
            continue
        binary = ctx.which(argv[0]) or ("/usr/sbin/" + argv[0] if ctx.is_host and Path("/usr/sbin", argv[0]).exists() else None)
        if not binary:
            out.append(skip("services", f"{name} config test", f"{argv[0]} not installed."))
            continue
        rc, stdout, stderr = ctx.run([binary] + argv[1:], timeout=10)
        if rc == 0:
            out.append(Finding("services", "ok", f"{name} config valid"))
        else:
            msg = (stderr or stdout).strip().splitlines()
            out.append(Finding("services", "critical" if name == "sshd" else "warn",
                               f"{name} config test FAILED",
                               msg[0][:200] if msg else f"exit code {rc}",
                               fix))
    if not out:
        out.append(skip("services", "Service config tests", "No sshd/nginx/apache/bind/postfix config found."))
    return out


# ---------------------------------------------------------------- ssh survival
def parse_sshd_config(ctx):
    opts = {}
    files = [ctx.p("etc/ssh/sshd_config")]
    dropdir = ctx.p("etc/ssh/sshd_config.d")
    if dropdir.is_dir():
        files += sorted(dropdir.glob("*.conf"))
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"(\w+)[\s=]+(\S+)", line)
            if m:
                opts.setdefault(m.group(1).lower(), m.group(2).lower())
    return opts


def ssh_enabled(ctx):
    for unit in ("ssh.service", "sshd.service"):
        if ctx.exists("etc/systemd/system/multi-user.target.wants", unit):
            return True
    if ctx.is_host and ctx.which("systemctl"):
        for unit in ("ssh", "sshd"):
            rc, stdout, _ = ctx.run(["systemctl", "is-enabled", unit], timeout=5)
            if stdout.strip() in ("enabled", "static"):
                return True
    return False


def check_ssh(ctx):
    if not ctx.exists("etc/ssh/sshd_config"):
        return [skip("ssh", "SSH access", "No sshd_config — SSH server not installed.")]
    out = []
    opts = parse_sshd_config(ctx)
    enabled = ssh_enabled(ctx)
    if not enabled:
        out.append(Finding("ssh", "critical", "sshd is NOT enabled at boot",
                           "After reboot you may not be able to log in remotely (VPS lockout risk).",
                           "systemctl enable ssh"))
    else:
        out.append(Finding("ssh", "ok", "sshd enabled at boot"))
    # authorized_keys
    key_files = [ctx.p("root/.ssh/authorized_keys")]
    home = ctx.p("home")
    if home.is_dir():
        key_files += [p / ".ssh/authorized_keys" for p in home.iterdir() if p.is_dir()]
    has_keys = any(k.is_file() and k.stat().st_size > 0 for k in key_files)
    pw_auth = opts.get("passwordauthentication", "yes")
    root_login = opts.get("permitrootlogin", "prohibit-password")
    if not has_keys and pw_auth == "no":
        out.append(Finding("ssh", "critical",
                           "Password auth disabled and no authorized_keys found",
                           "Nobody will be able to log in via SSH after reboot.",
                           "Add your public key to ~/.ssh/authorized_keys before rebooting."))
    elif not has_keys:
        out.append(Finding("ssh", "info", "No authorized_keys; relying on password login",
                           f"PermitRootLogin={root_login}, PasswordAuthentication={pw_auth}.",
                           "Consider key-based login: ssh-copy-id user@host"))
    else:
        out.append(Finding("ssh", "ok", "authorized_keys present",
                           f"PermitRootLogin={root_login}, PasswordAuthentication={pw_auth}."))
    return out


# ---------------------------------------------------------------- network
def check_network(ctx):
    out = []
    netplan = ctx.p("etc/netplan")
    if netplan.is_dir():
        yamls = sorted(list(netplan.glob("*.yaml")) + list(netplan.glob("*.yml")))
        for y in yamls:
            text = y.read_text(errors="replace")
            if "\t" in text:
                out.append(Finding("network", "critical",
                                   f"Tab character in {y.name} (YAML forbids tabs)",
                                   "netplan will fail; network may not come up after reboot.",
                                   f"Replace tabs with spaces in /etc/netplan/{y.name}, then: netplan generate"))
            if "network:" not in text:
                out.append(Finding("network", "warn", f"{y.name} has no 'network:' key",
                                   "", "Check the netplan file structure."))
        if yamls and not out:
            out.append(Finding("network", "ok", f"netplan files parse-clean ({len(yamls)})"))
    interfaces = ctx.read("etc/network/interfaces")
    if interfaces:
        for line in interfaces.splitlines():
            line = line.strip()
            if line.startswith("iface ") and len(line.split()) < 4:
                out.append(Finding("network", "warn", f"Suspicious interfaces line: {line}",
                                   "", "Expected: iface <name> <family> <method>"))
    hostname = (ctx.read("etc/hostname") or "").strip()
    hosts = ctx.read("etc/hosts") or ""
    if hostname and hostname not in hosts:
        out.append(Finding("network", "warn",
                           f"Hostname '{hostname}' not in /etc/hosts",
                           "sudo and some services may stall or warn after reboot.",
                           f"Add '127.0.1.1 {hostname}' to /etc/hosts"))
    resolv = ctx.p("etc/resolv.conf")
    if resolv.is_symlink() and not resolv.exists():
        out.append(Finding("network", "warn", "/etc/resolv.conf is a dangling symlink",
                           "DNS will be broken after reboot.",
                           "Point it at systemd-resolved stub or a real file."))
    elif not resolv.exists():
        out.append(Finding("network", "warn", "No /etc/resolv.conf", "DNS may not work after reboot.",
                           "Configure DNS via netplan/systemd-resolved."))
    if not out:
        out.append(Finding("network", "ok", "Network config basics OK"))
    return out


# ---------------------------------------------------------------- packages / misc
def check_packages(ctx):
    out = []
    if ctx.exists("var/run/reboot-required") or ctx.exists("run/reboot-required"):
        pkgs = (ctx.read("var/run/reboot-required.pkgs") or ctx.read("run/reboot-required.pkgs") or "").strip()
        out.append(Finding("packages", "info", "Reboot already required by package updates",
                           pkgs.replace("\n", ", ")[:200], ""))
    if ctx.is_host and ctx.which("dpkg"):
        rc, stdout, stderr = ctx.run(["dpkg", "--audit"], timeout=15)
        audit = (stdout + stderr).strip()
        if audit:
            out.append(Finding("packages", "warn", "dpkg audit reports problems",
                               audit.splitlines()[0][:200],
                               "dpkg --configure -a; apt -f install"))
        else:
            out.append(Finding("packages", "ok", "dpkg database clean"))
    elif not out:
        out.append(skip("packages", "Package state", "dpkg not available / fixture root."))
    # mdadm degraded
    mdstat = ctx.read("proc/mdstat")
    if mdstat and re.search(r"\[[U_]*_[U_]*\]", mdstat):
        out.append(Finding("packages", "warn", "mdadm RAID array is degraded",
                           "A disk is missing/failed; reboot may not assemble the array cleanly.",
                           "cat /proc/mdstat; mdadm --detail --scan"))
    return out


CHECKS = [
    ("fstab", check_fstab),
    ("crypttab", check_crypttab),
    ("boot", check_boot),
    ("disk", check_disk),
    ("systemd", check_systemd),
    ("services", check_services),
    ("ssh", check_ssh),
    ("network", check_network),
    ("packages", check_packages),
]


def run_checks(ctx, only=None):
    findings = []
    for name, fn in CHECKS:
        if only and name not in only:
            continue
        try:
            findings.extend(fn(ctx))
        except Exception as e:  # a checker bug must never crash the tool
            findings.append(Finding(name, "skip", f"{name} check failed internally", str(e)))
    return findings


def verdict(findings):
    if any(f.severity == "critical" for f in findings):
        return "DO NOT REBOOT", 2
    if any(f.severity == "warn" for f in findings):
        return "RISKY", 1
    return "SAFE TO REBOOT", 0


ICONS = {"ok": "✓", "info": "ℹ", "skip": "–", "warn": "⚠", "critical": "✗"}
COLORS = {"ok": "\033[32m", "info": "\033[36m", "skip": "\033[90m",
          "warn": "\033[33m", "critical": "\033[31m"}
RESET = "\033[0m"


def render(findings, quiet=False, color=True):
    v, _ = verdict(findings)
    lines = []
    if not quiet:
        lines.append(f"willitboot {__version__} — pre-reboot safety check")
        lines.append("")
    for f in findings:
        if quiet and f.severity in ("ok", "info", "skip"):
            continue
        icon = ICONS[f.severity]
        head = f"{icon} [{f.check}] {f.title}"
        if color:
            head = f"{COLORS[f.severity]}{head}{RESET}"
        lines.append(head)
        if f.detail:
            lines.append(f"    {f.detail}")
        if f.fix and f.severity in ("warn", "critical"):
            lines.append(f"    Fix: {f.fix}")
    crit = sum(1 for f in findings if f.severity == "critical")
    warn = sum(1 for f in findings if f.severity == "warn")
    lines.append("")
    lines.append(f"Verdict: {v}  ({crit} critical, {warn} warning(s))")
    if crit:
        lines.append("Fix the ✗ items before rebooting — this machine may not come back.")
    elif warn:
        lines.append("It will probably boot, but fix the ⚠ items if you can.")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="willitboot",
        description="Pre-reboot safety checker: will this Ubuntu/Debian/Kali system come back up?")
    ap.add_argument("--json", action="store_true", help="machine-readable JSON output")
    ap.add_argument("--quiet", action="store_true", help="only warnings/critical + verdict (cron-friendly)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    ap.add_argument("--root", default="/", metavar="PATH",
                    help="check a mounted rootfs instead of / (for rescue/testing)")
    ap.add_argument("--only", metavar="CHECKS",
                    help="comma-separated checks: " + ",".join(n for n, _ in CHECKS))
    ap.add_argument("--version", action="version", version=f"willitboot {__version__}")
    args = ap.parse_args(argv)

    ctx = Context(root=Path(args.root))
    only = set(args.only.split(",")) if args.only else None
    findings = run_checks(ctx, only=only)
    v, code = verdict(findings)

    if args.json:
        print(json.dumps({
            "tool": "willitboot", "version": __version__, "root": args.root,
            "verdict": v, "exit_code": code,
            "findings": [asdict(f) for f in findings],
        }, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print(render(findings, quiet=args.quiet, color=color))
    return code


if __name__ == "__main__":
    sys.exit(main())

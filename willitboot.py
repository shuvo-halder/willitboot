#!/usr/bin/env python3
"""willitboot - pre-reboot safety checker for Ubuntu/Debian/Kali.

Answers one question before you reboot a server: will it come back up?
Read-only: never modifies the system. Python 3 stdlib only.
"""
import argparse
import datetime
import json
import os
import platform
import re
import shutil
import ssl
import struct
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

__version__ = "0.4.0"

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
    now: object = None             # datetime override (tests); default: utcnow
    tools: object = None           # set of tool names override (tests)
    kernel: object = None          # running-kernel override (tests)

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

    def has_tool(self, name):
        if self.tools is not None:
            return name in self.tools
        return self.which(name) is not None

    def utcnow(self):
        if self.now is not None:
            return self.now
        return datetime.datetime.now(datetime.timezone.utc)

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
                               "May boot via systemd-boot/EFI stub — see the efi check.", ""))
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
NETPLAN_RENDERERS = ("networkd", "NetworkManager")


def parse_netplan(text, name="netplan.yaml"):
    """Structural netplan check without a YAML dependency.

    Catches the mistakes that actually break boot-time networking:
    tabs (YAML forbids them), duplicate mapping keys at the same level
    (last one silently wins / netplan may reject), unknown renderer
    values, and a missing top-level 'network:' key.
    """
    out = []
    if "\t" in text:
        out.append(Finding("network", "critical",
                           f"Tab character in {name} (YAML forbids tabs)",
                           "netplan will fail; network may not come up after reboot.",
                           f"Replace tabs with spaces in /etc/netplan/{name}, then: netplan generate"))
    if not re.search(r"(?m)^network\s*:", text):
        out.append(Finding("network", "warn", f"{name} has no 'network:' key",
                           "", "Check the netplan file structure."))
    for m in re.finditer(r"(?m)^(\s*)renderer\s*:\s*(\S+)", text):
        if m.group(2) not in NETPLAN_RENDERERS:
            out.append(Finding("network", "critical",
                               f"Unknown netplan renderer '{m.group(2)}' in {name}",
                               "netplan generate will fail; network may not come up after reboot.",
                               "Use 'renderer: networkd' (servers) or 'renderer: NetworkManager' (desktops), then: netplan generate"))
    for m in re.finditer(r"(?m)^\s*version\s*:\s*(\S+)", text):
        if m.group(1) != "2":
            out.append(Finding("network", "warn",
                               f"netplan version '{m.group(1)}' in {name} (expected 2)",
                               "", "Set 'version: 2' under the network: key."))
    # Duplicate mapping keys at the same indent under the same parent.
    seen = {}
    stack = []  # (indent, key)
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip() or line.lstrip().startswith("- "):
            continue
        m = re.match(r"^( *)([A-Za-z0-9_.\-]+)\s*:(?:\s|$)", line)
        if not m:
            continue
        indent, key = len(m.group(1)), m.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = tuple(k for _, k in stack)
        ident = (path, indent, key)
        if ident in seen:
            out.append(Finding("network", "warn",
                               f"Duplicate key '{key}' in {name} (lines {seen[ident]} and {lineno})",
                               "YAML keeps only the last value; the earlier block is silently ignored.",
                               f"Merge the two '{key}:' blocks in /etc/netplan/{name}, then: netplan generate"))
        else:
            seen[ident] = lineno
        stack.append((indent, key))
    return out


def check_network(ctx):
    out = []
    netplan = ctx.p("etc/netplan")
    if netplan.is_dir():
        yamls = sorted(list(netplan.glob("*.yaml")) + list(netplan.glob("*.yml")))
        for y in yamls:
            try:
                text = y.read_text(errors="replace")
            except OSError as e:
                out.append(skip("network", f"netplan {y.name}", f"Unreadable: {e}"))
                continue
            out.extend(parse_netplan(text, y.name))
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
    return out


# ---------------------------------------------------------------- EFI / Secure Boot
EFI_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"  # EFI_GLOBAL_VARIABLE


def parse_efi_boot_order(data):
    """efivars BootOrder/BootCurrent: 4-byte attributes + uint16 entries."""
    if not data or len(data) < 4:
        return []
    body = data[4:]
    return [struct.unpack_from("<H", body, i)[0]
            for i in range(0, len(body) - 1, 2)]


def parse_secure_boot(data):
    """efivars SecureBoot: 4-byte attributes + 1 byte (1 = enabled)."""
    if not data or len(data) < 5:
        return None
    return data[4] != 0


def _read_bytes(path):
    try:
        return path.read_bytes()
    except OSError:
        return None


ESP_CANDIDATES = ("boot/efi", "efi", "boot")


def parse_loader_entry(text):
    """systemd-boot entry: 'key value' lines (title/linux/initrd/efi/options)."""
    entry = {"initrd": []}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if key == "initrd":
            entry["initrd"].append(value)
        else:
            entry[key] = value
    return entry


def parse_loader_conf(text):
    conf = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            conf[parts[0].lower()] = parts[1].strip()
    return conf


def esp_fstype(ctx, mountpoint):
    """Filesystem type of mountpoint from /proc/mounts, or None."""
    mounts = ctx.read("proc/mounts")
    if not mounts:
        return None
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == mountpoint:
            return parts[2]
    return None


def parse_pe_sections(data):
    """Section names of a PE/COFF image (EFI binary), or None if not PE.

    Minimal stdlib parse: MZ header -> e_lfanew -> PE signature ->
    COFF header -> section table (40 bytes per section, 8-byte names).
    A UKI is a PE image whose payload lives in named sections
    (.linux, .initrd, .cmdline, .osrel, .uname, ...).
    """
    if not data or len(data) < 0x40 or data[:2] != b"MZ":
        return None
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        return None
    coff = pe_off + 4
    (num_sections,) = struct.unpack_from("<H", data, coff + 2)
    (opt_size,) = struct.unpack_from("<H", data, coff + 16)
    table = coff + 20 + opt_size
    if num_sections > 96 or table + num_sections * 40 > len(data):
        return None
    names = []
    for i in range(num_sections):
        raw = data[table + i * 40:table + i * 40 + 8]
        names.append(raw.split(b"\0", 1)[0].decode("ascii", "replace"))
    return names


def check_uki_file(path, display):
    """Verify one Unified Kernel Image on the ESP. Returns findings.

    Zero-byte / non-PE / no .linux section = critical (firmware or
    systemd-boot cannot boot it). Missing .initrd/.cmdline = warn:
    it may still boot (built-in drivers, entry options), but usually
    the root filesystem will not mount.
    """
    try:
        size = path.stat().st_size
    except OSError:
        return [Finding("efi", "critical", f"UKI {display} is unreadable",
                        "systemd-boot auto-discovery will fail on this image.",
                        "Regenerate it (ukify build / kernel-install add) or remove it from the ESP")]
    if size == 0:
        return [Finding("efi", "critical", f"UKI {display} is empty (0 bytes)",
                        "A truncated UKI cannot boot; if it is the default entry the machine may not come back.",
                        "Regenerate it (ukify build / kernel-install add) or remove it from the ESP")]
    try:
        with open(path, "rb") as fh:
            head = fh.read(1024 * 1024)
    except OSError:
        head = b""
    sections = parse_pe_sections(head)
    if sections is None:
        return [Finding("efi", "critical", f"UKI {display} is not a valid EFI (PE) image",
                        "Firmware/systemd-boot cannot execute this file; it is corrupt or not a UKI.",
                        "Regenerate it (ukify build / kernel-install add) or remove it from the ESP")]
    out = []
    if ".linux" not in sections:
        out.append(Finding("efi", "critical",
                           f"UKI {display} has no .linux section (no embedded kernel)",
                           "This image contains no kernel to boot.",
                           "Rebuild the UKI with ukify/kernel-install including the kernel image"))
    if ".initrd" not in sections:
        out.append(Finding("efi", "warn",
                           f"UKI {display} has no .initrd section",
                           "Without an initrd the root filesystem usually cannot be mounted "
                           "(unless all storage drivers are built into the kernel).",
                           "Rebuild the UKI including an initrd (ukify build --initrd=...)"))
    if ".cmdline" not in sections:
        out.append(Finding("efi", "warn",
                           f"UKI {display} has no .cmdline section",
                           "No embedded kernel command line (root=...); boot may fail to find the "
                           "root filesystem unless a loader entry supplies options.",
                           "Rebuild the UKI with a cmdline (ukify build --cmdline='root=UUID=... ro')"))
    if size < 64 * 1024:
        out.append(Finding("efi", "warn",
                           f"UKI {display} is suspiciously small ({size} bytes)",
                           "A real UKI (stub + kernel + initrd) is several MB; this looks truncated.",
                           "Regenerate it (ukify build / kernel-install add)"))
    if not out:
        out.append(Finding("efi", "ok",
                           f"UKI {display} OK (kernel + initrd + cmdline embedded, "
                           f"{size // (1024 * 1024)} MB)"))
    return out


def find_ukis(esp):
    """UKI files systemd-boot auto-discovers: ESP/EFI/Linux/*.efi."""
    uki_dir = esp / "EFI" / "Linux"
    if not uki_dir.is_dir():
        return []
    return sorted(p for p in uki_dir.iterdir()
                  if p.is_file() and p.suffix.lower() == ".efi")


def check_systemd_boot(ctx):
    """Verify systemd-boot loader entries and ESP free space.

    Looks for loader/entries under the usual ESP mountpoints. Returns
    [] when no ESP/systemd-boot layout is found at all.
    """
    import fnmatch
    out = []
    esp = None
    esp_rel = None
    for rel in ESP_CANDIDATES:
        cand = ctx.p(rel)
        if (cand / "loader/entries").is_dir() or (cand / "loader/loader.conf").is_file() \
                or (cand / "EFI").is_dir():
            esp, esp_rel = cand, rel
            break
    if esp is None:
        return out
    mountpoint = "/" + esp_rel
    entries_dir = esp / "loader/entries"
    entry_files = sorted(entries_dir.glob("*.conf")) if entries_dir.is_dir() else []
    ukis = find_ukis(esp)
    if entries_dir.is_dir() and not entry_files and not ukis:
        out.append(Finding("efi", "warn",
                           f"systemd-boot entries dir {mountpoint}/loader/entries is empty",
                           "systemd-boot will have nothing to boot (no entries and no UKIs in EFI/Linux).",
                           "Run: bootctl install, or create an entry in loader/entries/"))
    checked_ukis = set()
    for uki in ukis:
        checked_ukis.add(str(uki))
        out.extend(check_uki_file(uki, f"{mountpoint}/EFI/Linux/{uki.name}"))
    for ef in entry_files:
        entry = parse_loader_entry(ef.read_text(errors="replace"))
        label = entry.get("title") or ef.stem
        for key in ("linux", "efi"):
            ref = entry.get(key)
            if ref and not (esp / ref.lstrip("/")).exists():
                out.append(Finding("efi", "critical",
                                   f"systemd-boot entry '{label}' references missing {key} file {ref}",
                                   "That boot entry will fail — if it is the default, the machine may not boot.",
                                   f"Reinstall the kernel/bootloader (kernel-install add / bootctl update) "
                                   f"or fix {mountpoint}/loader/entries/{ef.name}"))
            elif ref and key == "efi" and "/efi/linux/" in ("/" + ref.lstrip("/")).lower():
                # Loader entry booting a UKI outside auto-discovery naming:
                # verify the image itself, once.
                uki_path = esp / ref.lstrip("/")
                if str(uki_path) not in checked_ukis:
                    checked_ukis.add(str(uki_path))
                    out.extend(check_uki_file(uki_path, f"{mountpoint}{ref if ref.startswith('/') else '/' + ref}"))
        for ref in entry["initrd"]:
            if not (esp / ref.lstrip("/")).exists():
                out.append(Finding("efi", "critical",
                                   f"systemd-boot entry '{label}' references missing initrd {ref}",
                                   "Boot will likely fail to mount the root filesystem.",
                                   f"Regenerate the initramfs (update-initramfs -c -k <version>) and copy it to the ESP, "
                                   f"or fix {mountpoint}/loader/entries/{ef.name}"))
    conf_text = None
    conf_path = esp / "loader/loader.conf"
    if conf_path.is_file():
        conf_text = conf_path.read_text(errors="replace")
    if conf_text is not None and (entry_files or ukis):
        default = parse_loader_conf(conf_text).get("default", "")
        if default and default != "@saved":
            names = ([ef.name for ef in entry_files] + [ef.stem for ef in entry_files]
                     + [u.name for u in ukis] + [u.stem for u in ukis])
            if not any(fnmatch.fnmatchcase(n, default) for n in names):
                known = [ef.stem for ef in entry_files] + [u.stem for u in ukis]
                out.append(Finding("efi", "warn",
                                   f"loader.conf default '{default}' matches no boot entry",
                                   "systemd-boot will fall back to its own choice, which may not be the kernel you expect.",
                                   f"Set 'default' in {mountpoint}/loader/loader.conf to an existing entry "
                                   f"({', '.join(known)})"))
    fstype = esp_fstype(ctx, mountpoint)
    if fstype and fstype not in ("vfat", "fat", "msdos"):
        out.append(Finding("efi", "warn",
                           f"ESP at {mountpoint} is mounted as {fstype}, not vfat",
                           "UEFI firmware can only read FAT filesystems; this may be the wrong partition mounted there.",
                           "Check the ESP entry in /etc/fstab (should be vfat, umask=0077)"))
    try:
        total, used, free = ctx.usage(str(esp))
        free_mb = free // (1024 * 1024)
        if free_mb < 10:
            out.append(Finding("efi", "critical",
                               f"ESP {mountpoint} has only {free_mb} MB free",
                               "The next kernel/bootloader update will fail to write to the ESP and may leave it unbootable.",
                               f"Remove old kernels from {mountpoint} (keep the running + one fallback), then: bootctl update"))
        elif free_mb < 50:
            out.append(Finding("efi", "warn",
                               f"ESP {mountpoint} has only {free_mb} MB free",
                               "A kernel update (kernel + initrd) may not fit.",
                               f"Remove old kernels from {mountpoint} before the next kernel update"))
        elif entry_files:
            out.append(Finding("efi", "ok",
                               f"systemd-boot entries OK ({len(entry_files)} on {mountpoint}, {free_mb} MB ESP free)"))
    except OSError:
        pass
    return out


def check_efi(ctx):
    out = check_systemd_boot(ctx)
    efi = ctx.p("sys/firmware/efi")
    if not efi.is_dir():
        if out:
            return out
        return [skip("efi", "EFI / Secure Boot",
                     "No /sys/firmware/efi — legacy BIOS boot (or container); nothing to verify.")]
    efivars = efi / "efivars"
    try:
        efivars_empty = not efivars.is_dir() or not any(efivars.iterdir())
    except OSError:
        efivars_empty = True
    if efivars_empty:
        out.append(Finding("efi", "warn", "EFI firmware present but efivars not readable",
                           "Boot entries cannot be verified; efivarfs may not be mounted.",
                           "mount -t efivarfs efivarfs /sys/firmware/efi/efivars, then: efibootmgr -v"))
        return out
    order_data = _read_bytes(efivars / f"BootOrder-{EFI_GUID}")
    order = parse_efi_boot_order(order_data) if order_data is not None else None
    if order is None:
        out.append(Finding("efi", "warn", "EFI BootOrder variable unreadable",
                           "Cannot verify the firmware has a boot entry for this system.",
                           "Check with: efibootmgr -v (as root)"))
    elif not order:
        out.append(Finding("efi", "critical", "EFI BootOrder is empty",
                           "Firmware has no boot entries; machine may drop to a firmware setup/rescue screen.",
                           "Recreate the entry: grub-install (or efibootmgr --create), then verify with efibootmgr -v"))
    else:
        missing = [n for n in order
                   if not (efivars / f"Boot{n:04X}-{EFI_GUID}").exists()]
        for n in missing[:5]:
            out.append(Finding("efi", "warn",
                               f"BootOrder references Boot{n:04X} but that entry is missing",
                               "Firmware will skip/fail that entry at boot.",
                               "Clean up with efibootmgr -v, then efibootmgr -b %04X -B if stale" % n))
        current_data = _read_bytes(efivars / f"BootCurrent-{EFI_GUID}")
        current = parse_efi_boot_order(current_data) if current_data else []
        if current and current[0] not in order:
            out.append(Finding("efi", "warn",
                               f"Current boot entry Boot{current[0]:04X} is not in BootOrder",
                               "Next boot may pick a different OS/entry than this one.",
                               "Set the order explicitly: efibootmgr -o " +
                               ",".join(f"{n:04X}" for n in order)))
    sb = parse_secure_boot(_read_bytes(efivars / f"SecureBoot-{EFI_GUID}"))
    if sb is True:
        out.append(Finding("efi", "info", "Secure Boot is enabled",
                           "Unsigned kernels/modules (e.g. some DKMS builds) will not load.", ""))
    elif sb is False:
        out.append(Finding("efi", "info", "Secure Boot is disabled", "", ""))
    else:
        out.append(skip("efi", "Secure Boot state", "SecureBoot variable not readable (needs root?)."))
    if order and not any(f.severity in ("warn", "critical") for f in out):
        out.append(Finding("efi", "ok",
                           "EFI boot entries OK (BootOrder: " +
                           ", ".join(f"{n:04X}" for n in order) + ")"))
    return out


# ---------------------------------------------------------------- storage: LVM / ZFS / mdadm
def parse_pvs(text):
    """Parse `pvs` output. Missing PVs show up as [unknown]."""
    pvs = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] == "PV":
            continue
        pvs.append({"pv": parts[0], "vg": parts[1],
                    "missing": parts[0] in ("[unknown]", "unknown")})
    return pvs


def parse_vgs(text):
    """Parse `vgs` output. vg_attr char 4 = 'p' means partial VG."""
    vgs = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] == "VG":
            continue
        attr = parts[4]
        vgs.append({"vg": parts[0], "attr": attr,
                    "partial": len(attr) > 3 and attr[3] == "p"})
    return vgs


def parse_lvs(text):
    """Parse `lvs` output. lv_attr char 9 = health ('p' = partial)."""
    lvs = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] == "LV":
            continue
        attr = parts[2]
        lvs.append({"lv": parts[0], "vg": parts[1], "attr": attr,
                    "partial": len(attr) > 8 and attr[8] == "p"})
    return lvs


def parse_lvs_thin(text):
    """Parse `lvs --noheadings -o lv_name,vg_name,segtype,data_percent,metadata_percent`.

    Returns only thin pools, with data/metadata percent as floats
    (None when lvs reports blank/'-' for an unused pool).
    """
    pools = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[2] != "thin-pool":
            continue

        def pct(i):
            if i >= len(parts):
                return None
            try:
                return float(parts[i])
            except ValueError:
                return None

        pools.append({"lv": parts[0], "vg": parts[1],
                      "data_percent": pct(3), "metadata_percent": pct(4)})
    return pools


def parse_zpool_status(text):
    """Parse `zpool status`: list of {pool, state, errors}."""
    pools = []
    current = None
    for line in text.splitlines():
        m = re.match(r"\s*pool:\s*(\S+)", line)
        if m:
            current = {"pool": m.group(1), "state": "UNKNOWN", "errors": ""}
            pools.append(current)
            continue
        if current is None:
            continue
        m = re.match(r"\s*state:\s*(\S+)", line)
        if m:
            current["state"] = m.group(1)
        m = re.match(r"\s*errors:\s*(.+)", line)
        if m:
            current["errors"] = m.group(1).strip()
    return pools


def _zfs_num(value):
    """Numeric field from `zpool/zfs list -Hp` (bytes or percent); '-' -> None."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_zpool_list(text):
    """Parse `zpool list -Hp -o name,size,alloc,free,cap,frag,health`.

    -H = no header, tab-separated; -p = exact numbers (bytes, percent).
    """
    pools = []
    for line in text.splitlines():
        parts = line.split("\t") if "\t" in line else line.split()
        if len(parts) < 7:
            continue
        size, alloc, free, cap, frag = (_zfs_num(p) for p in parts[1:6])
        if size is None or cap is None:
            continue
        pools.append({"pool": parts[0], "size": size, "alloc": alloc,
                      "free": free, "cap": cap, "frag": frag,
                      "health": parts[6]})
    return pools


def parse_zfs_list(text):
    """Parse `zfs list -Hp -o name,used,avail,refer,usedbysnapshots,mountpoint`.

    Byte counts as exact numbers; mountpoint may be '-'/'none'/'legacy'.
    """
    datasets = []
    for line in text.splitlines():
        parts = line.split("\t") if "\t" in line else line.split()
        if len(parts) < 6:
            continue
        used, avail, refer, snap = (_zfs_num(p) for p in parts[1:5])
        if used is None or avail is None:
            continue
        datasets.append({"name": parts[0], "pool": parts[0].split("/", 1)[0],
                         "used": used, "avail": avail, "refer": refer,
                         "usedbysnapshots": snap or 0,
                         "mountpoint": parts[5]})
    return datasets


def check_storage(ctx):
    out = []
    checked = []
    # mdadm (fixture-friendly via /proc/mdstat)
    mdstat = ctx.read("proc/mdstat")
    if mdstat:
        if re.search(r"\[[U_]*_[U_]*\]", mdstat):
            out.append(Finding("storage", "warn", "mdadm RAID array is degraded",
                               "A disk is missing/failed; reboot may not assemble the array cleanly.",
                               "cat /proc/mdstat; mdadm --detail --scan"))
        elif re.search(r"(?m)^md\d+\s*:", mdstat):
            checked.append("mdadm")
    if not ctx.is_host and ctx.tools is None:
        if not out:
            out.append(skip("storage", "LVM/ZFS health",
                            "Not checked against a fixture root (needs live pvs/zpool)."))
        return out
    # LVM
    if ctx.has_tool("pvs"):
        checked.append("LVM")
        rc, stdout, stderr = ctx.run(["pvs"], timeout=15)
        for pv in parse_pvs(stdout):
            if pv["missing"]:
                out.append(Finding("storage", "critical",
                                   f"LVM physical volume missing in VG '{pv['vg']}'",
                                   "The volume group may not activate at boot; filesystems on it will not mount.",
                                   "Reconnect the disk, or if it is gone for good: "
                                   f"vgreduce --removemissing --force {pv['vg']} (check lvscan first)"))
        if "Couldn't find device" in stderr:
            out.append(Finding("storage", "critical",
                               "LVM cannot find a device referenced by a VG",
                               stderr.strip().splitlines()[0][:200],
                               "Reconnect the disk or run: vgreduce --removemissing --force <vg>"))
        if ctx.has_tool("vgs"):
            rc, stdout, _ = ctx.run(["vgs"], timeout=15)
            for vg in parse_vgs(stdout):
                if vg["partial"]:
                    out.append(Finding("storage", "warn",
                                       f"LVM volume group '{vg['vg']}' is partial",
                                       "Some PVs are missing; LVs may activate degraded or not at all.",
                                       f"pvs; vgs {vg['vg']} — reconnect the missing disk before rebooting"))
        if ctx.has_tool("lvs"):
            rc, stdout, _ = ctx.run(["lvs"], timeout=15)
            for lv in parse_lvs(stdout):
                if lv["partial"]:
                    out.append(Finding("storage", "warn",
                                       f"LVM logical volume '{lv['vg']}/{lv['lv']}' is partial",
                                       "Part of this LV is on a missing disk; it may not activate at boot.",
                                       "lvs -o +devices; restore/replace the missing PV"))
            rc, stdout, _ = ctx.run(
                ["lvs", "--noheadings", "-o",
                 "lv_name,vg_name,segtype,data_percent,metadata_percent"],
                timeout=15)
            for pool in parse_lvs_thin(stdout):
                name = f"{pool['vg']}/{pool['lv']}"
                data, meta = pool["data_percent"], pool["metadata_percent"]
                if data is not None and data >= 98:
                    out.append(Finding("storage", "critical",
                                       f"LVM thin pool '{name}' data is {data:.0f}% full",
                                       "Thin volumes will start failing writes / go read-only; services may not start after reboot.",
                                       f"Free space or extend: lvextend -L +10G {name} (delete old snapshots first)"))
                elif data is not None and data >= 90:
                    out.append(Finding("storage", "warn",
                                       f"LVM thin pool '{name}' data is {data:.0f}% full",
                                       "Thin-provisioned volumes can run out of real space without warning.",
                                       f"Plan to extend: lvextend -L +10G {name}, or delete old snapshots"))
                if meta is not None and meta >= 95:
                    out.append(Finding("storage", "critical",
                                       f"LVM thin pool '{name}' metadata is {meta:.0f}% full",
                                       "A full metadata area can corrupt the pool and make volumes unusable.",
                                       f"Extend metadata now: lvextend --poolmetadatasize +1G {name}"))
                elif meta is not None and meta >= 80:
                    out.append(Finding("storage", "warn",
                                       f"LVM thin pool '{name}' metadata is {meta:.0f}% full",
                                       "Metadata exhaustion corrupts thin pools; do not let it reach 100%.",
                                       f"Extend metadata: lvextend --poolmetadatasize +1G {name}"))
    # ZFS
    if ctx.has_tool("zpool"):
        rc, stdout, _ = ctx.run(["zpool", "status"], timeout=20)
        pools = parse_zpool_status(stdout)
        if pools:
            checked.append("ZFS")
        for pool in pools:
            state = pool["state"]
            if state in ("FAULTED", "UNAVAIL"):
                out.append(Finding("storage", "critical",
                                   f"ZFS pool '{pool['pool']}' is {state}",
                                   "Pool may not import at boot; its datasets will not mount.",
                                   f"zpool status {pool['pool']} — replace/reconnect the failed device"))
            elif state == "DEGRADED":
                out.append(Finding("storage", "warn",
                                   f"ZFS pool '{pool['pool']}' is DEGRADED",
                                   "Redundancy is reduced; another disk failure could lose the pool.",
                                   f"zpool status {pool['pool']} — replace the faulted device and resilver"))
            elif state == "OFFLINE":
                out.append(Finding("storage", "warn",
                                   f"ZFS pool '{pool['pool']}' has offline device(s)",
                                   "", f"zpool status {pool['pool']}; zpool online {pool['pool']} <device>"))
            if pool["errors"] and "No known data errors" not in pool["errors"]:
                out.append(Finding("storage", "warn",
                                   f"ZFS pool '{pool['pool']}' reports data errors",
                                   pool["errors"][:200],
                                   f"zpool status -v {pool['pool']}; restore affected files from backup"))
        # ZFS space: pool capacity/fragmentation + dataset/snapshot usage.
        # A pool at ~100% cannot write; services (and sometimes boot-time
        # mounts/journal) fail after reboot even though the pool imports.
        rc, stdout, _ = ctx.run(
            ["zpool", "list", "-Hp", "-o", "name,size,alloc,free,cap,frag,health"],
            timeout=20)
        pool_space = {p["pool"]: p for p in parse_zpool_list(stdout)}
        if pool_space and "ZFS" not in checked:
            checked.append("ZFS")
        for name, p in pool_space.items():
            if p["cap"] >= 98:
                out.append(Finding("storage", "critical",
                                   f"ZFS pool '{name}' is {p['cap']:.0f}% full",
                                   "Writes will fail (ENOSPC); services may not start after reboot and "
                                   "ZFS performance collapses near 100%.",
                                   f"Free space now: zfs list -o name,used,usedbysnapshots; "
                                   f"destroy old snapshots (zfs destroy {name}/<dataset>@<snapshot>) or add a vdev"))
            elif p["cap"] >= 90:
                out.append(Finding("storage", "warn",
                                   f"ZFS pool '{name}' is {p['cap']:.0f}% full",
                                   "ZFS slows down sharply past ~90% and snapshots keep pinning freed blocks.",
                                   f"Plan cleanup: zfs list -o name,used,usedbysnapshots; destroy old snapshots or expand the pool"))
            if p["frag"] is not None and p["frag"] >= 80:
                out.append(Finding("storage", "warn",
                                   f"ZFS pool '{name}' fragmentation is {p['frag']:.0f}%",
                                   "High fragmentation hurts write performance and can make free space hard to use.",
                                   f"Free up space (destroy old snapshots) — there is no online defrag; "
                                   f"check with: zpool list {name}"))
        if ctx.has_tool("zfs"):
            rc, stdout, _ = ctx.run(
                ["zfs", "list", "-Hp", "-o",
                 "name,used,avail,refer,usedbysnapshots,mountpoint"],
                timeout=20)
            datasets = parse_zfs_list(stdout)
            snap_by_pool = {}
            for ds in datasets:
                snap_by_pool[ds["pool"]] = (snap_by_pool.get(ds["pool"], 0)
                                            + ds["usedbysnapshots"])
                total = ds["used"] + ds["avail"]
                if total > 0 and ds["avail"] / total < 0.02 and ds["used"] > 0:
                    out.append(Finding("storage", "warn",
                                       f"ZFS dataset '{ds['name']}' has almost no space available "
                                       f"({ds['avail'] / total * 100:.1f}% free)",
                                       "Writes to this dataset will fail; if it holds /var, logs or a "
                                       "service's data, that service may not start after reboot.",
                                       f"Check quota/reservation and snapshots: zfs list -o name,used,avail,quota,usedbysnapshots {ds['name']}"))
            for name, snap in snap_by_pool.items():
                p = pool_space.get(name)
                alloc = p["alloc"] if p else None
                if alloc and snap >= 1024**3 and snap / alloc >= 0.30:
                    out.append(Finding("storage", "warn",
                                       f"Snapshots hold {snap / alloc * 100:.0f}% of ZFS pool '{name}' "
                                       f"({snap / 1024**3:.1f} GiB)",
                                       "Deleted data is not freeing space because snapshots pin it; "
                                       "the pool will fill even if datasets look small.",
                                       f"Review and destroy old snapshots: zfs list -t snapshot -o name,used -r {name}"))
    if checked and not any(f.severity in ("warn", "critical") for f in out):
        out.append(Finding("storage", "ok",
                           "Storage health OK (" + ", ".join(checked) + ")"))
    elif not checked and not out:
        out.append(skip("storage", "LVM/ZFS/mdadm health",
                        "No pvs/zpool tools and no mdadm arrays found."))
    return out


# ---------------------------------------------------------------- TLS cert expiry
CERT_DIRS = ("etc/letsencrypt/live", "etc/nginx/ssl", "etc/ssl/certs")
CERT_SCAN_CAP = 200


def classify_cert_expiry(not_after, now):
    """-> (severity, days_left). Expired/<7d critical, <30d warn."""
    days = (not_after - now).days
    if days < 7:
        return "critical", days
    if days < 30:
        return "warn", days
    return "ok", days


def parse_cert_not_after(path):
    """Expiry of the first cert in a PEM file, stdlib only. None if unreadable."""
    try:
        info = ssl._ssl._test_decode_cert(str(path))
    except Exception:
        return None, ""
    raw = info.get("notAfter", "")
    try:
        dt = datetime.datetime.strptime(" ".join(raw.split()),
                                        "%b %d %H:%M:%S %Y %Z")
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None, ""
    cn = ""
    for rdn in info.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                cn = value
    if not cn:
        sans = [v for k, v in info.get("subjectAltName", ()) if k == "DNS"]
        cn = sans[0] if sans else ""
    return dt, cn


def find_cert_files(ctx):
    files = []
    for rel in CERT_DIRS:
        base = ctx.p(rel)
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if len(files) >= CERT_SCAN_CAP:
                return files, True
            if not p.is_file() or p.is_symlink():
                # /etc/ssl/certs symlinks are the CA bundle (managed by
                # ca-certificates); local service certs are regular files.
                continue
            if p.suffix.lower() not in (".pem", ".crt", ".cer"):
                continue
            if "privkey" in p.name or p.name.endswith("-key.pem"):
                continue
            if rel == "etc/letsencrypt/live" and p.name not in ("cert.pem", "fullchain.pem"):
                continue
            files.append(p)
    # letsencrypt: prefer cert.pem over fullchain.pem for the same domain
    cert_dirs = {p.parent for p in files if p.name == "cert.pem"}
    files = [p for p in files
             if not (p.name == "fullchain.pem" and p.parent in cert_dirs)]
    return files, False


def check_certs(ctx):
    files, truncated = find_cert_files(ctx)
    if not files:
        return [skip("certs", "TLS certificate expiry",
                     "No local TLS certificates found in /etc/letsencrypt/live, /etc/nginx/ssl or /etc/ssl/certs.")]
    out = []
    now = ctx.utcnow()
    checked = 0
    soonest = None  # (days, label)
    for p in files:
        try:
            head = p.read_bytes()[:4096]
        except OSError:
            continue
        if b"BEGIN CERTIFICATE" not in head:
            continue
        not_after, cn = parse_cert_not_after(p)
        if not_after is None:
            continue
        checked += 1
        label = cn or p.name
        sev, days = classify_cert_expiry(not_after, now)
        if soonest is None or days < soonest[0]:
            soonest = (days, label)
        if sev == "ok":
            continue
        rel = "/" + str(p.relative_to(ctx.root)) if ctx.is_host else str(p)
        if days < 0:
            title = f"TLS certificate for {label} EXPIRED {-days} day(s) ago"
        else:
            title = f"TLS certificate for {label} expires in {days} day(s)"
        out.append(Finding("certs", sev, title,
                           f"{rel} — expires {not_after.date().isoformat()}; "
                           "services using it will fail TLS after expiry (and may refuse to start).",
                           "Renew it: certbot renew (Let's Encrypt) or reissue from your CA, then reload the service"))
    if truncated:
        out.append(Finding("certs", "info",
                           f"Certificate scan capped at {CERT_SCAN_CAP} files",
                           "Some certificates were not checked.", ""))
    if checked and not any(f.severity in ("warn", "critical") for f in out):
        out.append(Finding("certs", "ok",
                           f"{checked} TLS certificate(s) valid 30+ days "
                           f"(soonest: {soonest[1]} in {soonest[0]}d)"))
    elif not checked and not out:
        out.append(skip("certs", "TLS certificate expiry",
                        "Certificate files found but none could be parsed."))
    return out


# ---------------------------------------------------------------- DKMS modules
def parse_dkms_status(text):
    """Parse `dkms status` output (both old and new formats).

    Old:  nvidia, 535.54.03, 6.8.0-31-generic, x86_64: installed
    New:  nvidia/535.54.03, 6.8.0-31-generic, x86_64: installed
    Added-only (no kernel):  nvidia, 535.54.03: added
    Returns (entries, error_lines); entry = {module, version, kernel, state}.
    """
    entries, errors = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "error" in line.lower():
            errors.append(line)
            continue
        head, sep, state = line.rpartition(":")
        if not sep:
            continue
        state = state.strip().split()[0].lower() if state.strip() else ""
        if state not in ("added", "built", "installed"):
            continue
        parts = [p.strip() for p in head.split(",")]
        module = version = kernel = None
        if "/" in parts[0]:
            module, _, version = parts[0].partition("/")
            rest = parts[1:]
        elif len(parts) >= 2:
            module, version, rest = parts[0], parts[1], parts[2:]
        else:
            continue
        if rest:
            kernel = rest[0]
        entries.append({"module": module, "version": version,
                        "kernel": kernel, "state": state})
    return entries, errors


def check_dkms(ctx):
    if not ctx.is_host and ctx.tools is None:
        return [skip("dkms", "DKMS modules",
                     "Not checked against a fixture root (needs live dkms status).")]
    if not ctx.has_tool("dkms"):
        return [skip("dkms", "DKMS modules", "dkms not installed.")]
    rc, stdout, stderr = ctx.run(["dkms", "status"], timeout=20)
    entries, errors = parse_dkms_status(stdout + "\n" + stderr)
    if rc != 0 and not entries:
        first = (stderr or stdout).strip().splitlines()
        return [Finding("dkms", "warn", "dkms status failed",
                        first[0][:200] if first else f"exit code {rc}",
                        "Run: dkms status — fix the reported problem before rebooting")]
    if not entries and not errors:
        return [skip("dkms", "DKMS modules", "No DKMS modules registered.")]
    out = []
    for err in errors[:3]:
        out.append(Finding("dkms", "warn", "dkms reports an error", err[:200],
                           "Run: dkms status; check /var/lib/dkms/<module>/build/make.log"))
    running = ctx.kernel or platform.release()
    targets = [running]
    boot = ctx.p("boot")
    if boot.is_dir():
        kernels = sorted(p.name[len("vmlinuz-"):] for p in boot.glob("vmlinuz-*")
                         if not p.name.endswith(".old"))
        if kernels and kernels[-1] != running:
            targets.append(kernels[-1])  # pending kernel after reboot
    by_module = {}
    for e in entries:
        by_module.setdefault((e["module"], e["version"]), []).append(e)
    for (module, version), mods in sorted(by_module.items()):
        installed = {e["kernel"] for e in mods if e["state"] == "installed" and e["kernel"]}
        built = {e["kernel"] for e in mods if e["state"] == "built" and e["kernel"]}
        if not installed and not built:
            out.append(Finding("dkms", "warn",
                               f"DKMS module {module}/{version} is only 'added', not built/installed",
                               "It will not load for any kernel after reboot.",
                               f"dkms install {module}/{version} (check the build log if it fails)"))
            continue
        for target in targets:
            if target in installed:
                continue
            label = "running" if target == running else "pending (newest in /boot)"
            if target in built:
                out.append(Finding("dkms", "warn",
                                   f"DKMS module {module}/{version} built but not installed for {label} kernel {target}",
                                   "The driver will be missing after reboot into that kernel.",
                                   f"dkms install {module}/{version} -k {target}"))
            elif installed or built:
                out.append(Finding("dkms", "critical",
                                   f"DKMS module {module}/{version} NOT installed for {label} kernel {target}",
                                   f"Installed only for: {', '.join(sorted(installed | built))}. "
                                   "The driver (GPU/network/VirtualBox...) will break after reboot.",
                                   f"dkms install {module}/{version} -k {target} — if the build fails, "
                                   "fix it or hold the kernel update before rebooting"))
    if not any(f.severity in ("warn", "critical") for f in out):
        names = ", ".join(f"{m}/{v}" for m, v in sorted(by_module))
        out.append(Finding("dkms", "ok",
                           f"DKMS module(s) installed for kernel {running}: {names}"))
    return out


CHECKS = [
    ("fstab", check_fstab),
    ("crypttab", check_crypttab),
    ("boot", check_boot),
    ("efi", check_efi),
    ("disk", check_disk),
    ("storage", check_storage),
    ("systemd", check_systemd),
    ("services", check_services),
    ("ssh", check_ssh),
    ("network", check_network),
    ("certs", check_certs),
    ("dkms", check_dkms),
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

    only = set(args.only.split(",")) if args.only else None
    if only:
        unknown = only - {n for n, _ in CHECKS}
        if unknown:
            ap.error(f"unknown check(s): {','.join(sorted(unknown))} "
                     f"(valid: {','.join(n for n, _ in CHECKS)})")
    ctx = Context(root=Path(args.root))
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

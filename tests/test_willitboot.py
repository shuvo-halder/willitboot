import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import willitboot as w


def make_root(files=None):
    """files: dict relpath -> content (str) ; value None = directory,
    ('link', target) = symlink."""
    tmp = tempfile.mkdtemp()
    root = Path(tmp)
    for rel, content in (files or {}).items():
        p = root / rel
        if content is None:
            p.mkdir(parents=True, exist_ok=True)
        elif isinstance(content, tuple) and content[0] == "link":
            p.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(content[1], p)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
    return root


GOOD_FSTAB = """UUID=root-uuid / ext4 defaults 0 1
UUID=data-uuid /data ext4 defaults,nofail 0 2
"""


def good_root(extra=None):
    files = {
        "etc/fstab": GOOD_FSTAB,
        "dev/disk/by-uuid/root-uuid": ("link", "../../sda1"),
        "dev/disk/by-uuid/data-uuid": ("link", "../../sdb1"),
        "boot/vmlinuz-6.8.0-31-generic": "k",
        "boot/initrd.img-6.8.0-31-generic": "i",
        "boot/grub/grub.cfg": "linux /boot/vmlinuz-6.8.0-31-generic root=UUID=root-uuid\n"
                              "initrd /boot/initrd.img-6.8.0-31-generic\n",
        "etc/hostname": "server1\n",
        "etc/hosts": "127.0.0.1 localhost\n127.0.1.1 server1\n",
        "etc/resolv.conf": "nameserver 1.1.1.1\n",
        "etc/ssh/sshd_config": "PasswordAuthentication no\nPermitRootLogin prohibit-password\n",
        "etc/systemd/system/multi-user.target.wants/ssh.service": ("link", "/lib/systemd/system/ssh.service"),
        "root/.ssh/authorized_keys": "ssh-ed25519 AAAA test\n",
    }
    files.update(extra or {})
    root = make_root(files)
    # Healthy .ssh permissions regardless of the test runner's umask.
    ssh_dir = root / "root/.ssh"
    if ssh_dir.is_dir():
        os.chmod(ssh_dir, 0o700)
        keys = ssh_dir / "authorized_keys"
        if keys.exists():
            os.chmod(keys, 0o600)
    return root


def ctx_for(root, **kw):
    kw.setdefault("disk_usage", lambda p: (100 * 1024**3, 40 * 1024**3, 60 * 1024**3))
    kw.setdefault("statvfs", lambda p: SimpleNamespace(f_files=1000, f_favail=900))
    return w.Context(root=root, **kw)


def severities(findings):
    return [f.severity for f in findings]


class TestFstab(unittest.TestCase):
    def test_good_fstab_ok(self):
        f = w.check_fstab(ctx_for(good_root()))
        self.assertEqual(severities(f), ["ok"])

    def test_missing_root_uuid_critical(self):
        root = good_root({"etc/fstab": "UUID=gone / ext4 defaults 0 1\n"})
        f = w.check_fstab(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_missing_data_no_nofail_critical(self):
        root = good_root({"etc/fstab": GOOD_FSTAB.replace("defaults,nofail", "defaults")
                          .replace("data-uuid", "gone-uuid")})
        f = w.check_fstab(ctx_for(root))
        self.assertIn("critical", severities(f))
        self.assertTrue(any("nofail" in x.fix for x in f))

    def test_missing_data_with_nofail_warn_only(self):
        root = good_root({"etc/fstab": GOOD_FSTAB.replace("data-uuid", "gone-uuid")})
        f = w.check_fstab(ctx_for(root))
        self.assertIn("warn", severities(f))
        self.assertNotIn("critical", severities(f))

    def test_duplicate_mountpoint_warn(self):
        root = good_root({"etc/fstab": GOOD_FSTAB + "UUID=root-uuid /data ext4 defaults 0 2\n"})
        f = w.check_fstab(ctx_for(root))
        self.assertTrue(any("Duplicate" in x.title for x in f))

    def test_no_root_entry_warn(self):
        root = good_root({"etc/fstab": "UUID=data-uuid /data ext4 defaults,nofail 0 2\n"})
        f = w.check_fstab(ctx_for(root))
        self.assertTrue(any("No root" in x.title for x in f))

    def test_missing_fstab_warn(self):
        f = w.check_fstab(ctx_for(make_root()))
        self.assertEqual(severities(f), ["warn"])


class TestBoot(unittest.TestCase):
    def test_good_boot_ok(self):
        f = w.check_boot(ctx_for(good_root()))
        self.assertIn("ok", severities(f))
        self.assertNotIn("critical", severities(f))

    def test_missing_initrd_critical(self):
        root = good_root()
        (root / "boot/initrd.img-6.8.0-31-generic").unlink()
        f = w.check_boot(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_grub_references_missing_kernel_critical(self):
        root = good_root({"boot/grub/grub.cfg":
                          "linux /boot/vmlinuz-9.9.9 root=UUID=x\ninitrd /boot/initrd.img-9.9.9\n"})
        f = w.check_boot(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_no_grub_cfg_warn(self):
        root = good_root()
        (root / "boot/grub/grub.cfg").unlink()
        f = w.check_boot(ctx_for(root))
        self.assertIn("warn", severities(f))


class TestDisk(unittest.TestCase):
    def test_full_disk_critical(self):
        ctx = ctx_for(good_root(),
                      disk_usage=lambda p: (100, 99, 1))
        f = w.check_disk(ctx)
        self.assertIn("critical", severities(f))

    def test_inode_exhaustion_critical(self):
        ctx = ctx_for(good_root(),
                      statvfs=lambda p: SimpleNamespace(f_files=1000, f_favail=10))
        f = w.check_disk(ctx)
        self.assertTrue(any("inode" in x.title for x in f if x.severity == "critical"))

    def test_healthy_disk_ok(self):
        f = w.check_disk(ctx_for(good_root()))
        self.assertTrue(all(s == "ok" for s in severities(f)))


class TestSsh(unittest.TestCase):
    def test_ssh_ok(self):
        f = w.check_ssh(ctx_for(good_root()))
        self.assertNotIn("critical", severities(f))
        self.assertNotIn("warn", severities(f))

    def test_sshd_not_enabled_critical(self):
        root = good_root()
        (root / "etc/systemd/system/multi-user.target.wants/ssh.service").unlink()
        f = w.check_ssh(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_no_keys_no_password_critical(self):
        root = good_root()
        (root / "root/.ssh/authorized_keys").unlink()
        f = w.check_ssh(ctx_for(root))
        self.assertIn("critical", severities(f))


class TestNetworkAndMisc(unittest.TestCase):
    def test_netplan_tab_critical(self):
        root = good_root({"etc/netplan/50-cloud-init.yaml": "network:\n\tethernets:\n"})
        f = w.check_network(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_hostname_not_in_hosts_warn(self):
        root = good_root({"etc/hosts": "127.0.0.1 localhost\n"})
        f = w.check_network(ctx_for(root))
        self.assertIn("warn", severities(f))

    def test_crypttab_missing_uuid_critical(self):
        root = good_root({"etc/crypttab": "cryptroot UUID=gone none luks\n"})
        f = w.check_crypttab(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_reboot_required_info(self):
        root = good_root({"var/run/reboot-required": "",
                          "var/run/reboot-required.pkgs": "linux-image-6.8\n"})
        f = w.check_packages(ctx_for(root))
        self.assertIn("info", severities(f))

    def test_bad_execstart_warn(self):
        root = good_root({
            "etc/systemd/system/myapp.service":
                "[Service]\nExecStart=/opt/myapp/bin/server --port 80\n",
            "etc/systemd/system/multi-user.target.wants/myapp.service":
                ("link", "../myapp.service"),
        })
        f = w.check_systemd(ctx_for(root))
        self.assertTrue(any("ExecStart" in x.title for x in f))


class TestVerdictAndCli(unittest.TestCase):
    def test_verdict_levels(self):
        self.assertEqual(w.verdict([w.Finding("x", "ok", "t")]), ("SAFE TO REBOOT", 0))
        self.assertEqual(w.verdict([w.Finding("x", "warn", "t")])[1], 1)
        self.assertEqual(w.verdict([w.Finding("x", "critical", "t")])[1], 2)
        self.assertEqual(w.verdict([w.Finding("x", "skip", "t")])[1], 0)

    def test_full_run_good_fixture_safe(self):
        findings = w.run_checks(ctx_for(good_root()))
        v, code = w.verdict(findings)
        self.assertEqual(code, 0, w.render(findings, color=False))

    def test_cli_json_and_exit_code(self):
        import io, json
        from contextlib import redirect_stdout
        root = good_root({"etc/fstab": "UUID=gone / ext4 defaults 0 1\n"})
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = w.main(["--json", "--root", str(root), "--only", "fstab"])
        data = json.loads(buf.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(data["verdict"], "DO NOT REBOOT")


class TestEfi(unittest.TestCase):
    def efi_root(self, order=(1, 0), current=1, secure_boot=1, entries=(0, 1)):
        import struct
        root = good_root()
        ev = root / "sys/firmware/efi/efivars"
        ev.mkdir(parents=True)
        g = w.EFI_GUID
        (ev / f"BootOrder-{g}").write_bytes(
            b"\x07\x00\x00\x00" + b"".join(struct.pack("<H", n) for n in order))
        (ev / f"BootCurrent-{g}").write_bytes(
            b"\x07\x00\x00\x00" + struct.pack("<H", current))
        (ev / f"SecureBoot-{g}").write_bytes(b"\x07\x00\x00\x00" + bytes([secure_boot]))
        for n in entries:
            (ev / f"Boot{n:04X}-{g}").write_bytes(b"\x07\x00\x00\x00\x01\x00")
        return root

    def test_legacy_bios_skip_not_failure(self):
        f = w.check_efi(ctx_for(good_root()))
        self.assertEqual(severities(f), ["skip"])

    def test_efi_ok_secure_boot_on(self):
        f = w.check_efi(ctx_for(self.efi_root()))
        self.assertIn("ok", severities(f))
        self.assertTrue(any("Secure Boot is enabled" in x.title for x in f))
        self.assertNotIn("warn", severities(f))
        self.assertNotIn("critical", severities(f))

    def test_secure_boot_off_is_info(self):
        f = w.check_efi(ctx_for(self.efi_root(secure_boot=0)))
        self.assertTrue(any(x.severity == "info" and "disabled" in x.title for x in f))
        self.assertNotIn("critical", severities(f))

    def test_empty_boot_order_critical(self):
        f = w.check_efi(ctx_for(self.efi_root(order=())))
        self.assertIn("critical", severities(f))

    def test_missing_boot_entry_warn(self):
        f = w.check_efi(ctx_for(self.efi_root(entries=(0,))))
        self.assertTrue(any("Boot0001" in x.title and x.severity == "warn" for x in f))

    def test_current_not_in_order_warn(self):
        f = w.check_efi(ctx_for(self.efi_root(order=(0,), current=1)))
        self.assertTrue(any("not in BootOrder" in x.title for x in f))

    def test_efivars_not_mounted_warn(self):
        root = good_root({"sys/firmware/efi": None})
        f = w.check_efi(ctx_for(root))
        self.assertEqual(severities(f), ["warn"])

    def test_parse_helpers(self):
        import struct
        data = b"\x07\x00\x00\x00" + struct.pack("<HH", 3, 1)
        self.assertEqual(w.parse_efi_boot_order(data), [3, 1])
        self.assertEqual(w.parse_efi_boot_order(b""), [])
        self.assertTrue(w.parse_secure_boot(b"\x07\x00\x00\x00\x01"))
        self.assertFalse(w.parse_secure_boot(b"\x07\x00\x00\x00\x00"))
        self.assertIsNone(w.parse_secure_boot(b"\x07\x00"))


PVS_OK = """  PV         VG   Fmt  Attr PSize   PFree
  /dev/sda3  vg0  lvm2 a--  <99.00g <10.00g
  /dev/sdb1  data lvm2 a--  465.76g  100.00g
"""
PVS_MISSING = """  PV         VG   Fmt  Attr PSize   PFree
  /dev/sda3  vg0  lvm2 a--  <99.00g <10.00g
  [unknown]  data lvm2 a-m  465.76g  100.00g
"""
VGS_PARTIAL = """  VG   #PV #LV #SN Attr   VSize   VFree
  vg0    1   2   0 wz--n- <99.00g <10.00g
  data   2   1   0 wz-pn- 564.76g  100.00g
"""
LVS_PARTIAL = """  LV   VG   Attr       LSize   Pool Origin Data%  Meta%  Move Log Cpy%Sync Convert
  root vg0  -wi-ao---- <90.00g
  data data -wi-a---p- 400.00g
"""
ZPOOL_DEGRADED = """  pool: tank
 state: DEGRADED
status: One or more devices has experienced an unrecoverable error.
  scan: resilver in progress
config:

        NAME        STATE     READ WRITE CKSUM
        tank        DEGRADED     0     0     0
          raidz1-0  DEGRADED     0     0     0
            sda     ONLINE       0     0     0
            sdb     FAULTED      0     0     0  too many errors

errors: No known data errors
"""
ZPOOL_OK = """  pool: tank
 state: ONLINE
  scan: scrub repaired 0B in 00:10:00 with 0 errors
config:
        NAME  STATE  READ WRITE CKSUM
        tank  ONLINE     0     0     0

errors: No known data errors
"""


class TestStorage(unittest.TestCase):
    def test_parse_pvs(self):
        self.assertEqual([p["missing"] for p in w.parse_pvs(PVS_OK)], [False, False])
        missing = w.parse_pvs(PVS_MISSING)
        self.assertTrue(missing[1]["missing"])
        self.assertEqual(missing[1]["vg"], "data")

    def test_parse_vgs_partial(self):
        vgs = w.parse_vgs(VGS_PARTIAL)
        self.assertFalse(vgs[0]["partial"])
        self.assertTrue(vgs[1]["partial"])

    def test_parse_lvs_partial(self):
        lvs = w.parse_lvs(LVS_PARTIAL)
        self.assertFalse(lvs[0]["partial"])
        self.assertTrue(lvs[1]["partial"])

    def test_parse_zpool_status(self):
        pools = w.parse_zpool_status(ZPOOL_DEGRADED)
        self.assertEqual(pools[0]["pool"], "tank")
        self.assertEqual(pools[0]["state"], "DEGRADED")
        self.assertEqual(w.parse_zpool_status(ZPOOL_OK)[0]["state"], "ONLINE")

    def storage_ctx(self, outputs):
        def runner(argv, timeout):
            return outputs.get(argv[0], (0, "", ""))
        return ctx_for(good_root(), runner=runner,
                       tools={"pvs", "vgs", "lvs", "zpool"})

    def test_storage_missing_pv_critical(self):
        ctx = self.storage_ctx({"pvs": (0, PVS_MISSING, ""),
                                "vgs": (0, VGS_PARTIAL, ""),
                                "lvs": (0, LVS_PARTIAL, ""),
                                "zpool": (0, ZPOOL_OK, "")})
        f = w.check_storage(ctx)
        self.assertIn("critical", severities(f))
        self.assertTrue(any("partial" in x.title for x in f))

    def test_storage_zfs_degraded_warn(self):
        ctx = self.storage_ctx({"pvs": (0, PVS_OK, ""), "vgs": (0, "", ""),
                                "lvs": (0, "", ""), "zpool": (0, ZPOOL_DEGRADED, "")})
        f = w.check_storage(ctx)
        self.assertIn("warn", severities(f))
        self.assertNotIn("critical", severities(f))

    def test_storage_zfs_faulted_critical(self):
        ctx = self.storage_ctx({"zpool": (0, ZPOOL_DEGRADED.replace("DEGRADED", "FAULTED", 1), "")})
        ctx.tools = {"zpool"}
        f = w.check_storage(ctx)
        self.assertIn("critical", severities(f))

    def test_storage_healthy_ok(self):
        ctx = self.storage_ctx({"pvs": (0, PVS_OK, ""), "vgs": (0, "", ""),
                                "lvs": (0, "", ""), "zpool": (0, ZPOOL_OK, "")})
        f = w.check_storage(ctx)
        self.assertEqual(severities(f), ["ok"])

    def test_storage_fixture_skip(self):
        f = w.check_storage(ctx_for(good_root()))
        self.assertEqual(severities(f), ["skip"])

    def test_mdadm_degraded_warn(self):
        root = good_root({"proc/mdstat":
                          "md0 : active raid1 sda1[0] sdb1[1](F)\n"
                          "      1048576 blocks [2/1] [U_]\n"})
        f = w.check_storage(ctx_for(root))
        self.assertIn("warn", severities(f))


class TestCerts(unittest.TestCase):
    def test_classify_expiry(self):
        import datetime
        now = datetime.datetime(2026, 12, 23, tzinfo=datetime.timezone.utc)
        for days, sev in ((-5, "critical"), (0, "critical"), (6, "critical"),
                          (7, "warn"), (29, "warn"), (30, "ok"), (90, "ok")):
            got, left = w.classify_cert_expiry(
                now + datetime.timedelta(days=days), now)
            self.assertEqual(got, sev, days)
            self.assertEqual(left, days)

    def make_cert(self, root, rel, days, cn="example.com"):
        import shutil, subprocess
        if not shutil.which("openssl"):
            self.skipTest("openssl not available")
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        key = root / "tmp-key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", str(key), "-out", str(p), "-days", str(days),
                        "-nodes", "-subj", f"/CN={cn}"],
                       check=True, capture_output=True)
        key.unlink()
        return p

    def test_cert_expiring_soon_warn(self):
        root = good_root()
        self.make_cert(root, "etc/letsencrypt/live/example.com/cert.pem", 10)
        # fullchain duplicate + privkey must not double-count
        (root / "etc/letsencrypt/live/example.com/fullchain.pem").write_text(
            (root / "etc/letsencrypt/live/example.com/cert.pem").read_text())
        f = w.check_certs(ctx_for(root))
        self.assertEqual(severities(f), ["warn"])
        self.assertIn("example.com", f[0].title)

    def test_cert_valid_ok(self):
        root = good_root()
        self.make_cert(root, "etc/nginx/ssl/site.crt", 90)
        f = w.check_certs(ctx_for(root))
        self.assertEqual(severities(f), ["ok"])

    def test_no_certs_skip(self):
        f = w.check_certs(ctx_for(good_root()))
        self.assertEqual(severities(f), ["skip"])

    def test_ca_symlinks_skipped(self):
        root = good_root()
        self.make_cert(root, "etc/ssl/certs/local.pem", 90)
        os.symlink("local.pem", root / "etc/ssl/certs/abc123.0")
        files, truncated = w.find_cert_files(ctx_for(root))
        self.assertEqual(len(files), 1)
        self.assertFalse(truncated)


class TestNetplan(unittest.TestCase):
    GOOD = """network:
  version: 2
  renderer: networkd
  ethernets:
    eth0:
      dhcp4: true
    eth1:
      dhcp4: false
      addresses: [10.0.0.2/24]
"""

    def test_good_netplan_clean(self):
        self.assertEqual(w.parse_netplan(self.GOOD, "50.yaml"), [])

    def test_duplicate_key_warn(self):
        text = self.GOOD + "  ethernets:\n    eth2:\n      dhcp4: true\n"
        f = w.parse_netplan(text, "50.yaml")
        self.assertTrue(any("Duplicate key 'ethernets'" in x.title for x in f))

    def test_same_key_different_parent_ok(self):
        # dhcp4 under eth0 and eth1 is not a duplicate
        f = w.parse_netplan(self.GOOD, "50.yaml")
        self.assertFalse(any("Duplicate" in x.title for x in f))

    def test_bad_renderer_critical(self):
        f = w.parse_netplan(self.GOOD.replace("networkd", "systemd-networkd"), "50.yaml")
        self.assertIn("critical", severities(f))

    def test_networkmanager_renderer_ok(self):
        f = w.parse_netplan(self.GOOD.replace("networkd", "NetworkManager"), "50.yaml")
        self.assertEqual(f, [])

    def test_missing_network_key_warn(self):
        f = w.parse_netplan("ethernets:\n  eth0:\n    dhcp4: true\n", "50.yaml")
        self.assertIn("warn", severities(f))

    def test_netplan_via_check_network(self):
        root = good_root({"etc/netplan/50.yaml": self.GOOD.replace("networkd", "bogus")})
        f = w.check_network(ctx_for(root))
        self.assertIn("critical", severities(f))


ESP_ENTRY = """title Ubuntu
linux /vmlinuz-6.8.0-31-generic
initrd /initrd.img-6.8.0-31-generic
options root=UUID=root-uuid ro
"""


def esp_root(extra=None):
    files = {
        "boot/efi/loader/loader.conf": "default ubuntu.conf\ntimeout 3\n",
        "boot/efi/loader/entries/ubuntu.conf": ESP_ENTRY,
        "boot/efi/vmlinuz-6.8.0-31-generic": "k",
        "boot/efi/initrd.img-6.8.0-31-generic": "i",
    }
    files.update(extra or {})
    return good_root(files)


class TestSystemdBootEsp(unittest.TestCase):
    def test_healthy_esp_ok(self):
        f = w.check_efi(ctx_for(esp_root()))
        self.assertIn("ok", severities(f))
        self.assertNotIn("warn", severities(f))
        self.assertNotIn("critical", severities(f))

    def test_missing_initrd_on_esp_critical(self):
        root = esp_root()
        (root / "boot/efi/initrd.img-6.8.0-31-generic").unlink()
        f = w.check_efi(ctx_for(root))
        self.assertTrue(any(x.severity == "critical" and "initrd" in x.title for x in f))

    def test_missing_kernel_on_esp_critical(self):
        root = esp_root()
        (root / "boot/efi/vmlinuz-6.8.0-31-generic").unlink()
        f = w.check_efi(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_default_entry_missing_warn(self):
        root = esp_root({"boot/efi/loader/loader.conf": "default gone.conf\n"})
        f = w.check_efi(ctx_for(root))
        self.assertTrue(any("default" in x.title and x.severity == "warn" for x in f))

    def test_default_pattern_and_saved_ok(self):
        for default in ("ubuntu*", "@saved", "ubuntu"):
            root = esp_root({"boot/efi/loader/loader.conf": f"default {default}\n"})
            f = w.check_efi(ctx_for(root))
            self.assertNotIn("warn", severities(f), default)

    def test_empty_entries_dir_warn(self):
        root = good_root({"boot/efi/loader/entries": None})
        f = w.check_efi(ctx_for(root))
        self.assertIn("warn", severities(f))

    def test_esp_almost_full_critical(self):
        ctx = ctx_for(esp_root(),
                      disk_usage=lambda p: (512 * 1024**2, 507 * 1024**2, 5 * 1024**2))
        f = w.check_efi(ctx)
        self.assertTrue(any(x.severity == "critical" and "ESP" in x.title for x in f))

    def test_esp_low_space_warn(self):
        ctx = ctx_for(esp_root(),
                      disk_usage=lambda p: (512 * 1024**2, 482 * 1024**2, 30 * 1024**2))
        f = w.check_efi(ctx)
        self.assertTrue(any(x.severity == "warn" and "ESP" in x.title for x in f))
        self.assertNotIn("critical", severities(f))

    def test_esp_wrong_fstype_warn(self):
        root = esp_root({"proc/mounts": "/dev/sda1 /boot/efi ext4 rw 0 0\n"})
        f = w.check_efi(ctx_for(root))
        self.assertTrue(any("not vfat" in x.title for x in f))

    def test_esp_vfat_ok(self):
        root = esp_root({"proc/mounts": "/dev/sda1 /boot/efi vfat rw 0 0\n"})
        f = w.check_efi(ctx_for(root))
        self.assertNotIn("warn", severities(f))

    def test_no_esp_no_efi_skip(self):
        f = w.check_efi(ctx_for(good_root()))
        self.assertEqual(severities(f), ["skip"])

    def test_parse_loader_entry(self):
        e = w.parse_loader_entry(ESP_ENTRY + "initrd /microcode.img\n")
        self.assertEqual(e["title"], "Ubuntu")
        self.assertEqual(e["linux"], "/vmlinuz-6.8.0-31-generic")
        self.assertEqual(len(e["initrd"]), 2)


DKMS_OK = "nvidia/535.54.03, 6.8.0-31-generic, x86_64: installed\n"
DKMS_OLD_FORMAT = "virtualbox, 7.0.16, 6.8.0-31-generic, x86_64: installed\n"


class TestDkms(unittest.TestCase):
    def dkms_ctx(self, output, kernel="6.8.0-31-generic", root=None, rc=0, stderr=""):
        return ctx_for(root or good_root(),
                       runner=lambda argv, timeout: (rc, output, stderr),
                       tools={"dkms"}, kernel=kernel)

    def test_parse_new_and_old_format(self):
        entries, errors = w.parse_dkms_status(DKMS_OK + DKMS_OLD_FORMAT)
        self.assertEqual(errors, [])
        self.assertEqual(entries[0]["module"], "nvidia")
        self.assertEqual(entries[0]["kernel"], "6.8.0-31-generic")
        self.assertEqual(entries[1]["module"], "virtualbox")
        self.assertEqual(entries[1]["version"], "7.0.16")

    def test_parse_added_only(self):
        entries, _ = w.parse_dkms_status("nvidia, 535.54.03: added\n")
        self.assertIsNone(entries[0]["kernel"])
        self.assertEqual(entries[0]["state"], "added")

    def test_installed_for_running_kernel_ok(self):
        f = w.check_dkms(self.dkms_ctx(DKMS_OK))
        self.assertEqual(severities(f), ["ok"])

    def test_not_installed_for_running_kernel_critical(self):
        f = w.check_dkms(self.dkms_ctx(
            "nvidia/535.54.03, 6.5.0-14-generic, x86_64: installed\n"))
        self.assertIn("critical", severities(f))
        self.assertTrue(any("dkms install" in x.fix for x in f))

    def test_not_installed_for_pending_kernel_critical(self):
        # running 6.8 (module ok), but /boot has newer 6.9 pending
        root = good_root({"boot/vmlinuz-6.9.0-1-generic": "k",
                          "boot/initrd.img-6.9.0-1-generic": "i"})
        f = w.check_dkms(self.dkms_ctx(DKMS_OK, root=root))
        self.assertTrue(any(x.severity == "critical" and "pending" in x.title for x in f))

    def test_added_only_warn(self):
        f = w.check_dkms(self.dkms_ctx("nvidia, 535.54.03: added\n"))
        self.assertEqual(severities(f), ["warn"])

    def test_built_not_installed_warn(self):
        f = w.check_dkms(self.dkms_ctx(
            "nvidia/535.54.03, 6.8.0-31-generic, x86_64: built\n"))
        self.assertEqual(severities(f), ["warn"])

    def test_error_line_warn(self):
        f = w.check_dkms(self.dkms_ctx(
            DKMS_OK, stderr="Error! Bad return status for module build on kernel: 6.8.0-31-generic\n"))
        self.assertIn("warn", severities(f))

    def test_no_modules_skip(self):
        f = w.check_dkms(self.dkms_ctx(""))
        self.assertEqual(severities(f), ["skip"])

    def test_no_dkms_tool_skip(self):
        ctx = ctx_for(good_root(), tools=set(), kernel="6.8.0-31-generic")
        f = w.check_dkms(ctx)
        self.assertEqual(severities(f), ["skip"])

    def test_fixture_root_skip(self):
        f = w.check_dkms(ctx_for(good_root()))
        self.assertEqual(severities(f), ["skip"])


LVS_THIN = """  pool0 vg0 thin-pool 92.50 45.00
  data  vg0 linear
  root  vg0 linear
"""


class TestThinPool(unittest.TestCase):
    def test_parse_thin_only(self):
        pools = w.parse_lvs_thin(LVS_THIN)
        self.assertEqual(len(pools), 1)
        self.assertEqual(pools[0]["lv"], "pool0")
        self.assertEqual(pools[0]["data_percent"], 92.50)
        self.assertEqual(pools[0]["metadata_percent"], 45.00)

    def test_parse_blank_percents(self):
        pools = w.parse_lvs_thin("  pool0 vg0 thin-pool\n")
        self.assertIsNone(pools[0]["data_percent"])

    def thin_ctx(self, thin_output):
        def runner(argv, timeout):
            if argv[0] == "lvs" and "--noheadings" in argv:
                return (0, thin_output, "")
            return {"pvs": (0, PVS_OK, ""), "vgs": (0, "", ""),
                    "lvs": (0, "", ""), "zpool": (0, ZPOOL_OK, "")}[argv[0]]
        return ctx_for(good_root(), runner=runner,
                       tools={"pvs", "vgs", "lvs", "zpool"})

    def test_data_warn_and_meta_ok(self):
        f = w.check_storage(self.thin_ctx(LVS_THIN))
        self.assertTrue(any("thin pool" in x.title and x.severity == "warn" for x in f))
        self.assertNotIn("critical", severities(f))

    def test_data_critical(self):
        f = w.check_storage(self.thin_ctx("  pool0 vg0 thin-pool 99.10 10.00\n"))
        self.assertIn("critical", severities(f))

    def test_metadata_critical(self):
        f = w.check_storage(self.thin_ctx("  pool0 vg0 thin-pool 50.00 96.00\n"))
        self.assertTrue(any("metadata" in x.title and x.severity == "critical" for x in f))

    def test_metadata_warn(self):
        f = w.check_storage(self.thin_ctx("  pool0 vg0 thin-pool 50.00 85.00\n"))
        self.assertTrue(any("metadata" in x.title and x.severity == "warn" for x in f))

    def test_healthy_thin_pool_ok(self):
        f = w.check_storage(self.thin_ctx("  pool0 vg0 thin-pool 40.00 10.00\n"))
        self.assertEqual(severities(f), ["ok"])


ZPOOL_LIST_OK = "tank\t1099511627776\t329853488332\t769658139443\t30\t12\tONLINE\n"
ZPOOL_LIST_FULL = "tank\t1099511627776\t1084479242240\t15032385536\t99\t85\tONLINE\n"
ZFS_LIST_OK = ("tank\t329853488332\t769658139443\t102400\t1073741824\t/tank\n"
               "tank/data\t200000000000\t769658139443\t199000000000\t536870912\t/tank/data\n")
# snapshots hold ~40% of alloc (alloc=329853488332), dataset nearly out of avail
ZFS_LIST_SNAP_HEAVY = (
    "tank\t329853488332\t769658139443\t102400\t100000000000\t/tank\n"
    "tank/data\t200000000000\t1000000000\t199000000000\t32000000000\t/tank/data\n")


class TestZfsSpace(unittest.TestCase):
    def test_parse_zpool_list(self):
        pools = w.parse_zpool_list(ZPOOL_LIST_OK)
        self.assertEqual(len(pools), 1)
        self.assertEqual(pools[0]["pool"], "tank")
        self.assertEqual(pools[0]["cap"], 30)
        self.assertEqual(pools[0]["frag"], 12)
        self.assertEqual(pools[0]["health"], "ONLINE")

    def test_parse_zpool_list_garbage_ignored(self):
        self.assertEqual(w.parse_zpool_list(ZPOOL_OK), [])
        self.assertEqual(w.parse_zpool_list(""), [])
        frag_dash = w.parse_zpool_list("tank\t1000\t100\t900\t10\t-\tONLINE\n")
        self.assertIsNone(frag_dash[0]["frag"])

    def test_parse_zfs_list(self):
        ds = w.parse_zfs_list(ZFS_LIST_OK)
        self.assertEqual([d["name"] for d in ds], ["tank", "tank/data"])
        self.assertEqual(ds[1]["pool"], "tank")
        self.assertEqual(ds[1]["usedbysnapshots"], 536870912)
        self.assertEqual(w.parse_zfs_list("garbage line\n"), [])

    def zfs_ctx(self, pool_list=ZPOOL_LIST_OK, zfs_list=ZFS_LIST_OK, tools=None):
        def runner(argv, timeout):
            if argv[:2] == ["zpool", "status"]:
                return (0, ZPOOL_OK, "")
            if argv[:2] == ["zpool", "list"]:
                return (0, pool_list, "")
            if argv[:2] == ["zfs", "list"]:
                return (0, zfs_list, "")
            return (0, "", "")
        return ctx_for(good_root(), runner=runner,
                       tools=tools if tools is not None else {"zpool", "zfs"})

    def test_healthy_zfs_space_ok(self):
        f = w.check_storage(self.zfs_ctx())
        self.assertEqual(severities(f), ["ok"])

    def test_pool_nearly_full_critical_and_frag_warn(self):
        f = w.check_storage(self.zfs_ctx(pool_list=ZPOOL_LIST_FULL))
        self.assertTrue(any("99% full" in x.title and x.severity == "critical" for x in f))
        self.assertTrue(any("fragmentation" in x.title and x.severity == "warn" for x in f))

    def test_pool_90_percent_warn(self):
        full90 = ZPOOL_LIST_OK.replace("\t30\t", "\t92\t")
        f = w.check_storage(self.zfs_ctx(pool_list=full90))
        self.assertTrue(any("92% full" in x.title and x.severity == "warn" for x in f))
        self.assertNotIn("critical", severities(f))

    def test_snapshot_heavy_and_dataset_avail_warn(self):
        f = w.check_storage(self.zfs_ctx(zfs_list=ZFS_LIST_SNAP_HEAVY))
        self.assertTrue(any("Snapshots hold" in x.title and x.severity == "warn" for x in f))
        self.assertTrue(any("almost no space" in x.title and x.severity == "warn" for x in f))
        self.assertNotIn("critical", severities(f))

    def test_no_zfs_tool_still_checks_pool_capacity(self):
        f = w.check_storage(self.zfs_ctx(pool_list=ZPOOL_LIST_FULL, tools={"zpool"}))
        self.assertIn("critical", severities(f))

    def test_no_zpool_tool_skips(self):
        f = w.check_storage(self.zfs_ctx(tools=set()))
        self.assertEqual(severities(f), ["skip"])


def make_pe(sections, pad_to=0):
    """Minimal PE image bytes with the given section names (test fixture)."""
    import struct as _s
    pe_off = 0x80
    opt_size = 240
    header = bytearray(pe_off + 4 + 20 + opt_size + len(sections) * 40)
    header[0:2] = b"MZ"
    _s.pack_into("<I", header, 0x3C, pe_off)
    header[pe_off:pe_off + 4] = b"PE\0\0"
    _s.pack_into("<H", header, pe_off + 4 + 2, len(sections))
    _s.pack_into("<H", header, pe_off + 4 + 16, opt_size)
    table = pe_off + 4 + 20 + opt_size
    for i, name in enumerate(sections):
        raw = name.encode()[:8]
        header[table + i * 40:table + i * 40 + len(raw)] = raw
    data = bytes(header)
    if pad_to > len(data):
        data += b"\0" * (pad_to - len(data))
    return data


def uki_root(uki_bytes=None, extra=None, name="ubuntu-6.8.0.efi"):
    root = esp_root(extra)
    uki_dir = root / "boot/efi/EFI/Linux"
    uki_dir.mkdir(parents=True, exist_ok=True)
    if uki_bytes is not None:
        (uki_dir / name).write_bytes(uki_bytes)
    return root


GOOD_UKI = make_pe([".text", ".osrel", ".cmdline", ".linux", ".initrd"],
                   pad_to=8 * 1024 * 1024)


class TestUki(unittest.TestCase):
    def test_parse_pe_sections(self):
        self.assertEqual(w.parse_pe_sections(GOOD_UKI),
                         [".text", ".osrel", ".cmdline", ".linux", ".initrd"])
        self.assertIsNone(w.parse_pe_sections(b"not a pe file at all......"))
        self.assertIsNone(w.parse_pe_sections(b""))
        self.assertIsNone(w.parse_pe_sections(b"MZ" + b"\0" * 10))

    def test_healthy_uki_ok(self):
        f = w.check_efi(ctx_for(uki_root(GOOD_UKI)))
        self.assertTrue(any("UKI" in x.title and x.severity == "ok" for x in f))
        self.assertNotIn("warn", severities(f))
        self.assertNotIn("critical", severities(f))

    def test_empty_uki_critical(self):
        f = w.check_efi(ctx_for(uki_root(b"")))
        self.assertTrue(any("empty" in x.title and x.severity == "critical" for x in f))

    def test_non_pe_uki_critical(self):
        f = w.check_efi(ctx_for(uki_root(b"#!/bin/sh\necho not a uki\n" * 100)))
        self.assertTrue(any("not a valid EFI" in x.title and x.severity == "critical"
                            for x in f))

    def test_uki_missing_kernel_critical(self):
        bad = make_pe([".text", ".cmdline", ".initrd"], pad_to=8 * 1024 * 1024)
        f = w.check_efi(ctx_for(uki_root(bad)))
        self.assertTrue(any("no .linux" in x.title and x.severity == "critical" for x in f))

    def test_uki_missing_initrd_and_cmdline_warn(self):
        bad = make_pe([".text", ".linux"], pad_to=8 * 1024 * 1024)
        f = w.check_efi(ctx_for(uki_root(bad)))
        self.assertTrue(any("no .initrd" in x.title and x.severity == "warn" for x in f))
        self.assertTrue(any("no .cmdline" in x.title and x.severity == "warn" for x in f))
        self.assertNotIn("critical", severities(f))

    def test_uki_only_esp_no_empty_entries_warn(self):
        # No loader entries at all, but a UKI to auto-discover: not a warning.
        root = good_root()
        uki_dir = root / "boot/efi/EFI/Linux"
        uki_dir.mkdir(parents=True)
        (root / "boot/efi/loader/entries").mkdir(parents=True)
        (uki_dir / "ubuntu.efi").write_bytes(GOOD_UKI)
        f = w.check_efi(ctx_for(root))
        self.assertNotIn("warn", severities(f))
        self.assertTrue(any("UKI" in x.title and x.severity == "ok" for x in f))

    def test_loader_entry_referencing_uki_verified_once(self):
        entry = "title Ubuntu UKI\nefi /EFI/Linux/ubuntu-6.8.0.efi\n"
        root = uki_root(b"", extra={
            "boot/efi/loader/entries/ubuntu.conf": entry})
        f = w.check_efi(ctx_for(root))
        empties = [x for x in f if "empty (0 bytes)" in x.title]
        self.assertEqual(len(empties), 1)

    def test_default_matching_uki_name_ok(self):
        root = uki_root(GOOD_UKI, extra={
            "boot/efi/loader/loader.conf": "default ubuntu-6.8.0.efi\n"})
        f = w.check_efi(ctx_for(root))
        self.assertNotIn("warn", severities(f))

    def test_no_uki_no_uki_finding(self):
        f = w.check_efi(ctx_for(esp_root()))
        self.assertFalse(any("UKI" in x.title for x in f))


if __name__ == "__main__":
    unittest.main()


class TestConfig(unittest.TestCase):
    def test_disable_and_ignore_and_threshold(self):
        root = good_root({"etc/willitboot.conf":
                          "[checks]\ndisable = ssh\n"
                          "[ignore]\npatterns = duplicate mountpoint\n"
                          "[thresholds]\ndisk_warn = 30\n"})
        ctx = ctx_for(root)
        f = w.run_checks(ctx, only={"ssh", "disk", "fstab"})
        self.assertFalse(any(x.check == "ssh" for x in f))
        self.assertTrue(any("disabled by config" in x.title for x in f))
        self.assertTrue(any(x.check == "disk" and x.severity == "warn" for x in f))

    def test_ignore_downgrades(self):
        root = good_root({"etc/fstab": GOOD_FSTAB + "UUID=root-uuid /data ext4 defaults 0 2\n",
                          "etc/willitboot.conf": "[ignore]\npatterns = Duplicate mountpoint\n"})
        f = w.run_checks(ctx_for(root), only={"fstab"})
        dup = [x for x in f if "Duplicate" in x.title]
        self.assertEqual(dup[0].severity, "info")
        self.assertIn("ignored via config", dup[0].detail)

    def test_invalid_config_warns_not_crashes(self):
        root = good_root({"etc/willitboot.conf": "not [ini at all\n"})
        f = w.run_checks(ctx_for(root), only={"fstab"})
        self.assertTrue(any(x.check == "config" and x.severity == "warn" for x in f))

    def test_unknown_check_and_threshold_warn(self):
        root = good_root({"etc/willitboot.conf":
                          "[checks]\ndisable = nope\n[thresholds]\nbogus = 1\ndisk_warn = abc\n"})
        f = w.load_config(ctx_for(root))
        self.assertEqual(severities(f).count("warn"), 3)

    def test_explicit_missing_config_warn(self):
        ctx = ctx_for(good_root(), config_path="/nonexistent/willitboot.conf")
        f = w.load_config(ctx)
        self.assertEqual(severities(f), ["warn"])

    def test_cert_threshold_wired(self):
        import datetime
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        exp = now + datetime.timedelta(days=20)
        self.assertEqual(w.classify_cert_expiry(exp, now)[0], "warn")
        self.assertEqual(w.classify_cert_expiry(exp, now, warn_days=10)[0], "ok")


class TestSecurity(unittest.TestCase):
    def test_skip_when_no_mac(self):
        f = w.check_security(ctx_for(make_root()))
        self.assertEqual(severities(f), ["skip"])

    def test_autorelabel_warn(self):
        root = make_root({".autorelabel": "",
                          "etc/selinux/config": "SELINUX=enforcing\n"})
        f = w.check_security(ctx_for(root))
        self.assertTrue(any("autorelabel" in x.title and x.severity == "warn" for x in f))

    def test_selinux_mismatch_warn(self):
        root = make_root({"etc/selinux/config": "SELINUX=enforcing\n",
                          "sys/fs/selinux/enforce": "0\n"})
        f = w.check_security(ctx_for(root))
        self.assertTrue(any("permissive" in x.title and x.severity == "warn" for x in f))

    def test_selinux_ok(self):
        root = make_root({"etc/selinux/config": "SELINUX=enforcing\n",
                          "sys/fs/selinux/enforce": "1\n"})
        self.assertEqual(severities(w.check_security(ctx_for(root))), ["ok"])

    def test_apparmor_not_enabled_warn(self):
        root = make_root({"etc/apparmor.d/usr.bin.foo": "profile {}",
                          "lib/systemd/system/apparmor.service": "[Unit]\n"})
        f = w.check_security(ctx_for(root))
        self.assertTrue(any("not enabled" in x.title for x in f))

    def test_apparmor_enabled_ok_and_parser(self):
        root = make_root({"etc/apparmor.d/usr.bin.foo": "profile {}",
                          "etc/systemd/system/multi-user.target.wants/apparmor.service":
                          ("link", "/lib/systemd/system/apparmor.service")})
        self.assertIn("ok", severities(w.check_security(ctx_for(root))))
        counts = w.parse_aa_status("10 profiles are loaded.\n8 profiles are in enforce mode.\n"
                                   "2 profiles are in complain mode.\n")
        self.assertEqual(counts, {"loaded": 10, "enforce": 8, "complain": 2})


class TestTime(unittest.TestCase):
    def test_skip(self):
        self.assertEqual(severities(w.check_time(ctx_for(make_root()))), ["skip"])

    def test_config_but_not_enabled_warn(self):
        root = make_root({"etc/chrony/chrony.conf": "pool pool.ntp.org iburst\n"})
        f = w.check_time(ctx_for(root))
        self.assertTrue(any(x.severity == "warn" for x in f))

    def test_enabled_ok(self):
        root = make_root({"etc/chrony/chrony.conf": "server time.example.com\n",
                          "etc/systemd/system/multi-user.target.wants/chrony.service":
                          ("link", "/lib/systemd/system/chrony.service")})
        f = w.check_time(ctx_for(root))
        self.assertIn("ok", severities(f))
        self.assertNotIn("warn", severities(f))

    def test_not_synchronized_warn_via_runner(self):
        root = make_root({"etc/systemd/timesyncd.conf": "[Time]\nNTP=time.example.com\n",
                          "etc/systemd/system/multi-user.target.wants/systemd-timesyncd.service":
                          ("link", "/lib/systemd/system/systemd-timesyncd.service")})
        def runner(argv, timeout=10):
            if argv[0] == "timedatectl":
                return 0, "System clock synchronized: no\nRTC in local TZ: no\n", ""
            return 1, "disabled\n", ""
        f = w.check_time(ctx_for(root, runner=runner, tools={"timedatectl", "systemctl"}))
        self.assertTrue(any("NOT synchronized" in x.title for x in f))


class TestSwap(unittest.TestCase):
    def test_no_swap_info(self):
        f = w.check_swap(ctx_for(good_root()))
        self.assertIn("info", severities(f))

    def test_missing_swap_uuid_critical(self):
        root = good_root({"etc/fstab": GOOD_FSTAB + "UUID=gone-swap none swap sw 0 0\n",
                          "dev/disk/by-uuid/.keep": ""})
        f = w.check_swap(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_missing_swap_file_warn(self):
        root = good_root({"etc/fstab": GOOD_FSTAB + "/swapfile none swap sw 0 0\n"})
        f = w.check_swap(ctx_for(root))
        self.assertTrue(any("Swap file" in x.title and x.severity == "warn" for x in f))

    def test_healthy_swap_ok(self):
        root = good_root({"etc/fstab": GOOD_FSTAB + "/swapfile none swap sw 0 0\n",
                          "swapfile": "x",
                          "proc/swaps": "Filename Type Size Used Priority\n/swapfile file 100 0 -2\n"})
        f = w.check_swap(ctx_for(root))
        self.assertIn("ok", severities(f))
        self.assertNotIn("warn", severities(f))

    def test_configured_not_active_warn_and_zram_info(self):
        root = good_root({"etc/fstab": GOOD_FSTAB + "/swapfile none swap sw 0 0\n",
                          "swapfile": "x",
                          "proc/swaps": "Filename Type Size Used Priority\n/dev/zram0 partition 100 0 100\n",
                          "proc/sys/vm/swappiness": "100\n"})
        f = w.check_swap(ctx_for(root))
        self.assertTrue(any("not active" in x.title for x in f))
        self.assertTrue(any("zram" in x.title for x in f))
        self.assertTrue(any("swappiness=100" in x.title for x in f))


class TestRaidconf(unittest.TestCase):
    def test_skip(self):
        self.assertEqual(severities(w.check_raidconf(ctx_for(make_root()))), ["skip"])

    def test_arrays_without_conf_warn(self):
        root = make_root({"proc/mdstat": "md0 : active raid1 sda1[0] sdb1[1]\n"})
        self.assertIn("warn", severities(w.check_raidconf(ctx_for(root))))

    def test_mdadm_conf_ok_and_parser(self):
        root = make_root({"etc/mdadm.conf":
                          "DEVICE partitions\nARRAY /dev/md0 UUID=aaaa:bbbb:cccc:dddd\n"})
        self.assertIn("ok", severities(w.check_raidconf(ctx_for(root))))
        arrays, devices = w.parse_mdadm_conf("ARRAY /dev/md0 UUID=aa:bb\nDEVICE partitions\n")
        self.assertEqual(arrays[0]["uuid"], "aabb")
        self.assertEqual(devices, ["partitions"])

    def test_stale_array_warn_via_runner(self):
        root = make_root({"etc/mdadm.conf": "ARRAY /dev/md0 UUID=aaaa:bbbb\n"})
        def runner(argv, timeout=10):
            return 0, "ARRAY /dev/md0 metadata=1.2 UUID=cccc:dddd\n", ""
        f = w.check_raidconf(ctx_for(root, runner=runner, tools={"mdadm"}))
        self.assertTrue(any("not found" in x.title for x in f))

    def test_lvm_filter_reject_warn(self):
        root = make_root({"etc/lvm/lvm.conf":
                          'global_filter = [ "r|/dev/sd.*|", "a|.*|" ]\n'})
        f = w.check_raidconf(ctx_for(root))
        self.assertTrue(any("filter rejects" in x.title for x in f))


class TestBootdeps(unittest.TestCase):
    def test_skip(self):
        self.assertEqual(severities(w.check_bootdeps(ctx_for(make_root()))), ["skip"])

    def test_mount_missing_device_critical(self):
        root = make_root({"etc/systemd/system/boot.mount":
                          "[Mount]\nWhat=/dev/disk/by-uuid/gone\nWhere=/boot\n",
                          "dev/disk/by-uuid/.keep": ""})
        # /dev/disk/by-uuid/gone path check
        f = w.check_bootdeps(ctx_for(root))
        self.assertIn("critical", severities(f))

    def test_network_online_without_wait_warn(self):
        root = make_root({"etc/systemd/system/app.service":
                          "[Unit]\nWants=network-online.target\nAfter=network-online.target\n"
                          "[Service]\nExecStart=/bin/true\n"})
        f = w.check_bootdeps(ctx_for(root))
        self.assertTrue(any("network-online" in x.title and x.severity == "warn" for x in f))

    def test_healthy_ok_and_graphical_info(self):
        root = make_root({"etc/systemd/system/app.service":
                          "[Unit]\nAfter=network.target\n[Service]\nExecStart=/bin/true\n",
                          "etc/systemd/system/default.target":
                          ("link", "/lib/systemd/system/graphical.target")})
        f = w.check_bootdeps(ctx_for(root))
        self.assertIn("ok", severities(f))
        self.assertTrue(any("graphical" in x.title for x in f))


class TestFix(unittest.TestCase):
    def test_ssh_not_enabled_has_fix_cmd(self):
        root = good_root()
        (root / "etc/systemd/system/multi-user.target.wants/ssh.service").unlink()
        f = w.check_ssh(ctx_for(root))
        crit = [x for x in f if x.severity == "critical"][0]
        self.assertEqual(crit.fix_cmds, [["systemctl", "enable", "ssh"]])

    def test_run_fixes_yes_executes_via_runner(self):
        root = good_root()
        (root / "etc/systemd/system/multi-user.target.wants/ssh.service").unlink()
        calls = []
        def runner(argv, timeout=10):
            calls.append(argv)
            return 0, "", ""
        ctx = ctx_for(root, runner=runner)
        findings = w.check_ssh(ctx)
        out = []
        results = w.run_fixes(ctx, findings, yes=True, out=out.append)
        self.assertIn(["systemctl", "enable", "ssh"], calls)
        self.assertTrue(results[0]["applied"] and results[0]["ok"])
        self.assertTrue(any("dry-run" in line for line in out))

    def test_run_fixes_prompt_no_skips(self):
        root = good_root({"etc/hosts": "127.0.0.1 localhost\n"})
        ctx = ctx_for(root)
        findings = w.check_network(ctx)
        results = w.run_fixes(ctx, findings, yes=False,
                              input_fn=lambda prompt="": "n",
                              out=lambda s: None)
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["applied"])
        self.assertNotIn("server1", (root / "etc/hosts").read_text())

    def test_append_hosts_fix(self):
        root = good_root({"etc/hosts": "127.0.0.1 localhost\n"})
        ctx = ctx_for(root)
        findings = w.check_network(ctx)
        results = w.run_fixes(ctx, findings, yes=True, out=lambda s: None)
        self.assertTrue(results[0]["ok"])
        self.assertIn("127.0.1.1 server1", (root / "etc/hosts").read_text())
        # Idempotent: second run finds hostname present, no duplicate fix.
        findings2 = w.check_network(ctx)
        self.assertEqual(w.collect_fixes(findings2), [])

    def test_chmod_fix_for_writable_keys(self):
        root = good_root()
        keys = root / "root/.ssh/authorized_keys"
        os.chmod(keys, 0o666)
        os.chmod(root / "root/.ssh", 0o777)
        ctx = ctx_for(root)
        findings = w.check_ssh(ctx)
        self.assertTrue(any("group/world-writable" in x.title for x in findings))
        results = w.run_fixes(ctx, findings, yes=True, out=lambda s: None)
        self.assertTrue(all(r["ok"] for r in results))
        self.assertEqual(keys.stat().st_mode & 0o777, 0o600)
        self.assertEqual((root / "root/.ssh").stat().st_mode & 0o777, 0o700)

    def test_no_fixes_for_fstab_critical(self):
        root = good_root({"etc/fstab": "UUID=gone / ext4 defaults 0 1\n"})
        findings = w.check_fstab(ctx_for(root))
        self.assertEqual(w.collect_fixes(findings), [])

    def test_time_and_apparmor_fix_cmds(self):
        root = make_root({"etc/chrony/chrony.conf": "pool pool.ntp.org\n",
                          "etc/apparmor.d/usr.bin.foo": "profile {}",
                          "lib/systemd/system/apparmor.service": "[Unit]\n"})
        ctx = ctx_for(root)
        tf = [x for x in w.check_time(ctx) if x.fix_cmds]
        self.assertEqual(tf[0].fix_cmds, [["systemctl", "enable", "chrony"]])
        sf = [x for x in w.check_security(ctx) if x.fix_cmds]
        self.assertEqual(sf[0].fix_cmds, [["systemctl", "enable", "apparmor"]])

    def test_fix_failure_reported(self):
        ctx = ctx_for(good_root(),
                      runner=lambda argv, timeout=10: (1, "", "boom"))
        findings = [w.Finding("ssh", "critical", "x",
                              fix_cmds=[["systemctl", "enable", "ssh"]])]
        results = w.run_fixes(ctx, findings, yes=True, out=lambda s: None)
        self.assertFalse(results[0]["ok"])
        self.assertIn("boom", results[0]["detail"])


class TestTimer(unittest.TestCase):
    def test_install_and_uninstall_fixture(self):
        root = make_root()
        ctx = ctx_for(root)
        ok, msgs = w.install_timer(ctx)
        self.assertTrue(ok)
        service = (root / "etc/systemd/system/willitboot.service").read_text()
        timer = (root / "etc/systemd/system/willitboot.timer").read_text()
        self.assertIn("--quiet --json --notify", service)
        self.assertIn("append:/var/log/willitboot.json", service)
        self.assertIn("OnCalendar=daily", timer)
        self.assertIn("RandomizedDelaySec", timer)
        self.assertTrue(any("skipped systemctl" in m for m in msgs))
        ok, msgs = w.uninstall_timer(ctx)
        self.assertTrue(ok)
        self.assertFalse((root / "etc/systemd/system/willitboot.timer").exists())

    def test_cli_install_timer(self):
        import io
        from contextlib import redirect_stdout
        root = make_root()
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = w.main(["--install-timer", "--root", str(root)])
        self.assertEqual(code, 0)
        self.assertTrue((root / "etc/systemd/system/willitboot.timer").exists())


class TestNotify(unittest.TestCase):
    CONF = ("[notify]\nemail = admin@example.com\n"
            "webhook_url = https://hooks.example.com/x\n"
            "telegram_bot_token = SECRETTOKEN\ntelegram_chat_id = 12345\n")

    def test_notify_all_channels_mocked(self):
        root = good_root({"etc/willitboot.conf": self.CONF})
        sent = {}
        senders = {name: (lambda payload, n=name: sent.__setitem__(n, payload))
                   for name in ("email", "webhook", "telegram")}
        ctx = ctx_for(root, senders=senders)
        findings = [w.Finding("ssh", "critical", "sshd not enabled",
                              fix="systemctl enable ssh")]
        results = w.send_notifications(ctx, findings, "DO NOT REBOOT", 2)
        self.assertEqual({r["channel"] for r in results},
                         {"email", "webhook", "telegram"})
        self.assertTrue(all(r["ok"] for r in results))
        self.assertIn("DO NOT REBOOT", sent["email"]["text"])
        self.assertNotIn("SECRETTOKEN", sent["telegram"]["text"])

    def test_notify_skipped_when_safe(self):
        root = good_root({"etc/willitboot.conf": self.CONF})
        ctx = ctx_for(root, senders={"email": lambda p: 1 / 0})
        self.assertEqual(w.send_notifications(ctx, [], "SAFE TO REBOOT", 0), [])

    def test_notify_failure_warns_not_crashes_and_hides_token(self):
        root = good_root({"etc/willitboot.conf": self.CONF})
        def boom(payload):
            raise OSError("failed for SECRETTOKEN")
        ctx = ctx_for(root, senders={"telegram": boom, "email": boom,
                                     "webhook": boom})
        findings = [w.Finding("disk", "warn", "full")]
        results = w.send_notifications(ctx, findings, "RISKY", 1)
        self.assertTrue(all(not r["ok"] for r in results))
        self.assertNotIn("SECRETTOKEN", str(results))

    def test_unknown_notify_key_warns(self):
        root = good_root({"etc/willitboot.conf": "[notify]\nbogus = 1\n"})
        f = w.load_config(ctx_for(root))
        self.assertTrue(any("Unknown [notify] key" in x.title for x in f))


class TestHistory(unittest.TestCase):
    def test_record_and_diff(self):
        root = good_root()
        ctx = ctx_for(root)
        f1 = [w.Finding("ssh", "critical", "sshd not enabled"),
              w.Finding("disk", "warn", "full")]
        diff1 = w.record_history(ctx, f1, "DO NOT REBOOT", 2)
        self.assertIsNone(diff1["previous"])
        f2 = [w.Finding("disk", "warn", "full"),
              w.Finding("certs", "warn", "expiring")]
        diff2 = w.record_history(ctx, f2, "RISKY", 1)
        self.assertEqual(diff2["new"], ["certs: expiring"])
        self.assertEqual(diff2["resolved"], ["ssh: sshd not enabled"])
        lines = w.history_path(ctx).read_text().strip().splitlines()
        self.assertEqual(len(lines), 2)

    def test_history_cap_90(self):
        root = make_root()
        ctx = ctx_for(root)
        for _ in range(95):
            w.record_history(ctx, [], "SAFE TO REBOOT", 0)
        lines = w.history_path(ctx).read_text().strip().splitlines()
        self.assertEqual(len(lines), 90)

    def test_cli_history_and_no_history(self):
        import io
        from contextlib import redirect_stdout
        root = good_root()
        buf = io.StringIO()
        with redirect_stdout(buf):
            w.main(["--root", str(root), "--only", "fstab", "--history"])
        self.assertIn("History:", buf.getvalue())
        self.assertTrue(w.history_path(ctx_for(root)).exists())
        root2 = good_root()
        with redirect_stdout(io.StringIO()):
            w.main(["--root", str(root2), "--only", "fstab", "--no-history"])
        self.assertFalse(w.history_path(ctx_for(root2)).exists())

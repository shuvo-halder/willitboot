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
    return make_root(files)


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


if __name__ == "__main__":
    unittest.main()

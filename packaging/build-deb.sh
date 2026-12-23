#!/bin/sh
# Build a .deb without debhelper: stage files, write DEBIAN/control, dpkg-deb build.
set -eu
cd "$(dirname "$0")/.."
VERSION=0.6.0
ARCH=all
# Stage in /tmp: some filesystems force setgid dirs, which dpkg-deb rejects.
STAGE="$(mktemp -d)/willitboot_${VERSION}_${ARCH}"
mkdir -p "$STAGE/DEBIAN" dist
make install DESTDIR="$STAGE" PREFIX=/usr >/dev/null
gzip -9 -c man/willitboot.1 > "$STAGE/usr/share/man/man1/willitboot.1.gz"
rm -f "$STAGE/usr/share/man/man1/willitboot.1"
install -D -m 0644 debian/copyright "$STAGE/usr/share/doc/willitboot/copyright"
gzip -9 -c debian/changelog > "$STAGE/usr/share/doc/willitboot/changelog.gz"
cat > "$STAGE/DEBIAN/control" << CTRL
Package: willitboot
Version: $VERSION
Section: admin
Priority: optional
Architecture: $ARCH
Depends: python3 (>= 3.8)
Maintainer: Shuvo Halder <shuvo.halder1331@gmail.com>
Homepage: https://github.com/shuvo-halder/willitboot
Description: Pre-reboot safety checker for Ubuntu/Debian/Kali
 willitboot answers one question before you reboot a server: will it
 come back up? It checks fstab/crypttab UUIDs, kernel+initrd+grub, EFI
 BootOrder/Secure Boot, systemd-boot entries, UKI contents, ESP space,
 disk/inode space, LVM thin-pool/ZFS pool+snapshot space/mdadm
 health, DKMS modules, systemd units, sshd/nginx/apache/bind/postfix config validity,
 SSH lockout risk, network config, TLS cert expiry, SELinux/AppArmor, time sync,
 swap, mdadm/LVM config, boot dependencies and dpkg state, then prints a plain-language verdict (SAFE / RISKY /
 DO NOT REBOOT) with a fix hint for every problem. Read-only by
 default; opt-in --fix, daily timer, notifications, run history.
CTRL
find "$STAGE" -type d -exec chmod 0755 {} +
dpkg-deb --build --root-owner-group "$STAGE" "dist/willitboot_${VERSION}_${ARCH}.deb"
ls -l dist/

Name:           willitboot
Version:        0.4.0
Release:        1%{?dist}
Summary:        Pre-reboot safety checker - will your server come back after reboot?

License:        MIT
URL:            https://github.com/shuvo-halder/willitboot
BuildArch:      noarch

Requires:       python3 >= 3.8

%description
willitboot is a strictly read-only pre-reboot safety checker. Before you
reboot a server it checks the things that actually stop machines from
coming back: stale fstab/crypttab UUIDs, a kernel without an initrd,
a full /boot, broken daemon configs, SSH not enabled at boot (the
classic VPS lockout), empty EFI BootOrder, truncated UKIs, degraded
or nearly-full LVM/ZFS/mdadm storage, DKMS modules not built for the
pending kernel, expired TLS certificates, and more. It prints a
plain-language verdict (SAFE TO REBOOT / RISKY / DO NOT REBOOT) with a
concrete fix hint for every problem, and matching exit codes for
scripts and cron.

Single Python 3 file, standard library only, never modifies the system.
Checks are Debian-family oriented; most also work on Fedora/RHEL-family
systems, and checks that do not apply report SKIP with the reason.

%prep

%build

%install
install -D -m 0755 %{_sourcedir}/willitboot.py %{buildroot}%{_bindir}/willitboot
install -D -m 0644 %{_sourcedir}/willitboot.1 %{buildroot}%{_mandir}/man1/willitboot.1
install -D -m 0644 %{_sourcedir}/README.md %{buildroot}%{_docdir}/%{name}/README.md
install -D -m 0644 %{_sourcedir}/LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE

%files
%license %{_licensedir}/%{name}/LICENSE
%doc %{_docdir}/%{name}/README.md
%{_bindir}/willitboot
%{_mandir}/man1/willitboot.1*

%changelog
* Wed Dec 23 2026 Shuvo Halder <shuvo.halder1331@gmail.com> - 0.4.0-1
- Initial RPM packaging of willitboot 0.4.0 (13 read-only checks,
  EFI/systemd-boot/UKI, LVM thin-pool, ZFS pool/snapshot space, DKMS,
  TLS cert expiry). Same code as the .deb release.

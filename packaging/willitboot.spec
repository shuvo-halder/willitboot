Name:           willitboot
Version:        0.6.0
Release:        1%{?dist}
Summary:        Pre-reboot safety checker - will your server come back after reboot?

License:        MIT
URL:            https://github.com/shuvo-halder/willitboot
BuildArch:      noarch

Requires:       python3 >= 3.8

%description
willitboot is a read-only-by-default pre-reboot safety checker. Before you
reboot a server it checks the things that actually stop machines from
coming back: stale fstab/crypttab UUIDs, a kernel without an initrd,
a full /boot, broken daemon configs, SSH not enabled at boot (the
classic VPS lockout), empty EFI BootOrder, truncated UKIs, degraded
or nearly-full LVM/ZFS/mdadm storage, DKMS modules not built for the
pending kernel, expired TLS certificates, and more. It prints a
plain-language verdict (SAFE TO REBOOT / RISKY / DO NOT REBOOT) with a
concrete fix hint for every problem, and matching exit codes for
scripts and cron.

Single Python 3 file, standard library only. Checks never modify
the system; opt-in --fix applies only safe fixes with confirmation,
plus a daily timer, email/webhook/Telegram notifications and run
history diffs.
Checks are Debian-family oriented; most also work on Fedora/RHEL-family
systems, and checks that do not apply report SKIP with the reason.

%prep

%build

%install
install -D -m 0755 %{_sourcedir}/willitboot.py %{buildroot}%{_bindir}/willitboot
install -D -m 0644 %{_sourcedir}/willitboot.1 %{buildroot}%{_mandir}/man1/willitboot.1
install -D -m 0644 %{_sourcedir}/README.md %{buildroot}%{_docdir}/%{name}/README.md
install -D -m 0644 %{_sourcedir}/LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE
install -D -m 0644 %{_sourcedir}/willitboot.conf.example %{buildroot}%{_docdir}/%{name}/willitboot.conf.example
install -D -m 0644 %{_sourcedir}/willitboot.bash %{buildroot}%{_datadir}/bash-completion/completions/willitboot
install -D -m 0644 %{_sourcedir}/_willitboot %{buildroot}%{_datadir}/zsh/site-functions/_willitboot

%files
%license %{_licensedir}/%{name}/LICENSE
%doc %{_docdir}/%{name}/README.md
%doc %{_docdir}/%{name}/willitboot.conf.example
%{_bindir}/willitboot
%{_mandir}/man1/willitboot.1*
%{_datadir}/bash-completion/completions/willitboot
%{_datadir}/zsh/site-functions/_willitboot

%changelog
* Wed Dec 23 2026 Shuvo Halder <shuvo.halder1331@gmail.com> - 0.6.0-1
- --fix safe auto-fixes with confirmation, --install-timer daily
  systemd timer, --notify email/webhook/Telegram via [notify] config,
  run history with new/resolved diffs. SSH StrictModes perms check.
* Wed Dec 23 2026 Shuvo Halder <shuvo.halder1331@gmail.com> - 0.5.0-1
- Config file (/etc/willitboot.conf, --config): disable checks,
  ignore patterns, thresholds. New checks: security (SELinux/
  AppArmor), time sync, swap, raidconf (mdadm/LVM config), bootdeps.
* Wed Dec 23 2026 Shuvo Halder <shuvo.halder1331@gmail.com> - 0.4.0-1
- Initial RPM packaging of willitboot 0.4.0 (13 read-only checks,
  EFI/systemd-boot/UKI, LVM thin-pool, ZFS pool/snapshot space, DKMS,
  TLS cert expiry). Same code as the .deb release.

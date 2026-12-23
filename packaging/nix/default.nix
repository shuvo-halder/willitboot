{ lib
, stdenv
, python3
, fetchFromGitHub
}:

stdenv.mkDerivation rec {
  pname = "willitboot";
  version = "0.6.0";

  src = fetchFromGitHub {
    owner = "shuvo-halder";
    repo = "willitboot";
    rev = "v${version}";
    # Placeholder: replace with the real hash on first build
    # (`nix build` prints the expected hash, or use
    # `nix-prefetch-github shuvo-halder willitboot --rev v${version}`).
    hash = lib.fakeHash;
  };

  nativeBuildInputs = [ python3 ];

  dontBuild = true;

  installPhase = ''
    runHook preInstall

    install -Dm755 willitboot.py $out/bin/willitboot
    # Point the shebang at the store python3 instead of /usr/bin/env.
    substituteInPlace $out/bin/willitboot \
      --replace-fail '#!/usr/bin/env python3' '#!${python3}/bin/python3'

    install -Dm644 man/willitboot.1 $out/share/man/man1/willitboot.1
    install -Dm644 README.md $out/share/doc/willitboot/README.md
    install -Dm644 packaging/willitboot.conf.example \
      $out/share/doc/willitboot/willitboot.conf.example
    install -Dm644 completions/willitboot.bash \
      $out/share/bash-completion/completions/willitboot
    install -Dm644 completions/_willitboot \
      $out/share/zsh/site-functions/_willitboot

    runHook postInstall
  '';

  meta = with lib; {
    description = "Pre-reboot safety checker - will your server come back after reboot?";
    longDescription = ''
      willitboot is a read-only-by-default pre-reboot safety checker.
      Before you reboot a server it checks stale fstab/crypttab UUIDs,
      kernel/initrd/grub, EFI/systemd-boot/UKI, disk and LVM/ZFS/mdadm
      storage health, systemd units, daemon config validity, SSH
      lockout risk, DKMS, TLS cert expiry and more, then prints a
      plain-language verdict (SAFE TO REBOOT / RISKY / DO NOT REBOOT)
      with a fix hint for every problem. Single Python 3 file,
      standard library only.
    '';
    homepage = "https://github.com/shuvo-halder/willitboot";
    license = licenses.mit;
    maintainers = [ ];
    platforms = platforms.linux;
    mainProgram = "willitboot";
  };
}

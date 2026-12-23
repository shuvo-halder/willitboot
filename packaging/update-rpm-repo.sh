#!/bin/sh
# Build the .rpm, sign it, and regenerate the signed DNF/RPM repository
# under docs/rpm/ (served by GitHub Pages alongside the APT repository).
#
# Usage:
#   GNUPGHOME=~/workspace/open-source/willitboot-apt-gnupg \
#     packaging/update-rpm-repo.sh
#
# Needs: rpmbuild, rpmsign (rpm package), createrepo_c, gpg.
# The signing key (Shuvo Halder, willitboot apt repository) lives OUTSIDE
# this git repo; never commit private key material. Set RPM_SIGNING_KEY
# to override the key id/fingerprint used for signing.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
DOCS="$ROOT/docs"
REPO="$DOCS/rpm"
KEY="${RPM_SIGNING_KEY:-0A1B4585A120FE8B7332C9C39EE25C7CE5CDDEDE}"
VERSION=$(sed -n 's/^Version:[[:space:]]*//p' packaging/willitboot.spec)

: "${GNUPGHOME:?set GNUPGHOME to the directory holding the signing key}"
for tool in rpmbuild rpmsign createrepo_c gpg; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

mkdir -p "$REPO" "$ROOT/dist"

# Build the .rpm in a throwaway rpmbuild tree.
TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP/BUILD" "$TOP/RPMS" "$TOP/SOURCES" "$TOP/SPECS" "$TOP/SRPMS"
cp willitboot.py man/willitboot.1 README.md LICENSE packaging/willitboot.conf.example completions/willitboot.bash completions/_willitboot "$TOP/SOURCES/"
cp packaging/willitboot.spec "$TOP/SPECS/"
rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/willitboot.spec" >/dev/null
RPM=$(ls "$TOP"/RPMS/noarch/willitboot-"$VERSION"-*.noarch.rpm)
cp -f "$RPM" "$ROOT/dist/"
cp -f "$RPM" "$REPO/"
RPM="$REPO/$(basename "$RPM")"
echo "rpm: $(basename "$RPM")"

# Sign the package. rpmsign talks to gpg via GNUPGHOME; the key has no
# passphrase (automation), so loopback pinentry is enough.
rpmsign --define "_gpg_name $KEY" \
        --define "__gpg /usr/bin/gpg" \
        --define "__gpg_sign_cmd /usr/bin/gpg --batch --no-tty --pinentry-mode loopback --passphrase '' --no-armor --no-secmem-warning -u \"%{_gpg_name}\" -sbo %{__signature_filename} --digest-algo sha256 %{__plaintext_filename}" \
        --addsign "$RPM" >/dev/null
cp -f "$RPM" "$ROOT/dist/"

# Repository metadata + detached armored signature over repomd.xml
# (dnf verifies it with repo_gpgcheck=1 against key.asc).
createrepo_c --quiet --update "$REPO"
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --default-key "$KEY" --armor --detach-sign \
    -o "$REPO/repodata/repomd.xml.asc" "$REPO/repodata/repomd.xml"

# Public key (shared with the APT repo) + .repo file for users.
gpg --batch --armor --export "$KEY" > "$DOCS/key.asc"
cp -f "$DOCS/key.asc" "$DOCS/key.gpg"
cat > "$REPO/willitboot.repo" <<'EOF'
[willitboot]
name=willitboot - pre-reboot safety checker
baseurl=https://shuvo-halder.github.io/willitboot/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://shuvo-halder.github.io/willitboot/key.asc
EOF

echo "RPM repository regenerated under docs/rpm/ (signed with $KEY)"

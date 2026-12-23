#!/bin/sh
# Regenerate the GitHub Pages APT repository under docs/ from dist/*.deb.
#
# Usage:
#   GNUPGHOME=~/workspace/open-source/willitboot-apt-gnupg \
#     packaging/update-apt-repo.sh
#
# The signing key (Shuvo Halder, willitboot apt repository) lives OUTSIDE
# this git repo; never commit private key material. Set APT_SIGNING_KEY to
# override the key id/fingerprint used for signing.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
DOCS="$ROOT/docs"
POOL="$DOCS/pool/main/w/willitboot"
DIST="$DOCS/dists/stable"
KEY="${APT_SIGNING_KEY:-0A1B4585A120FE8B7332C9C39EE25C7CE5CDDEDE}"

: "${GNUPGHOME:?set GNUPGHOME to the directory holding the signing key}"

mkdir -p "$POOL" "$DIST/main/binary-all"

# Copy the newest .deb from dist/ into the pool (keep older ones already there).
latest=$(ls -v "$ROOT"/dist/willitboot_*_all.deb | tail -n 1)
cp -f "$latest" "$POOL/"
echo "pool: $(basename "$latest")"

# Public key for users (armored; `gpg --dearmor` accepts it).
gpg --batch --armor --export "$KEY" > "$DOCS/key.gpg"
cp -f "$DOCS/key.gpg" "$DOCS/key.asc"

# Packages index. dpkg-scanpackages writes Filename relative to docs/.
(cd "$DOCS" && dpkg-scanpackages --arch all pool/main > dists/stable/main/binary-all/Packages 2>/dev/null)
gzip -9cn "$DIST/main/binary-all/Packages" > "$DIST/main/binary-all/Packages.gz"

# Release file with hashes of the Packages indexes.
{
    echo "Origin: willitboot"
    echo "Label: willitboot"
    echo "Suite: stable"
    echo "Codename: stable"
    echo "Architectures: all"
    echo "Components: main"
    echo "Description: willitboot APT repository - pre-reboot safety checker for Ubuntu/Debian/Kali"
    echo "Date: $(date -Ru)"
    for algo in MD5Sum SHA1 SHA256; do
        echo "$algo:"
        case $algo in
            MD5Sum) cmd=md5sum ;;
            SHA1)   cmd=sha1sum ;;
            SHA256) cmd=sha256sum ;;
        esac
        for f in main/binary-all/Packages main/binary-all/Packages.gz; do
            hash=$($cmd "$DIST/$f" | cut -d' ' -f1)
            size=$(stat -c%s "$DIST/$f")
            printf ' %s %16s %s\n' "$hash" "$size" "$f"
        done
    done
} > "$DIST/Release"

# Sign: InRelease (clearsigned, what modern apt prefers) + Release.gpg.
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --default-key "$KEY" --clearsign -o "$DIST/InRelease" "$DIST/Release"
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --default-key "$KEY" --armor --detach-sign -o "$DIST/Release.gpg" "$DIST/Release"

echo "APT repository regenerated under docs/ (signed with $KEY)"

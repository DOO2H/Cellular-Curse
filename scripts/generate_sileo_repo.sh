#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEB_DIR="${1:-$ROOT_DIR/dist}"
REPO_DIR="${2:-$ROOT_DIR/sileo-repo}"

if ! compgen -G "$DEB_DIR/*.deb" >/dev/null; then
    echo "ERROR: No .deb files found in $DEB_DIR" >&2
    exit 1
fi

rm -rf "$REPO_DIR"
mkdir -p "$REPO_DIR/debs"
cp "$DEB_DIR"/*.deb "$REPO_DIR/debs/"

calc_md5() {
    if command -v md5sum >/dev/null 2>&1; then
        md5sum "$1" | awk '{print $1}'
    else
        md5 -q "$1"
    fi
}

calc_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

(
    cd "$REPO_DIR"
    dpkg-scanpackages -m debs > Packages
    gzip -k -f Packages
    bzip2 -k -f Packages

    cat > Release <<'EOF'
Origin: Cellular Curse Official Repo
Label: Cellular Curse
Suite: stable
Version: 2.0
Codename: ios
Architectures: iphoneos-arm64 iphoneos-arm64e
Components: main
Description: Official Rootless & RootHide (Dopamine) APT/Sileo repository for Cellular Curse v2.6.2.
EOF

    {
        echo "MD5Sum:"
        for f in Packages Packages.gz Packages.bz2; do
            sz="$(wc -c < "$f" | tr -d ' ')"
            printf " %s %s %s\n" "$(calc_md5 "$f")" "$sz" "$f"
        done
        echo "SHA256:"
        for f in Packages Packages.gz Packages.bz2; do
            sz="$(wc -c < "$f" | tr -d ' ')"
            printf " %s %s %s\n" "$(calc_sha256 "$f")" "$sz" "$f"
        done
    } >> Release
)

echo "==> Sileo/Zebra repo generated at: $REPO_DIR"

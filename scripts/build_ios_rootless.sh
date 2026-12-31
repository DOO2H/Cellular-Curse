#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$ROOT_DIR/build-stage"
PKG_ROOT_SRC="$ROOT_DIR/packaging/rootless"
PKG_NAME="com.cellularcurse.ios"
PKG_VER="2.7.0~path2beta10"
NO_ENCRYPTED_DNS=0

if [[ "${1:-}" == "--no-encrypted-dns" ]]; then
    echo "==> Building WITHOUT rustls (emergency --no-default-features fallback)"
    NO_ENCRYPTED_DNS=1
else
    echo "==> Building WITH rustls Encrypted DNS (DoT + DoH)"
fi

echo "==> Cellular Curse v${PKG_VER} iOS Rootless (Dopamine arm64) Build Script"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: Building iOS arm64 binaries + SwiftUI app requires macOS with Xcode SDK."
    exit 1
fi

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG_BIN="$(xcrun --sdk iphoneos --find clang)"
SWIFTC_BIN="$(xcrun --sdk iphoneos --find swiftc)"

echo "==> Using iOS SDK: $SDK_PATH"

rustup target add aarch64-apple-ios >/dev/null 2>&1 || true

export IPHONEOS_DEPLOYMENT_TARGET="15.0"
export CC_aarch64_apple_ios="$CLANG_BIN"
export CFLAGS_aarch64_apple_ios="-arch arm64 -isysroot $SDK_PATH -miphoneos-version-min=15.0"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$CLANG_BIN"
export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-arch -C link-arg=arm64 -C link-arg=-isysroot -C link-arg=$SDK_PATH -C link-arg=-framework -C link-arg=CoreFoundation -C link-arg=-framework -C link-arg=Security -C link-arg=-framework -C link-arg=SystemConfiguration"

echo "==> Building Rust workspace for aarch64-apple-ios..."
if [[ "$NO_ENCRYPTED_DNS" -eq 1 ]]; then
    cargo build --release --target aarch64-apple-ios --workspace --manifest-path "$ROOT_DIR/Cargo.toml" --no-default-features
else
    cargo build --release --target aarch64-apple-ios --workspace --manifest-path "$ROOT_DIR/Cargo.toml"
fi

BIN_DIR=""
for cand in     "${CARGO_TARGET_DIR:-}/aarch64-apple-ios/release"     "$ROOT_DIR/core/target/aarch64-apple-ios/release"     "$ROOT_DIR/target/aarch64-apple-ios/release"; do
    if [[ -n "$cand" && -f "$cand/cellular-curse-daemon" ]]; then
        BIN_DIR="$cand"
        break
    fi
done

if [[ -z "$BIN_DIR" ]]; then
    FOUND_DAEMON="$(find "$ROOT_DIR" -maxdepth 6 -type f -name "cellular-curse-daemon" -path "*/aarch64-apple-ios/release/*" | head -n 1 || true)"
    if [[ -n "$FOUND_DAEMON" ]]; then
        BIN_DIR="$(dirname "$FOUND_DAEMON")"
    fi
fi

if [[ -z "$BIN_DIR" || ! -f "$BIN_DIR/cellular-curse-daemon" ]]; then
    echo "ERROR: Could not locate compiled cellular-curse-daemon binary!" >&2
    exit 1
fi
echo "==> Resolved Rust BIN_DIR: $BIN_DIR"

DAEMON_ENT="$PKG_ROOT_SRC/entitlements/daemon.entitlements"
APP_ENT="$PKG_ROOT_SRC/entitlements/app.entitlements"

for req in     "$DAEMON_ENT"     "$APP_ENT"     "$ROOT_DIR/app/CellularCurseApp/Info.plist"     "$PKG_ROOT_SRC/DEBIAN/control"     "$PKG_ROOT_SRC/DEBIAN/conffiles"     "$PKG_ROOT_SRC/DEBIAN/postinst"     "$PKG_ROOT_SRC/DEBIAN/prerm"     "$PKG_ROOT_SRC/DEBIAN/postrm"     "$PKG_ROOT_SRC/var/jb/Library/LaunchDaemons/com.cellularcurse.daemon.plist"; do
    if [[ ! -f "$req" ]]; then
        echo "ERROR: Missing required packaging file: $req" >&2
        exit 1
    fi
done

APP_OUT="$STAGE_DIR/app/CellularCurse.app"
rm -rf "$STAGE_DIR"
mkdir -p "$APP_OUT" "$DIST_DIR"

echo "==> Building SwiftUI CellularCurse.app for arm64-apple-ios15.0..."
"$SWIFTC_BIN"     -O     -sdk "$SDK_PATH"     -target arm64-apple-ios15.0     -framework SwiftUI     -framework Combine     -framework Foundation     -framework UIKit     "$ROOT_DIR"/app/CellularCurseApp/Sources/*.swift     -o "$APP_OUT/CellularCurse"

cp "$ROOT_DIR/app/CellularCurseApp/Info.plist" "$APP_OUT/Info.plist"
if [[ -d "$ROOT_DIR/app/CellularCurseApp/Resources" ]]; then
    cp "$ROOT_DIR"/app/CellularCurseApp/Resources/*.png "$APP_OUT/"
fi

sign_bin() {
    local target="$1"
    local ent="$2"
    echo "  -> Signing: $target (with $ent)"
    if command -v ldid >/dev/null 2>&1; then
        ldid -S"$ent" "$target"
    else
        codesign --force --sign - --entitlements "$ent" "$target"
    fi
}

echo "==> Staging Rootless /var/jb Debian layout..."
DEB_ROOT="$STAGE_DIR/deb"
mkdir -p     "$DEB_ROOT/DEBIAN"     "$DEB_ROOT/var/jb/usr/bin"     "$DEB_ROOT/var/jb/usr/libexec"     "$DEB_ROOT/var/jb/Applications"     "$DEB_ROOT/var/jb/Library/LaunchDaemons"     "$DEB_ROOT/var/jb/etc/cellular-curse"     "$DEB_ROOT/var/jb/var/log/cellular-curse"

for f in control conffiles postinst prerm postrm; do
    tr -d '\r' < "$PKG_ROOT_SRC/DEBIAN/$f" > "$DEB_ROOT/DEBIAN/$f"
done
chmod 0755 "$DEB_ROOT/DEBIAN"
chmod 0644 "$DEB_ROOT/DEBIAN/control" "$DEB_ROOT/DEBIAN/conffiles"
chmod 0755 "$DEB_ROOT/DEBIAN/postinst" "$DEB_ROOT/DEBIAN/prerm" "$DEB_ROOT/DEBIAN/postrm"

cp "$BIN_DIR/cellular-curse-daemon" "$DEB_ROOT/var/jb/usr/libexec/cellular-curse-daemon"
cp "$BIN_DIR/cellular-curse-ctl" "$DEB_ROOT/var/jb/usr/bin/cellular-curse-ctl"
cp "$BIN_DIR/cellular-curse-probe" "$DEB_ROOT/var/jb/usr/bin/cellular-curse-probe"
chmod 0755 "$DEB_ROOT/var/jb/usr/libexec/cellular-curse-daemon" "$DEB_ROOT"/var/jb/usr/bin/cellular-curse-*

if [[ -f "$PKG_ROOT_SRC/var/jb/etc/cellular-curse/config.toml" ]]; then
    tr -d '\r' < "$PKG_ROOT_SRC/var/jb/etc/cellular-curse/config.toml" > "$DEB_ROOT/var/jb/etc/cellular-curse/config.toml.default"
    chmod 0644 "$DEB_ROOT/var/jb/etc/cellular-curse/config.toml.default"
fi

cp -R "$APP_OUT" "$DEB_ROOT/var/jb/Applications/CellularCurse.app"
cp "$PKG_ROOT_SRC/var/jb/Library/LaunchDaemons/com.cellularcurse.daemon.plist" "$DEB_ROOT/var/jb/Library/LaunchDaemons/com.cellularcurse.daemon.plist"
chmod 0644 "$DEB_ROOT/var/jb/Library/LaunchDaemons/com.cellularcurse.daemon.plist"

echo "==> Signing daemon, CLI tools, and SwiftUI app with Rootless entitlements..."
sign_bin "$DEB_ROOT/var/jb/usr/libexec/cellular-curse-daemon" "$DAEMON_ENT"
sign_bin "$DEB_ROOT/var/jb/usr/bin/cellular-curse-ctl" "$DAEMON_ENT"
sign_bin "$DEB_ROOT/var/jb/usr/bin/cellular-curse-probe" "$DAEMON_ENT"
sign_bin "$DEB_ROOT/var/jb/Applications/CellularCurse.app/CellularCurse" "$APP_ENT"

DEB_FILE="$DIST_DIR/${PKG_NAME}_${PKG_VER}_iphoneos-arm64.deb"
echo "==> Packaging Rootless .deb: $DEB_FILE"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -Zgzip --root-owner-group -b "$DEB_ROOT" "$DEB_FILE" 2>/dev/null || dpkg-deb -Zgzip -b "$DEB_ROOT" "$DEB_FILE"
else
    echo "WARNING: dpkg-deb not installed; install via 'brew install dpkg' to emit .deb."
fi

cp "$BIN_DIR/cellular-curse-probe" "$DIST_DIR/cellular-curse-probe"
echo "==> Done!"

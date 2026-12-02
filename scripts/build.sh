#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-$(grep '^version=' module/module.prop | cut -d= -f2)}"
VERSION_CODE="${VERSION_CODE:-$(grep '^versionCode=' module/module.prop | cut -d= -f2)}"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$DIST_DIR/stage"
ZIP_NAME="vpnhotspot-ksu-${VERSION}.zip"

echo "==> Building VPN Hotspot (Rust) KSU module ${VERSION} (versionCode=${VERSION_CODE})"

rm -rf "$STAGE_DIR" "$DIST_DIR/$ZIP_NAME"
mkdir -p "$STAGE_DIR/bin"

cp -r module/. "$STAGE_DIR/"

sed -i "s/^version=.*/version=${VERSION}/" "$STAGE_DIR/module.prop"
sed -i "s/^versionCode=.*/versionCode=${VERSION_CODE}/" "$STAGE_DIR/module.prop"

for f in "$STAGE_DIR/customize.sh" "$STAGE_DIR/service.sh" "$STAGE_DIR/action.sh" "$STAGE_DIR/uninstall.sh" "$STAGE_DIR/system/bin/vpnhotspotctl"; do
  chmod 0755 "$f"
  sh -n "$f"
done

build_target() {
  local target="$1"
  local out="$2"
  echo "  -> Compiling ${target} -> ${out}"
  cargo build --release --target "$target"
  cp "target/${target}/release/vpnhotspotd" "$out"
  chmod 0755 "$out"
}

build_target aarch64-unknown-linux-musl     "$STAGE_DIR/bin/vpnhotspotd-arm64"
build_target armv7-unknown-linux-musleabihf "$STAGE_DIR/bin/vpnhotspotd-arm"
build_target x86_64-unknown-linux-musl      "$STAGE_DIR/bin/vpnhotspotd-x86_64"

echo "==> Packaging $DIST_DIR/$ZIP_NAME"
(
  cd "$STAGE_DIR"
  zip -r9 "$DIST_DIR/$ZIP_NAME" .
)

ls -lh "$STAGE_DIR/bin/vpnhotspotd-"* "$DIST_DIR/$ZIP_NAME"
echo "==> Done: $DIST_DIR/$ZIP_NAME"

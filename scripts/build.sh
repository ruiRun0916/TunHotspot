#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-$(grep '^version=' module/module.prop | cut -d= -f2)}"
VERSION_CODE="${VERSION_CODE:-$(grep '^versionCode=' module/module.prop | cut -d= -f2)}"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$DIST_DIR/stage"
ZIP_NAME="vpnhotspot-ksu-${VERSION}.zip"

echo "==> Building VPN Hotspot KSU module ${VERSION} (versionCode=${VERSION_CODE})"

rm -rf "$STAGE_DIR" "$DIST_DIR/$ZIP_NAME"
mkdir -p "$STAGE_DIR/bin"

cp -r module/. "$STAGE_DIR/"

# Stamp version & versionCode in staged module.prop
sed -i "s/^version=.*/version=${VERSION}/" "$STAGE_DIR/module.prop"
sed -i "s/^versionCode=.*/versionCode=${VERSION_CODE}/" "$STAGE_DIR/module.prop"

# Ensure shell scripts are executable and have LF line endings
for f in "$STAGE_DIR/customize.sh" "$STAGE_DIR/service.sh" "$STAGE_DIR/action.sh" "$STAGE_DIR/uninstall.sh" "$STAGE_DIR/system/bin/vpnhotspotctl"; do
  chmod 0755 "$f"
  sh -n "$f"
done

LDFLAGS="-s -w -X main.version=${VERSION}"

build_arch() {
  local goarch="$1"
  local goarm="${2:-}"
  local out="$3"
  echo "  -> Compiling linux/${goarch}${goarm:+ (GOARM=${goarm})} -> ${out}"
  if [ -n "$goarm" ]; then
    CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" \
      go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/vpnhotspotd
  else
    CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
      go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/vpnhotspotd
  fi
  chmod 0755 "$out"
}

build_arch arm64 "" "$STAGE_DIR/bin/vpnhotspotd-arm64"
build_arch arm   7  "$STAGE_DIR/bin/vpnhotspotd-arm"
build_arch amd64 "" "$STAGE_DIR/bin/vpnhotspotd-x86_64"

echo "==> Packaging $DIST_DIR/$ZIP_NAME"
(
  cd "$STAGE_DIR"
  zip -r9 "$DIST_DIR/$ZIP_NAME" .
)

ls -lh "$DIST_DIR/$ZIP_NAME"
echo "==> Done: $DIST_DIR/$ZIP_NAME"

#!/system/bin/sh
MODDIR="${0%/*}"
BIN="$MODDIR/bin/vpnhotspotd"
DATA_DIR="/data/adb/vpnhotspot"

if [ -x "$BIN" ]; then
  "$BIN" --data-dir "$DATA_DIR" stop >/dev/null 2>&1 || true
  "$BIN" --data-dir "$DATA_DIR" clean >/dev/null 2>&1 || true
fi

rm -rf "$DATA_DIR"

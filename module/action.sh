#!/system/bin/sh
MODDIR="${0%/*}"
BIN="$MODDIR/bin/vpnhotspotd"
DATA_DIR="/data/adb/vpnhotspot"

echo "=== VPN Hotspot (Rust) ==="

if [ ! -S "$DATA_DIR/daemon.sock" ]; then
  echo "Daemon not running; starting..."
  "$BIN" --data-dir "$DATA_DIR" start
  exit $?
fi

"$BIN" --data-dir "$DATA_DIR" toggle

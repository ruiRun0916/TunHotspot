#!/system/bin/sh
MODDIR="${0%/*}"
BIN="$MODDIR/bin/vpnhotspotd"
DATA_DIR="/data/adb/vpnhotspot"

mkdir -p "$DATA_DIR"

# Wait for Android boot completion so netd & SettingsProvider are ready (max 90s)
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 90 ]; do
  sleep 1
  i=$((i + 1))
done

# Do not launch if module was disabled or marked for removal
if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
  exit 0
fi

# Clean up any stale rules left from an unexpected power loss before starting
"$BIN" --data-dir "$DATA_DIR" clean >/dev/null 2>&1 || true

# Lightweight background supervisor: restarts only on unexpected non-zero crash
(
  FAILS=0
  while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
    "$BIN" --data-dir "$DATA_DIR" daemon >/dev/null 2>&1
    RC=$?
    if [ "$RC" -eq 0 ]; then
      # Clean intentional stop (SIGTERM or `vpnhotspotctl stop`)
      break
    fi
    FAILS=$((FAILS + 1))
    if [ "$FAILS" -gt 10 ]; then
      sleep 30
    else
      sleep 3
    fi
  done
) &

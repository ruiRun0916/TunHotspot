#!/system/bin/sh
SKIPUNZIP=0

ui_print "========================================"
ui_print "  TunHotspot (Rust) - KernelSU Module"
ui_print "========================================"

BIN_DIR="$MODPATH/bin"
case "$ARCH" in
  arm64|aarch64)
    SRC_BIN="$BIN_DIR/vpnhotspotd-arm64"
    ;;
  arm|armeabi-v7a)
    SRC_BIN="$BIN_DIR/vpnhotspotd-arm"
    ;;
  x64|x86_64)
    SRC_BIN="$BIN_DIR/vpnhotspotd-x86_64"
    ;;
  *)
    abort "! Unsupported architecture: $ARCH"
    ;;
esac

if [ ! -f "$SRC_BIN" ]; then
  abort "! Missing binary for architecture $ARCH: $SRC_BIN"
fi

ui_print "- Installing vpnhotspotd for architecture: $ARCH"
mv -f "$SRC_BIN" "$BIN_DIR/vpnhotspotd"
rm -f "$BIN_DIR"/vpnhotspotd-*

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$BIN_DIR/vpnhotspotd" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
if [ -f "$MODPATH/system/bin/vpnhotspotctl" ]; then
  set_perm "$MODPATH/system/bin/vpnhotspotctl" 0 0 0755
fi

DATA_DIR="/data/adb/vpnhotspot"
mkdir -p "$DATA_DIR"
chmod 0755 "$DATA_DIR"

if [ ! -f "$DATA_DIR/config.json" ]; then
  ui_print "- Writing default configuration to $DATA_DIR/config.json"
  cat > "$DATA_DIR/config.json" << 'EOF'
{
  "enabled": true,
  "leak_protection": false,
  "disable_tether_offload": true,
  "ipv6_mode": "block",
  "clamp_mss": true,
  "upstream_interfaces": [],
  "fallback_interfaces": [],
  "downstream_include": [],
  "downstream_exclude": [],
  "blocked_macs": [],
  "bypass_macs": [],
  "vpn_grace_seconds": 3,
  "flush_conntrack": true,
  "ttl_fix": 0,
  "module_status": true,
  "dns": {
    "enabled": true,
    "hijack_all": false,
    "upstream_servers": [],
    "fallback_servers": [
      "1.1.1.1:53",
      "8.8.8.8:53"
    ],
    "timeout_ms": 3000,
    "fake_ip_ttl": 10
  },
  "log_level": "info"
}
EOF
  chmod 0600 "$DATA_DIR/config.json"
else
  ui_print "- Preserving existing configuration at $DATA_DIR/config.json"
fi

ui_print "- Done! Reboot to start the persistent daemon."
ui_print "- Tip: Manage anytime via KernelSU WebUI or Action button."

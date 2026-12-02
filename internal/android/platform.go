package android

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	// AOSP Fwmark bits from system/netd/include/Fwmark.h:
	//   netId (bits 0..15)
	//   explicitlySelected (bit 16 = 0x10000)
	//   protectedFromVpn   (bit 17 = 0x20000)
	FwmarkExplicitlySelected uint32 = 0x00010000
	FwmarkProtectedFromVPN   uint32 = 0x00020000
	FwmarkNetIDMask          uint32 = 0x0000FFFF

	// AOSP fixed netIds & routing tables from system/netd/server/RouteController.h
	LocalNetID          uint32 = 99
	LocalNetworkTableID int    = 97
	InterfaceTableBase  int    = 1000

	// DaemonReplyMark selects Android's local_network (netId 99) while bypassing VPN UID rules.
	DaemonReplyMark uint32 = FwmarkProtectedFromVPN | FwmarkExplicitlySelected | LocalNetID
)

// ExplicitNetMark builds an Android fwmark targeting a specific netId while
// bypassing VPN UID rules so root-originated DNS queries always follow that network.
func ExplicitNetMark(netID uint32) uint32 {
	return FwmarkProtectedFromVPN | FwmarkExplicitlySelected | (netID & FwmarkNetIDMask)
}

// RulePriorities holds the AOSP-aligned ip rule priorities for a given Android SDK level.
// AOSP uses 20000 (local_network) / 21000 (tethering) on Android 12+ (API 31+)
// and 17000 / 18000 on Android 10-11 (API 29-30).
type RulePriorities struct {
	LocalNetwork  int
	Primary       int
	Fallback      int
	DisableSystem int
	Tethering     int
}

func PrioritiesForSDK(sdk int) RulePriorities {
	if sdk > 0 && sdk < 31 {
		return RulePriorities{
			LocalNetwork:  17000,
			Primary:       17700,
			Fallback:      17800,
			DisableSystem: 17900,
			Tethering:     18000,
		}
	}
	return RulePriorities{
		LocalNetwork:  20000,
		Primary:       20700,
		Fallback:      20800,
		DisableSystem: 20900,
		Tethering:     21000,
	}
}

// AllManagedPriorities returns every ip rule priority this daemon can ever install,
// used for deterministic Cleanup without relying on runtime state.
func AllManagedPriorities() []int {
	return []int{17700, 17800, 17900, 20700, 20800, 20900}
}

// IsAndroid reports whether we appear to be running on an Android userland.
func IsAndroid() bool {
	_, err := os.Stat("/system/bin/getprop")
	return err == nil
}

// GetProp reads an Android system property via getprop.
func GetProp(ctx context.Context, key string) string {
	bin := resolveBinary("/system/bin/getprop", "getprop")
	if bin == "" {
		return ""
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, bin, key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// DetectSDKLevel returns Android's ro.build.version.sdk integer, or 0 on non-Android Linux.
func DetectSDKLevel(ctx context.Context) int {
	if val := GetProp(ctx, "ro.build.version.sdk"); val != "" {
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			return n
		}
	}
	for _, path := range []string{"/system/build.prop", "/vendor/build.prop"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "ro.build.version.sdk=") {
				v := strings.TrimSpace(strings.TrimPrefix(line, "ro.build.version.sdk="))
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					return n
				}
			}
		}
	}
	return 0
}

// WaitBootCompleted waits until Android reports sys.boot_completed=1 (or ctx expires).
func WaitBootCompleted(ctx context.Context) {
	if !IsAndroid() {
		return
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		if GetProp(ctx, "sys.boot_completed") == "1" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ProtectOOM lowers oom_score_adj so Android's LMKD / kernel OOM killer spares the daemon.
func ProtectOOM() error {
	return os.WriteFile("/proc/self/oom_score_adj", []byte("-900\n"), 0o644)
}

// GetTetherOffloadDisabled reads Android's global tether_offload_disabled setting.
func GetTetherOffloadDisabled(ctx context.Context) (bool, error) {
	bin := resolveBinary("/system/bin/settings", "settings")
	if bin == "" {
		return false, fmt.Errorf("settings binary not found")
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, bin, "get", "global", "tether_offload_disabled").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("settings get tether_offload_disabled: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)) == "1", nil
}

// SetTetherOffloadDisabled sets Android's global tether_offload_disabled setting.
// Disabling hardware offload prevents IPA/eBPF tethering offload from bypassing ip rules & iptables.
func SetTetherOffloadDisabled(ctx context.Context, disabled bool) error {
	bin := resolveBinary("/system/bin/settings", "settings")
	if bin == "" {
		return fmt.Errorf("settings binary not found")
	}
	val := "0"
	if disabled {
		val = "1"
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, bin, "put", "global", "tether_offload_disabled", val).CombinedOutput()
	if err != nil {
		return fmt.Errorf("settings put tether_offload_disabled %s: %w (%s)", val, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func resolveBinary(preferred, fallback string) string {
	if _, err := os.Stat(preferred); err == nil {
		return preferred
	}
	if p, err := exec.LookPath(fallback); err == nil {
		return p
	}
	return ""
}

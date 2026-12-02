package netstate

import (
	"net"
	"testing"

	"github.com/ruiRun0916/VPNHotspot-/internal/android"
	"github.com/ruiRun0916/VPNHotspot-/internal/config"
	"golang.org/x/sys/unix"
)

func mustCIDR(s string) net.IPNet {
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	ipnet.IP = ip
	return *ipnet
}

func TestClassifyAndroid14VpnAndHotspot(t *testing.T) {
	raw := RawSnapshot{
		Links: []LinkInfo{
			{Index: 1, Name: "lo", OperUp: true, IsLoopback: true, IPv4Addrs: []net.IPNet{mustCIDR("127.0.0.1/8")}},
			{Index: 10, Name: "rmnet_data0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("10.12.34.56/24")}},
			{Index: 20, Name: "wlan0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("192.168.1.50/24")}},
			{Index: 24, Name: "tun0", OperUp: true, IsPointToPoint: true, IPv4Addrs: []net.IPNet{mustCIDR("172.19.0.1/30")}},
			{Index: 28, Name: "ap0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("192.168.43.1/24")}},
		},
		RulesV4: []RuleInfo{
			// Android VPN rules for tun0 (netId 108, table 1024)
			{Family: unix.AF_INET, Priority: 12000, Table: 1024, Type: unix.FR_ACT_TO_TBL, HasUIDRange: true, UIDStart: 10000, UIDEnd: 99999},
			{Family: unix.AF_INET, Priority: 13000, Table: 1024, Type: unix.FR_ACT_TO_TBL, Mark: 0x1006c, Mask: 0x1ffff, HasMask: true},
			// Android Wi-Fi WAN explicit + default network (netId 103, table 1020)
			{Family: unix.AF_INET, Priority: 13000, Table: 1020, Type: unix.FR_ACT_TO_TBL, Mark: 0x10067, Mask: 0x1ffff, HasMask: true},
			{Family: unix.AF_INET, Priority: 22000, Table: 1020, Type: unix.FR_ACT_TO_TBL},
			// Android system tethering rule for ap0 -> wlan0
			{Family: unix.AF_INET, Priority: 21000, Table: 1020, Type: unix.FR_ACT_TO_TBL, IifName: "ap0"},
		},
		RoutesV4: []RouteInfo{
			{Table: 1024, LinkIndex: 24, Dst: nil, Type: unix.RTN_UNICAST},
			{Table: 1020, LinkIndex: 20, Dst: nil, Type: unix.RTN_UNICAST},
			{Table: 1010, LinkIndex: 10, Dst: nil, Type: unix.RTN_UNICAST},
			{Table: 97, LinkIndex: 28, Dst: &net.IPNet{IP: net.IPv4(192, 168, 43, 0), Mask: net.CIDRMask(24, 32)}, Type: unix.RTN_UNICAST},
		},
	}

	topo := Classify(raw, config.Default(), android.PrioritiesForSDK(34))

	if len(topo.Upstreams) != 1 || topo.Upstreams[0].Interface != "tun0" || topo.Upstreams[0].Table != 1024 || topo.Upstreams[0].NetID != 108 {
		t.Fatalf("unexpected upstreams: %+v", topo.Upstreams)
	}
	if topo.Fallback == nil || topo.Fallback.Interface != "wlan0" || topo.Fallback.Table != 1020 || topo.Fallback.NetID != 103 {
		t.Fatalf("unexpected fallback: %+v", topo.Fallback)
	}
	if len(topo.Downstreams) != 1 || topo.Downstreams[0].Interface != "ap0" || topo.Downstreams[0].Subnet != "192.168.43.0/24" {
		t.Fatalf("unexpected downstreams: %+v", topo.Downstreams)
	}
	if topo.Downstreams[0].ReplyMark != android.DaemonReplyMark {
		t.Fatalf("ReplyMark = 0x%x, want 0x%x", topo.Downstreams[0].ReplyMark, android.DaemonReplyMark)
	}
}

func TestClassifySingleRadioWlan0AsHotspotAndAndroid15PhysicalLocal(t *testing.T) {
	// Single-radio device: wlan0 becomes SoftAP on Android 15+ PHYSICAL_LOCAL (no table 97 route, own netId 115)
	raw := RawSnapshot{
		Links: []LinkInfo{
			{Index: 10, Name: "rmnet_data0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("10.12.34.56/24")}},
			{Index: 20, Name: "wlan0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("192.168.137.1/24")}},
			{Index: 30, Name: "wg0", OperUp: true, IsPointToPoint: true, IPv4Addrs: []net.IPNet{mustCIDR("10.66.66.2/32")}},
		},
		RulesV4: []RuleInfo{
			// Cellular default network (netId 100, table 1010)
			{Family: unix.AF_INET, Priority: 13000, Table: 1010, Type: unix.FR_ACT_TO_TBL, Mark: 0x10064, Mask: 0x1ffff, HasMask: true},
			{Family: unix.AF_INET, Priority: 22000, Table: 1010, Type: unix.FR_ACT_TO_TBL},
			// Android 15 PHYSICAL_LOCAL explicit rule for wlan0 (netId 115 = 0x73, table 1020)
			{Family: unix.AF_INET, Priority: 13000, Table: 1020, Type: unix.FR_ACT_TO_TBL, Mark: 0x10073, Mask: 0x1ffff, HasMask: true},
			// Tethering rule for wlan0 -> rmnet_data0
			{Family: unix.AF_INET, Priority: 21000, Table: 1010, Type: unix.FR_ACT_TO_TBL, IifName: "wlan0"},
		},
		RoutesV4: []RouteInfo{
			{Table: 1010, LinkIndex: 10, Dst: nil, Type: unix.RTN_UNICAST},
			// Root-mode WireGuard with custom table 51820
			{Table: 51820, LinkIndex: 30, Dst: nil, Type: unix.RTN_UNICAST},
		},
	}

	topo := Classify(raw, config.Default(), android.PrioritiesForSDK(35))

	if len(topo.Upstreams) != 1 || topo.Upstreams[0].Interface != "wg0" || topo.Upstreams[0].Table != 51820 {
		t.Fatalf("unexpected upstreams: %+v", topo.Upstreams)
	}
	if len(topo.Downstreams) != 1 || topo.Downstreams[0].Interface != "wlan0" {
		t.Fatalf("expected wlan0 detected as downstream, got %+v", topo.Downstreams)
	}
	wantMark := android.ExplicitNetMark(115)
	if topo.Downstreams[0].ReplyMark != wantMark {
		t.Fatalf("Android 15 PHYSICAL_LOCAL ReplyMark = 0x%x, want 0x%x", topo.Downstreams[0].ReplyMark, wantMark)
	}
	if topo.Fallback == nil || topo.Fallback.Interface != "rmnet_data0" {
		t.Fatalf("expected rmnet_data0 fallback, got %+v", topo.Fallback)
	}
}

func TestClassifyCustomUpstreamAndExcludeDownstream(t *testing.T) {
	raw := RawSnapshot{
		Links: []LinkInfo{
			{Index: 24, Name: "tun0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("172.19.0.1/30")}},
			{Index: 25, Name: "Meta", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("198.18.0.1/16")}},
			{Index: 28, Name: "ap0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("192.168.43.1/24")}},
			{Index: 29, Name: "rndis0", OperUp: true, IPv4Addrs: []net.IPNet{mustCIDR("192.168.42.129/24")}},
		},
		RulesV4: []RuleInfo{
			{Family: unix.AF_INET, Priority: 21000, Table: 1010, Type: unix.FR_ACT_TO_TBL, IifName: "ap0"},
			{Family: unix.AF_INET, Priority: 21000, Table: 1010, Type: unix.FR_ACT_TO_TBL, IifName: "rndis0"},
		},
		RoutesV4: []RouteInfo{
			{Table: 1024, LinkIndex: 24, Dst: nil, Type: unix.RTN_UNICAST},
			{Table: 2022, LinkIndex: 25, Dst: nil, Type: unix.RTN_UNICAST},
		},
	}

	cfg := config.Default()
	cfg.UpstreamInterfaces = []string{"Meta"}
	cfg.DownstreamExclude = []string{"rndis*"}

	topo := Classify(raw, cfg, android.PrioritiesForSDK(34))
	if len(topo.Upstreams) != 1 || topo.Upstreams[0].Interface != "Meta" || topo.Upstreams[0].Table != 2022 {
		t.Fatalf("expected custom Meta upstream on table 2022, got %+v", topo.Upstreams)
	}
	if len(topo.Downstreams) != 1 || topo.Downstreams[0].Interface != "ap0" {
		t.Fatalf("expected only ap0 downstream after excluding rndis*, got %+v", topo.Downstreams)
	}
}

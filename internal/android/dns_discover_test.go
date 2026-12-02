package android

import (
	"reflect"
	"testing"
)

func TestParseDumpsysConnectivity(t *testing.T) {
	fixture := `
Active default network: 103
Current Networks:
  NetworkAgentInfo{network{103}  handle{442381635597}  ni{WIFI[] - CONNECTED} Score(60) lp{{InterfaceName: wlan0 LinkAddresses: [ fe80::1/64,192.168.1.50/24 ] DnsAddresses: [ /192.168.1.1 ] Domains: lan MTU: 1500}}
  NetworkAgentInfo{network{108}  handle{463856472077}  ni{VPN[] - CONNECTED}
    netId=108
    LinkProperties: {InterfaceName: tun0 LinkAddresses: [ 172.19.0.1/30,fdfe:dcba:9876::1/126 ] Routes: [ 0.0.0.0/0 -> 0.0.0.0 tun0 mtu 0 ] DnsAddresses: [ /172.19.0.2, /fdfe:dcba:9876::2, /127.0.0.1 ] Domains: null MTU: 9000}
`
	res := ParseDumpsysConnectivity(fixture, "tun0")
	if res.NetID != 108 {
		t.Fatalf("NetID = %d, want 108", res.NetID)
	}
	want := []string{"172.19.0.2:53", "[fdfe:dcba:9876::2]:53"}
	if !reflect.DeepEqual(res.Servers, want) {
		t.Fatalf("Servers = %v, want %v", res.Servers, want)
	}

	wan := ParseDumpsysConnectivity(fixture, "wlan0")
	wantWan := []string{"192.168.1.1:53"}
	if !reflect.DeepEqual(wan.Servers, wantWan) {
		t.Fatalf("WAN Servers = %v, want %v", wan.Servers, wantWan)
	}
}

func TestParseDumpsysDNSResolver(t *testing.T) {
	fixture := `
NetId: 103
  DNS servers: size=1
    192.168.1.1
  Search domains: size=0

NetId: 108
  DNS servers: size=2
    198.18.0.2
    1.1.1.1
  Search domains: size=0
`
	got := ParseDumpsysDNSResolver(fixture, 108)
	want := []string{"198.18.0.2:53", "1.1.1.1:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

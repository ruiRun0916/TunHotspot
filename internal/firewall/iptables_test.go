package firewall

import (
	"strings"
	"testing"
)

func TestBuildIPv4Restore(t *testing.T) {
	state := DesiredState{
		Downstreams: []DownstreamSpec{
			{
				Interface: "ap0",
				IPv4:      "192.168.43.1",
				Subnet:    "192.168.43.0/24",
				DNSUDP:    45353,
				DNSTCP:    45354,
			},
		},
		UpstreamsV4: []UpstreamSpec{
			{Interface: "tun0"},
		},
		BlockedMACs:    []string{"aa:bb:cc:dd:ee:ff"},
		LeakProtection: true,
		DNSEnabled:     true,
		DNSHijackAll:   false,
	}

	got := BuildIPv4Restore(state)

	mustContain := []string{
		":vpnhs_fwd - [0:0]",
		"-A vpnhs_fwd -i ap0 -m mac --mac-source aa:bb:cc:dd:ee:ff -j REJECT --reject-with icmp-admin-prohibited",
		"-A vpnhs_fwd -i ap0 -o tun0 -j ACCEPT",
		"-A vpnhs_fwd -i tun0 -o ap0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A vpnhs_fwd -i ap0 ! -o ap0 -j REJECT --reject-with icmp-net-unreachable",
		"-A vpnhs_dns_in -i ap0 -d 192.168.43.1 -p udp --dport 45353 -m conntrack --ctorigdstport 53 -j ACCEPT",
		"-A vpnhs_dns_in -p udp --dport 45353 -j REJECT --reject-with icmp-port-unreachable",
		"-A vpnhs_nat -s 192.168.43.0/24 -o tun0 -j MASQUERADE",
		"-A vpnhs_dns_nat -i ap0 -m mac --mac-source aa:bb:cc:dd:ee:ff -p udp --dport 53 -j RETURN",
		"-A vpnhs_dns_nat -i ap0 -d 192.168.43.1 -p udp --dport 53 -j DNAT --to-destination 192.168.43.1:45353",
		"-A vpnhs_dns_nat -i ap0 -d 192.168.43.1 -p tcp --dport 53 -j DNAT --to-destination 192.168.43.1:45354",
	}
	for _, want := range mustContain {
		if !strings.Contains(got, want) {
			t.Errorf("BuildIPv4Restore missing %q\nfull output:\n%s", want, got)
		}
	}

	// Verify blocked MAC reject precedes ACCEPT in vpnhs_fwd
	idxBlock := strings.Index(got, "--mac-source aa:bb:cc:dd:ee:ff")
	idxAccept := strings.Index(got, "-i ap0 -o tun0 -j ACCEPT")
	if idxBlock < 0 || idxAccept < 0 || idxBlock > idxAccept {
		t.Errorf("blocked MAC rule must come before ACCEPT rule")
	}

	// Verify DNSHijackAll omits -d <gateway>
	state.DNSHijackAll = true
	gotHijack := BuildIPv4Restore(state)
	if !strings.Contains(gotHijack, "-A vpnhs_dns_nat -i ap0 -p udp --dport 53 -j DNAT --to-destination 192.168.43.1:45353") {
		t.Errorf("DNSHijackAll should match any destination on port 53:\n%s", gotHijack)
	}
}

func TestBuildIPv6BlockAndNAT66(t *testing.T) {
	state := DesiredState{
		Downstreams:    []DownstreamSpec{{Interface: "ap0"}},
		UpstreamsV6:    []UpstreamSpec{{Interface: "tun0", HasIPv6: true}},
		LeakProtection: true,
	}

	blk := BuildIPv6BlockRestore(state)
	if !strings.Contains(blk, "-A vpnhs_v6_flt -i ap0 -j REJECT") || !strings.Contains(blk, "-A vpnhs_v6_flt -o ap0 -j REJECT") {
		t.Fatalf("unexpected block output:\n%s", blk)
	}

	n66 := BuildIPv6NAT66Restore(state)
	if !strings.Contains(n66, "-A vpnhs_v6_flt -i ap0 -o tun0 -j ACCEPT") || !strings.Contains(n66, "-A vpnhs_v6_nat -o tun0 -j MASQUERADE") {
		t.Fatalf("unexpected nat66 output:\n%s", n66)
	}
}

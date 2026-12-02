package android

import (
	"os"
	"strings"
)

var leasePaths = []string{
	"/data/misc/apexdata/com.android.tethering/misc/dhcp/dnsmasq.leases",
	"/data/misc/dhcp/dnsmasq.leases",
	"/data/misc/net/dnsmasq.leases",
}

// ReadDHCPLeases reads Android's dnsmasq lease table (best-effort) and returns
// a map from lowercase MAC address to client hostname.
func ReadDHCPLeases() map[string]string {
	hosts := make(map[string]string)
	for _, p := range leasePaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			// Format: <expiry> <mac> <ip> <hostname> [client-id]
			if len(fields) < 4 {
				continue
			}
			mac := strings.ToLower(fields[1])
			host := fields[3]
			if host != "" && host != "*" {
				hosts[mac] = host
			}
		}
	}
	return hosts
}

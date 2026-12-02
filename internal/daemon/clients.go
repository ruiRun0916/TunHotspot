package daemon

import (
	"slices"
	"strings"

	"github.com/ruiRun0916/VPNHotspot-/internal/android"
	"github.com/ruiRun0916/VPNHotspot-/internal/netstate"
	"github.com/vishvananda/netlink"
)

type Client struct {
	Interface string   `json:"interface"`
	MAC       string   `json:"mac"`
	IPv4      []string `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
	Hostname  string   `json:"hostname,omitempty"`
	State     string   `json:"state"`
	Blocked   bool     `json:"blocked"`
}

// BuildClients aggregates active hotspot clients on downstreams from netlink
// neighbours, DHCP lease hostnames, and the configured MAC blocklist.
func BuildClients(topo netstate.Topology, blockedMACs []string) []Client {
	downSet := make(map[string]bool, len(topo.Downstreams))
	for _, d := range topo.Downstreams {
		downSet[d.Interface] = true
	}
	blockedSet := make(map[string]bool, len(blockedMACs))
	for _, mac := range blockedMACs {
		blockedSet[strings.ToLower(mac)] = true
	}

	leases := android.ReadDHCPLeases()

	type key struct {
		iface string
		mac   string
	}
	byKey := make(map[key]*Client)
	for _, n := range topo.Neighbours {
		if !downSet[n.LinkName] {
			continue
		}
		k := key{iface: n.LinkName, mac: n.MAC}
		c, ok := byKey[k]
		if !ok {
			c = &Client{
				Interface: n.LinkName,
				MAC:       n.MAC,
				Hostname:  leases[n.MAC],
				State:     nudStateName(n.State),
				Blocked:   blockedSet[n.MAC],
			}
			byKey[k] = c
		} else if stateRank(n.State) < stateRankName(c.State) {
			c.State = nudStateName(n.State)
		}

		if ip4 := n.IP.To4(); ip4 != nil {
			s := ip4.String()
			if !slices.Contains(c.IPv4, s) {
				c.IPv4 = append(c.IPv4, s)
			}
		} else if n.IP != nil && !n.IP.IsLinkLocalUnicast() {
			s := n.IP.String()
			if !slices.Contains(c.IPv6, s) {
				c.IPv6 = append(c.IPv6, s)
			}
		}
	}

	clients := make([]Client, 0, len(byKey))
	for _, c := range byKey {
		slices.Sort(c.IPv4)
		slices.Sort(c.IPv6)
		clients = append(clients, *c)
	}
	slices.SortFunc(clients, func(a, b Client) int {
		if a.Interface != b.Interface {
			return strings.Compare(a.Interface, b.Interface)
		}
		return strings.Compare(a.MAC, b.MAC)
	})
	return clients
}

func nudStateName(state int) string {
	switch {
	case state&netlink.NUD_REACHABLE != 0:
		return "REACHABLE"
	case state&netlink.NUD_PERMANENT != 0:
		return "PERMANENT"
	case state&netlink.NUD_DELAY != 0:
		return "DELAY"
	case state&netlink.NUD_PROBE != 0:
		return "PROBE"
	case state&netlink.NUD_STALE != 0:
		return "STALE"
	case state&netlink.NUD_INCOMPLETE != 0:
		return "INCOMPLETE"
	default:
		return "UNKNOWN"
	}
}

func stateRank(state int) int {
	return stateRankName(nudStateName(state))
}

func stateRankName(name string) int {
	switch name {
	case "REACHABLE":
		return 0
	case "PERMANENT":
		return 1
	case "DELAY":
		return 2
	case "PROBE":
		return 3
	case "STALE":
		return 4
	default:
		return 5
	}
}

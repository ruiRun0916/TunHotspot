package android

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	reInterfaceName = regexp.MustCompile(`InterfaceName:\s*([A-Za-z0-9_.-]+)`)
	reDnsAddresses  = regexp.MustCompile(`DnsAddresses:\s*\[([^\]]*)\]`)
	reNetID         = regexp.MustCompile(`(?:NetworkAgentInfo\{[^\n]*?\[(\d+)\]|netId[=:\s]+(\d+)|Network\s*\[(\d+)\])`)
	reResolverNetID = regexp.MustCompile(`^\s*NetId:\s*(\d+)`)
)

// DiscoveredDNS holds DNS servers discovered for a specific upstream interface/netId.
type DiscoveredDNS struct {
	Servers []string // normalized "ip:53" entries (IPv4 preferred first)
	NetID   uint32   // discovered Android netId, if found
}

// DiscoverUpstreamDNS queries Android's dumpsys connectivity and dumpsys dnsresolver
// to find the DNS servers configured on an interface (e.g. tun0's Fake-IP DNS like 172.19.0.2).
func DiscoverUpstreamDNS(ctx context.Context, iface string, knownNetID uint32) DiscoveredDNS {
	var result DiscoveredDNS
	result.NetID = knownNetID

	dumpsys := resolveBinary("/system/bin/dumpsys", "dumpsys")
	if dumpsys == "" {
		return result
	}

	// 1. Try dumpsys connectivity (maps InterfaceName -> DnsAddresses + NetID reliably across Android 10-16+)
	if out, err := runCommand(ctx, 4*time.Second, dumpsys, "connectivity"); err == nil && out != "" {
		parsed := ParseDumpsysConnectivity(out, iface)
		if parsed.NetID != 0 && result.NetID == 0 {
			result.NetID = parsed.NetID
		}
		result.Servers = mergeUnique(result.Servers, parsed.Servers)
	}

	// 2. If we have a netId and still no DNS servers (or want additional servers), check dumpsys dnsresolver
	if result.NetID != 0 && len(result.Servers) == 0 {
		if out, err := runCommand(ctx, 4*time.Second, dumpsys, "dnsresolver"); err == nil && out != "" {
			servers := ParseDumpsysDNSResolver(out, result.NetID)
			result.Servers = mergeUnique(result.Servers, servers)
		}
	}

	return result
}

// ParseDumpsysConnectivity extracts DNS servers and netId for the given interface
// from `dumpsys connectivity` output.
func ParseDumpsysConnectivity(output, iface string) DiscoveredDNS {
	var res DiscoveredDNS
	if iface == "" {
		return res
	}

	var v4Servers []string
	var v6Servers []string

	lines := strings.Split(output, "\n")
	var currentNetID uint32
	for i, line := range lines {
		// Track the enclosing NetworkAgentInfo / Network header's netId
		if strings.Contains(line, "NetworkAgentInfo") || strings.Contains(line, "netId=") || strings.Contains(line, "NetId:") {
			if nid := extractNetID(line); nid > 0 {
				currentNetID = nid
			}
		}

		if !strings.Contains(line, "InterfaceName:") {
			continue
		}
		m := reInterfaceName.FindStringSubmatch(line)
		if len(m) < 2 || m[1] != iface {
			continue
		}

		// Collect the LinkProperties slice (usually all on this line, sometimes spans 1-3 lines)
		chunk := line
		if !strings.Contains(chunk, "DnsAddresses:") {
			for j := i + 1; j < len(lines) && j <= i+6; j++ {
				chunk += " " + lines[j]
				if strings.Contains(lines[j], "DnsAddresses:") {
					break
				}
			}
		}

		if nid := extractNetID(line); nid > 0 {
			res.NetID = nid
		} else if currentNetID > 0 && res.NetID == 0 {
			res.NetID = currentNetID
		}

		dm := reDnsAddresses.FindStringSubmatch(chunk)
		if len(dm) < 2 {
			continue
		}
		for _, token := range strings.Split(dm[1], ",") {
			ip := parseJavaInetAddress(token)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
				continue
			}
			addr := net.JoinHostPort(ip.String(), "53")
			if ip.To4() != nil {
				if !slices.Contains(v4Servers, addr) {
					v4Servers = append(v4Servers, addr)
				}
			} else {
				if !slices.Contains(v6Servers, addr) {
					v6Servers = append(v6Servers, addr)
				}
			}
		}
	}

	res.Servers = append(v4Servers, v6Servers...)
	return res
}

// ParseDumpsysDNSResolver extracts DNS server IPs for a given netId from `dumpsys dnsresolver`.
func ParseDumpsysDNSResolver(output string, netID uint32) []string {
	if netID == 0 {
		return nil
	}
	var v4Servers []string
	var v6Servers []string

	lines := strings.Split(output, "\n")
	inTargetNet := false
	inServersBlock := false
	for _, line := range lines {
		if m := reResolverNetID.FindStringSubmatch(line); len(m) == 2 {
			id, _ := strconv.ParseUint(m[1], 10, 32)
			inTargetNet = uint32(id) == netID
			inServersBlock = false
			continue
		}
		if !inTargetNet {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "DNS servers:") {
			inServersBlock = true
			continue
		}
		if inServersBlock {
			if trimmed == "" || strings.Contains(trimmed, ":") && net.ParseIP(trimmed) == nil {
				// Another key header like "No DNS servers defined" or "Search domains:"
				if !strings.HasPrefix(trimmed, "[") {
					inServersBlock = false
					continue
				}
			}
			ip := parseJavaInetAddress(trimmed)
			if ip == nil {
				// Some versions format as "172.19.0.2 (..."
				fields := strings.Fields(trimmed)
				if len(fields) > 0 {
					ip = parseJavaInetAddress(fields[0])
				}
			}
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
				continue
			}
			addr := net.JoinHostPort(ip.String(), "53")
			if ip.To4() != nil {
				if !slices.Contains(v4Servers, addr) {
					v4Servers = append(v4Servers, addr)
				}
			} else {
				if !slices.Contains(v6Servers, addr) {
					v6Servers = append(v6Servers, addr)
				}
			}
		}
	}
	return append(v4Servers, v6Servers...)
}

func extractNetID(line string) uint32 {
	m := reNetID.FindStringSubmatch(line)
	for i := 1; i < len(m); i++ {
		if m[i] != "" {
			if id, err := strconv.ParseUint(m[i], 10, 32); err == nil && id > 0 && id <= 65535 {
				return uint32(id)
			}
		}
	}
	return 0
}

// parseJavaInetAddress handles formats like "/172.19.0.2", "172.19.0.2", "dns.google/8.8.8.8", "[/2606:4700::1111]".
func parseJavaInetAddress(raw string) net.IP {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "[]")
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	// Strip IPv6 zone if any
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	return net.ParseIP(strings.TrimSpace(s))
}

func mergeUnique(dst, src []string) []string {
	for _, s := range src {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func runCommand(ctx context.Context, timeout time.Duration, bin string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(c, bin, args...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

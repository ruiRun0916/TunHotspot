package netstate

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/ruiRun0916/VPNHotspot-/internal/android"
	"github.com/ruiRun0916/VPNHotspot-/internal/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var (
	reVPNIface    = regexp.MustCompile(`^(tun|wg|ppp|ipsec|xfrm|tailscale|utun|zt)[a-zA-Z0-9_.-]*$`)
	reTetherIface = regexp.MustCompile(`^(ap|swlan|softap|sap|uap|wifi-ap|rndis|ncm|bt-pan|bnep|p2p-)[a-zA-Z0-9_.-]*$`)
	reIgnoreIface = regexp.MustCompile(`^(lo|dummy|ifb|sit|ip6tnl|gre|erspan|v4-|r_rmnet|rmnet_ipa|bond)[a-zA-Z0-9_.-]*$`)
	reWANCellular = regexp.MustCompile(`^(rmnet|ccmni|clat|wwan|pdp|seth_lte)[a-zA-Z0-9_.-]*$`)
)

type LinkInfo struct {
	Index          int
	Name           string
	OperUp         bool
	IsLoopback     bool
	IsPointToPoint bool
	MTU            int
	HardwareAddr   string
	IPv4Addrs      []net.IPNet
	IPv6Addrs      []net.IPNet
}

type RouteInfo struct {
	Table     int
	LinkIndex int
	Dst       *net.IPNet
	Gw        net.IP
	Type      int
	Scope     netlink.Scope
}

type NeighInfo struct {
	LinkIndex int
	LinkName  string
	IP        net.IP
	MAC       string
	State     int
}

type RawSnapshot struct {
	Links      []LinkInfo
	RulesV4    []RuleInfo
	RulesV6    []RuleInfo
	RoutesV4   []RouteInfo
	RoutesV6   []RouteInfo
	Neighbours []NeighInfo
}

type UpstreamInfo struct {
	Interface string `json:"interface"`
	IfIndex   int    `json:"ifindex"`
	Table     int    `json:"table"`
	NetID     uint32 `json:"net_id"`
	HasIPv6   bool   `json:"has_ipv6"`
	Source    string `json:"source"`
}

type DownstreamInfo struct {
	Interface  string `json:"interface"`
	IfIndex    int    `json:"ifindex"`
	IPv4       string `json:"ipv4"`
	Subnet     string `json:"subnet"`
	LocalNetID uint32 `json:"local_net_id"`
	ReplyMark  uint32 `json:"reply_mark"`
	Reason     string `json:"reason"`
}

type InterfaceSummary struct {
	Name    string   `json:"name"`
	IfIndex int      `json:"ifindex"`
	Up      bool     `json:"up"`
	MTU     int      `json:"mtu"`
	IPv4    []string `json:"ipv4"`
	IPv6    []string `json:"ipv6"`
	Role    string   `json:"role"` // "vpn", "fallback", "downstream", "other"
	Table   int      `json:"table,omitempty"`
	NetID   uint32   `json:"net_id,omitempty"`
}

type Topology struct {
	Upstreams   []UpstreamInfo     `json:"upstreams"`
	Fallback    *UpstreamInfo      `json:"fallback,omitempty"`
	Downstreams []DownstreamInfo   `json:"downstreams"`
	Interfaces  []InterfaceSummary `json:"interfaces"`
	Neighbours  []NeighInfo        `json:"-"`
}

// ReadRawSnapshot queries the live Linux kernel networking state via rtnetlink.
func ReadRawSnapshot() (RawSnapshot, error) {
	var snap RawSnapshot

	links, err := netlink.LinkList()
	if err != nil {
		return snap, fmt.Errorf("netlink LinkList: %w", err)
	}
	indexToName := make(map[int]string, len(links))
	snap.Links = make([]LinkInfo, 0, len(links))
	for _, l := range links {
		attrs := l.Attrs()
		if attrs == nil {
			continue
		}
		indexToName[attrs.Index] = attrs.Name
		li := LinkInfo{
			Index:          attrs.Index,
			Name:           attrs.Name,
			OperUp:         attrs.Flags&net.FlagUp != 0,
			IsLoopback:     attrs.Flags&net.FlagLoopback != 0,
			IsPointToPoint: attrs.Flags&net.FlagPointToPoint != 0,
			MTU:            attrs.MTU,
		}
		if len(attrs.HardwareAddr) == 6 {
			li.HardwareAddr = strings.ToLower(attrs.HardwareAddr.String())
		}
		if addrs, err := netlink.AddrList(l, unix.AF_INET); err == nil {
			for _, a := range addrs {
				if a.IPNet != nil && a.IPNet.IP != nil {
					li.IPv4Addrs = append(li.IPv4Addrs, *a.IPNet)
				}
			}
		}
		if addrs, err := netlink.AddrList(l, unix.AF_INET6); err == nil {
			for _, a := range addrs {
				if a.IPNet != nil && a.IPNet.IP != nil {
					li.IPv6Addrs = append(li.IPv6Addrs, *a.IPNet)
				}
			}
		}
		snap.Links = append(snap.Links, li)
	}

	if snap.RulesV4, err = ListRules(unix.AF_INET); err != nil {
		return snap, err
	}
	if snap.RulesV6, err = ListRules(unix.AF_INET6); err != nil {
		// IPv6 may be disabled on rare kernels; keep going with empty v6 rules.
		snap.RulesV6 = nil
	}

	if routes4, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE); err == nil {
		snap.RoutesV4 = convertRoutes(routes4)
	} else {
		return snap, fmt.Errorf("netlink RouteListFiltered v4: %w", err)
	}
	if routes6, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE); err == nil {
		snap.RoutesV6 = convertRoutes(routes6)
	}

	snap.Neighbours = ReadNeighbours(indexToName)
	return snap, nil
}

// ReadNeighbours dumps current valid IPv4/IPv6 kernel neighbour entries mapped by indexToName.
func ReadNeighbours(indexToName map[int]string) []NeighInfo {
	var out []NeighInfo
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		neighs, err := netlink.NeighList(0, fam)
		if err != nil {
			continue
		}
		for _, n := range neighs {
			if len(n.HardwareAddr) != 6 || n.IP == nil {
				continue
			}
			// Filter multicast/broadcast/zero MACs
			if n.HardwareAddr[0]&1 != 0 || isZeroMAC(n.HardwareAddr) {
				continue
			}
			// Filter failed/noarp entries
			if n.State&(netlink.NUD_FAILED|netlink.NUD_NOARP) != 0 {
				continue
			}
			out = append(out, NeighInfo{
				LinkIndex: n.LinkIndex,
				LinkName:  indexToName[n.LinkIndex],
				IP:        n.IP,
				MAC:       strings.ToLower(n.HardwareAddr.String()),
				State:     n.State,
			})
		}
	}
	return out
}

func convertRoutes(in []netlink.Route) []RouteInfo {
	out := make([]RouteInfo, 0, len(in))
	for _, r := range in {
		out = append(out, RouteInfo{
			Table:     r.Table,
			LinkIndex: r.LinkIndex,
			Dst:       r.Dst,
			Gw:        r.Gw,
			Type:      r.Type,
			Scope:     r.Scope,
		})
	}
	return out
}

// Classify analyzes a RawSnapshot using config and Android rule priorities to
// determine active VPN upstreams, fallback WAN, and active hotspot downstreams.
func Classify(raw RawSnapshot, cfg config.Config, prio android.RulePriorities) Topology {
	var topo Topology
	topo.Neighbours = raw.Neighbours

	linkByIndex := make(map[int]LinkInfo, len(raw.Links))
	linkByName := make(map[string]LinkInfo, len(raw.Links))
	for _, l := range raw.Links {
		linkByIndex[l.Index] = l
		linkByName[l.Name] = l
	}

	upstreamPatterns := compilePatterns(cfg.UpstreamInterfaces)
	fallbackPatterns := compilePatterns(cfg.FallbackInterfaces)
	downIncludePatterns := compilePatterns(cfg.DownstreamInclude)
	downExcludePatterns := compilePatterns(cfg.DownstreamExclude)

	// Index tethering rule iifs and local_network (table 97) interfaces
	tetherRuleIifs := make(map[string]bool)
	tetherRuleTargets := make([]int, 0)
	vpnRuleTables := make(map[int]bool)
	defaultNetTables := make([]int, 0)

	// Android default network rule priority is 22000 (API 31+) or 19000 (API 29-30)
	defaultRulePrio := prio.Tethering + 1000

	for _, r := range raw.RulesV4 {
		// System tethering rule: priority 21000 / 18000, iif <downstream>, lookup <upstream_table>
		if (r.Priority == prio.Tethering || r.Priority == 21000 || r.Priority == 18000) &&
			r.IifName != "" && r.IifName != "lo" && r.Type == unix.FR_ACT_TO_TBL {
			tetherRuleIifs[r.IifName] = true
			if r.Table > 0 && !slices.Contains(tetherRuleTargets, r.Table) {
				tetherRuleTargets = append(tetherRuleTargets, r.Table)
			}
		}

		// AOSP VPN UID rules sit at 11000..15999 with uidrange ending > 0 (excludes oif uidrange 0-0 at 10500)
		if r.Priority >= 11000 && r.Priority <= 15999 && r.HasUIDRange && r.UIDEnd > 0 &&
			r.Type == unix.FR_ACT_TO_TBL && r.Table > 0 && r.Table != android.LocalNetworkTableID && r.Table != 255 {
			vpnRuleTables[r.Table] = true
		}

		// AOSP default network rule (priority 22000 / 19000)
		if (r.Priority == defaultRulePrio || r.Priority == 22000 || r.Priority == 19000) &&
			r.Type == unix.FR_ACT_TO_TBL && r.Table >= android.InterfaceTableBase {
			if !slices.Contains(defaultNetTables, r.Table) {
				defaultNetTables = append(defaultNetTables, r.Table)
			}
		}
	}

	localNetworkLinks := make(map[int]bool)
	for _, rt := range raw.RoutesV4 {
		if rt.Table == android.LocalNetworkTableID && rt.LinkIndex > 0 && rt.Type == unix.RTN_UNICAST {
			localNetworkLinks[rt.LinkIndex] = true
		}
	}

	// Build helper to resolve table + netId + IPv6 for a link
	resolveUpstream := func(l LinkInfo, source string) (UpstreamInfo, bool) {
		table := findTableForLink(raw.RoutesV4, l.Index)
		if table == 0 {
			// Check if table 1000+ifindex is referenced by any VPN rule even if routes are still settling
			androidTbl := android.InterfaceTableBase + l.Index
			if vpnRuleTables[androidTbl] {
				table = androidTbl
			}
		}
		if table == 0 {
			return UpstreamInfo{}, false
		}
		netID := findNetIDForTable(raw.RulesV4, table)
		hasV6 := hasIPv6RouteInTable(raw.RoutesV6, table, l.Index)
		return UpstreamInfo{
			Interface: l.Name,
			IfIndex:   l.Index,
			Table:     table,
			NetID:     netID,
			HasIPv6:   hasV6,
			Source:    source,
		}, true
	}

	// 1. Detect Primary VPN Upstreams
	seenUpstream := make(map[string]bool)
	if len(upstreamPatterns) > 0 {
		for _, re := range upstreamPatterns {
			for _, l := range raw.Links {
				if !l.OperUp || l.IsLoopback || seenUpstream[l.Name] || !re.MatchString(l.Name) {
					continue
				}
				if up, ok := resolveUpstream(l, "custom"); ok {
					topo.Upstreams = append(topo.Upstreams, up)
					seenUpstream[l.Name] = true
				}
			}
		}
	} else {
		// Pass A: Interfaces referenced by Android VPN UID rules
		var ruleUpstreams []UpstreamInfo
		for tbl := range vpnRuleTables {
			idx := findLinkForTable(raw.RoutesV4, tbl, linkByIndex)
			if idx == 0 {
				continue
			}
			l, ok := linkByIndex[idx]
			if !ok || !l.OperUp || l.IsLoopback || reIgnoreIface.MatchString(l.Name) || seenUpstream[l.Name] {
				continue
			}
			if matchesAny(l.Name, downIncludePatterns) || tetherRuleIifs[l.Name] {
				continue
			}
			up := UpstreamInfo{
				Interface: l.Name,
				IfIndex:   l.Index,
				Table:     tbl,
				NetID:     findNetIDForTable(raw.RulesV4, tbl),
				HasIPv6:   hasIPv6RouteInTable(raw.RoutesV6, tbl, l.Index),
				Source:    "android-vpn-rule",
			}
			ruleUpstreams = append(ruleUpstreams, up)
			seenUpstream[l.Name] = true
		}
		slices.SortFunc(ruleUpstreams, compareUpstreams)
		topo.Upstreams = append(topo.Upstreams, ruleUpstreams...)

		// Pass B: UP VPN-named interfaces (catches root-mode Clash/sing-box TUN, wg-quick, Tailscale, OpenVPN)
		var ifaceUpstreams []UpstreamInfo
		for _, l := range raw.Links {
			if !l.OperUp || l.IsLoopback || seenUpstream[l.Name] || !reVPNIface.MatchString(l.Name) {
				continue
			}
			if matchesAny(l.Name, downIncludePatterns) || tetherRuleIifs[l.Name] {
				continue
			}
			if up, ok := resolveUpstream(l, "vpn-iface"); ok {
				ifaceUpstreams = append(ifaceUpstreams, up)
				seenUpstream[l.Name] = true
			}
		}
		slices.SortFunc(ifaceUpstreams, compareUpstreams)
		topo.Upstreams = append(topo.Upstreams, ifaceUpstreams...)
	}

	// 2. Detect Active Hotspot / Tethering Downstreams
	// First identify provisional fallback WAN candidates so we never misclassify WAN as downstream.
	wanTables := append(append([]int(nil), defaultNetTables...), tetherRuleTargets...)
	wanLinkIndices := make(map[int]bool)
	for _, tbl := range wanTables {
		if idx := findLinkForTable(raw.RoutesV4, tbl, linkByIndex); idx > 0 {
			wanLinkIndices[idx] = true
		}
	}

	seenDownstream := make(map[string]bool)
	for _, l := range raw.Links {
		if !l.OperUp || l.IsLoopback || seenUpstream[l.Name] || reIgnoreIface.MatchString(l.Name) || reWANCellular.MatchString(l.Name) {
			continue
		}
		if matchesAny(l.Name, downExcludePatterns) {
			continue
		}
		ip4, subnet, ok := pickDownstreamIPv4(l.IPv4Addrs)
		if !ok {
			continue
		}

		reason := ""
		switch {
		case matchesAny(l.Name, downIncludePatterns):
			reason = "custom"
		case tetherRuleIifs[l.Name]:
			reason = "tether-rule"
		case localNetworkLinks[l.Index] && !wanLinkIndices[l.Index]:
			reason = "local-network"
		case reTetherIface.MatchString(l.Name) && isPrivateIPv4(ip4) && !wanLinkIndices[l.Index]:
			reason = "tether-iface"
		}
		if reason == "" {
			continue
		}

		// Determine reply mark for our downstream DNS proxy socket:
		// Android 15 25Q4+ PHYSICAL_LOCAL puts downstream into its own netId/table (1000+ifindex) instead of table 97.
		localNetID := uint32(0)
		replyMark := android.DaemonReplyMark
		if !localNetworkLinks[l.Index] {
			if nid := findNetIDForTable(raw.RulesV4, android.InterfaceTableBase+l.Index); nid > 0 {
				localNetID = nid
				replyMark = android.ExplicitNetMark(nid)
			}
		}

		topo.Downstreams = append(topo.Downstreams, DownstreamInfo{
			Interface:  l.Name,
			IfIndex:    l.Index,
			IPv4:       ip4.String(),
			Subnet:     subnet,
			LocalNetID: localNetID,
			ReplyMark:  replyMark,
			Reason:     reason,
		})
		seenDownstream[l.Name] = true
	}
	slices.SortFunc(topo.Downstreams, func(a, b DownstreamInfo) int {
		return strings.Compare(a.Interface, b.Interface)
	})

	// 3. Detect Fallback WAN Upstream
	if len(fallbackPatterns) > 0 {
		for _, re := range fallbackPatterns {
			for _, l := range raw.Links {
				if !l.OperUp || l.IsLoopback || seenUpstream[l.Name] || seenDownstream[l.Name] || !re.MatchString(l.Name) {
					continue
				}
				if up, ok := resolveUpstream(l, "custom-fallback"); ok {
					topo.Fallback = &up
					break
				}
			}
			if topo.Fallback != nil {
				break
			}
		}
	} else {
		// Prefer Android's default network table / tethering upstream target
		for _, tbl := range wanTables {
			idx := findLinkForTable(raw.RoutesV4, tbl, linkByIndex)
			if idx == 0 {
				continue
			}
			l, ok := linkByIndex[idx]
			if !ok || !l.OperUp || l.IsLoopback || seenUpstream[l.Name] || seenDownstream[l.Name] || reIgnoreIface.MatchString(l.Name) {
				continue
			}
			up := UpstreamInfo{
				Interface: l.Name,
				IfIndex:   l.Index,
				Table:     tbl,
				NetID:     findNetIDForTable(raw.RulesV4, tbl),
				HasIPv6:   hasIPv6RouteInTable(raw.RoutesV6, tbl, l.Index),
				Source:    "android-default",
			}
			topo.Fallback = &up
			break
		}
		// Fallback heuristic: any non-VPN, non-downstream UP link with a default IPv4 route
		if topo.Fallback == nil {
			for _, l := range raw.Links {
				if !l.OperUp || l.IsLoopback || seenUpstream[l.Name] || seenDownstream[l.Name] ||
					reIgnoreIface.MatchString(l.Name) || reVPNIface.MatchString(l.Name) {
					continue
				}
				if tbl := findDefaultRouteTableForLink(raw.RoutesV4, l.Index); tbl > 0 {
					up := UpstreamInfo{
						Interface: l.Name,
						IfIndex:   l.Index,
						Table:     tbl,
						NetID:     findNetIDForTable(raw.RulesV4, tbl),
						HasIPv6:   hasIPv6RouteInTable(raw.RoutesV6, tbl, l.Index),
						Source:    "default-route",
					}
					topo.Fallback = &up
					break
				}
			}
		}
	}

	// 4. Build interface summary list for WebUI/CLI
	topo.Interfaces = make([]InterfaceSummary, 0, len(raw.Links))
	for _, l := range raw.Links {
		if l.IsLoopback || reIgnoreIface.MatchString(l.Name) {
			continue
		}
		role := "other"
		var tbl int
		var nid uint32
		for _, u := range topo.Upstreams {
			if u.Interface == l.Name {
				role = "vpn"
				tbl = u.Table
				nid = u.NetID
				break
			}
		}
		if role == "other" && topo.Fallback != nil && topo.Fallback.Interface == l.Name {
			role = "fallback"
			tbl = topo.Fallback.Table
			nid = topo.Fallback.NetID
		}
		if role == "other" && seenDownstream[l.Name] {
			role = "downstream"
		}
		summary := InterfaceSummary{
			Name:    l.Name,
			IfIndex: l.Index,
			Up:      l.OperUp,
			MTU:     l.MTU,
			Role:    role,
			Table:   tbl,
			NetID:   nid,
		}
		for _, a := range l.IPv4Addrs {
			summary.IPv4 = append(summary.IPv4, a.String())
		}
		for _, a := range l.IPv6Addrs {
			if !a.IP.IsLinkLocalUnicast() {
				summary.IPv6 = append(summary.IPv6, a.String())
			}
		}
		topo.Interfaces = append(topo.Interfaces, summary)
	}
	slices.SortFunc(topo.Interfaces, func(a, b InterfaceSummary) int {
		return strings.Compare(a.Name, b.Name)
	})

	return topo
}

func findTableForLink(routes []RouteInfo, ifindex int) int {
	androidTable := android.InterfaceTableBase + ifindex
	hasAndroidTable := false
	for _, rt := range routes {
		if rt.LinkIndex != ifindex || rt.Type != unix.RTN_UNICAST {
			continue
		}
		if rt.Table == androidTable {
			hasAndroidTable = true
			if isDefaultOrSplitDefaultV4(rt.Dst) {
				return androidTable
			}
		}
	}
	if hasAndroidTable {
		return androidTable
	}
	if tbl := findDefaultRouteTableForLink(routes, ifindex); tbl > 0 {
		return tbl
	}
	// Last resort: any non-system unicast route table for this interface
	for _, rt := range routes {
		if rt.LinkIndex == ifindex && rt.Type == unix.RTN_UNICAST &&
			rt.Table > 0 && rt.Table != 255 && rt.Table != android.LocalNetworkTableID {
			return rt.Table
		}
	}
	return 0
}

func findDefaultRouteTableForLink(routes []RouteInfo, ifindex int) int {
	for _, rt := range routes {
		if rt.LinkIndex != ifindex || rt.Type != unix.RTN_UNICAST {
			continue
		}
		if rt.Table == 255 || rt.Table == android.LocalNetworkTableID || rt.Table == 0 {
			continue
		}
		if isDefaultOrSplitDefaultV4(rt.Dst) {
			return rt.Table
		}
	}
	return 0
}

func findLinkForTable(routes []RouteInfo, table int, links map[int]LinkInfo) int {
	// Prefer the interface owning a default/split-default route in this table
	for _, rt := range routes {
		if rt.Table == table && rt.LinkIndex > 0 && rt.Type == unix.RTN_UNICAST && isDefaultOrSplitDefaultV4(rt.Dst) {
			if _, ok := links[rt.LinkIndex]; ok {
				return rt.LinkIndex
			}
		}
	}
	// Otherwise match Android's 1000+ifindex convention
	if table >= android.InterfaceTableBase {
		idx := table - android.InterfaceTableBase
		if _, ok := links[idx]; ok {
			return idx
		}
	}
	// Otherwise first unicast route link in this table
	for _, rt := range routes {
		if rt.Table == table && rt.LinkIndex > 0 && rt.Type == unix.RTN_UNICAST {
			if _, ok := links[rt.LinkIndex]; ok {
				return rt.LinkIndex
			}
		}
	}
	return 0
}

func findNetIDForTable(rules []RuleInfo, table int) uint32 {
	for _, r := range rules {
		if r.Table != table || r.Type != unix.FR_ACT_TO_TBL || !r.HasMask {
			continue
		}
		if r.Mask&android.FwmarkNetIDMask == android.FwmarkNetIDMask {
			nid := r.Mark & android.FwmarkNetIDMask
			if nid > 0 && nid != android.LocalNetID {
				return nid
			}
		}
	}
	return 0
}

func hasIPv6RouteInTable(routes6 []RouteInfo, table, ifindex int) bool {
	for _, rt := range routes6 {
		if rt.Table != table || rt.LinkIndex != ifindex || rt.Type != unix.RTN_UNICAST {
			continue
		}
		if rt.Dst == nil {
			return true
		}
		ones, _ := rt.Dst.Mask.Size()
		if ones <= 1 {
			return true
		}
	}
	return false
}

func isDefaultOrSplitDefaultV4(dst *net.IPNet) bool {
	if dst == nil {
		return true
	}
	ones, bits := dst.Mask.Size()
	return bits == 32 && ones <= 1
}

func pickDownstreamIPv4(addrs []net.IPNet) (net.IP, string, bool) {
	for _, a := range addrs {
		ip4 := a.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
			continue
		}
		ones, bits := a.Mask.Size()
		if bits != 32 || ones == 0 || ones >= 32 {
			continue
		}
		network := &net.IPNet{
			IP:   ip4.Mask(a.Mask),
			Mask: a.Mask,
		}
		return ip4, network.String(), true
	}
	return nil, "", false
}

func compareUpstreams(a, b UpstreamInfo) int {
	rank := func(name string) int {
		switch {
		case strings.HasPrefix(name, "tun"):
			return 0
		case strings.HasPrefix(name, "wg"):
			return 1
		case strings.HasPrefix(name, "ppp"):
			return 2
		case strings.HasPrefix(name, "xfrm"), strings.HasPrefix(name, "ipsec"):
			return 3
		default:
			return 4
		}
	}
	if ra, rb := rank(a.Interface), rank(b.Interface); ra != rb {
		return ra - rb
	}
	return strings.Compare(a.Interface, b.Interface)
}

func compilePatterns(patterns []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := config.CompilePattern(p); err == nil {
			out = append(out, re)
		}
	}
	return out
}

func matchesAny(s string, res []*regexp.Regexp) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func isZeroMAC(hw net.HardwareAddr) bool {
	for _, b := range hw {
		if b != 0 {
			return false
		}
	}
	return true
}

package netstate

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// RuleInfo is a normalized representation of a Linux FIB policy rule, including
// both small table IDs (msg.Table < 256) and rule Action/Type (msg.Type), which
// vishvananda/netlink's RuleListFiltered does not preserve.
type RuleInfo struct {
	Family      int
	Priority    int
	Table       int
	Type        uint8 // unix.FR_ACT_TO_TBL (1), unix.FR_ACT_UNREACHABLE (7), etc.
	Mark        uint32
	Mask        uint32
	HasMask     bool
	IifName     string
	OifName     string
	UIDStart    uint32
	UIDEnd      uint32
	HasUIDRange bool
	Invert      bool
}

// DesiredRule describes an ip rule managed by this daemon.
type DesiredRule struct {
	Family   int    // unix.AF_INET or unix.AF_INET6
	Priority int    // e.g. 20700, 20800, 20900 (or 17700..17900)
	IifName  string // downstream interface
	Table    int    // routing table when Action == unix.FR_ACT_TO_TBL
	Action   uint8  // unix.FR_ACT_TO_TBL or unix.FR_ACT_UNREACHABLE
}

func (d DesiredRule) matches(r RuleInfo) bool {
	if r.Family != d.Family || r.Priority != d.Priority || r.IifName != d.IifName {
		return false
	}
	if r.OifName != "" || r.Mark != 0 || r.HasMask || r.HasUIDRange || r.Invert {
		return false
	}
	if r.Type != d.Action {
		return false
	}
	if d.Action == unix.FR_ACT_TO_TBL && r.Table != d.Table {
		return false
	}
	return true
}

func (d DesiredRule) toNetlinkRule() *netlink.Rule {
	r := netlink.NewRule()
	r.Family = d.Family
	r.Priority = d.Priority
	r.IifName = d.IifName
	r.Type = d.Action
	if d.Action == unix.FR_ACT_TO_TBL {
		r.Table = d.Table
	}
	return r
}

func (d DesiredRule) String() string {
	fam := "ipv4"
	if d.Family == unix.AF_INET6 {
		fam = "ipv6"
	}
	if d.Action == unix.FR_ACT_UNREACHABLE {
		return fmt.Sprintf("%s prio %d iif %s unreachable", fam, d.Priority, d.IifName)
	}
	return fmt.Sprintf("%s prio %d iif %s lookup %d", fam, d.Priority, d.IifName, d.Table)
}

// ListRules dumps all FIB policy rules for family (unix.AF_INET or unix.AF_INET6)
// preserving both msg.Table (<256) and msg.Type (FR_ACT_*).
func ListRules(family int) ([]RuleInfo, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
	msg := nl.NewIfInfomsg(family)
	req.AddData(msg)

	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return nil, fmt.Errorf("RTM_GETRULE family=%d: %w", family, err)
	}

	native := nl.NativeEndian()
	rules := make([]RuleInfo, 0, len(msgs))
	for _, raw := range msgs {
		rtm := nl.DeserializeRtMsg(raw)
		attrs, err := nl.ParseRouteAttr(raw[rtm.Len():])
		if err != nil {
			return nil, fmt.Errorf("parse rule attrs: %w", err)
		}
		ri := RuleInfo{
			Family: int(rtm.Family),
			Table:  int(rtm.Table),
			Type:   rtm.Type,
			Invert: rtm.Flags&netlink.FibRuleInvert != 0,
		}
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case unix.RTA_TABLE:
				if len(attr.Value) >= 4 {
					ri.Table = int(native.Uint32(attr.Value[:4]))
				}
			case nl.FRA_PRIORITY:
				if len(attr.Value) >= 4 {
					ri.Priority = int(native.Uint32(attr.Value[:4]))
				}
			case nl.FRA_FWMARK:
				if len(attr.Value) >= 4 {
					ri.Mark = native.Uint32(attr.Value[:4])
				}
			case nl.FRA_FWMASK:
				if len(attr.Value) >= 4 {
					ri.Mask = native.Uint32(attr.Value[:4])
					ri.HasMask = true
				}
			case nl.FRA_IIFNAME:
				ri.IifName = trimNull(attr.Value)
			case nl.FRA_OIFNAME:
				ri.OifName = trimNull(attr.Value)
			case nl.FRA_UID_RANGE:
				if len(attr.Value) >= 8 {
					ri.UIDStart = native.Uint32(attr.Value[:4])
					ri.UIDEnd = native.Uint32(attr.Value[4:8])
					ri.HasUIDRange = true
				}
			}
		}
		rules = append(rules, ri)
	}
	return rules, nil
}

// ReconcileManagedRules synchronizes kernel FIB rules at managedPriorities so
// only the desired rules exist at those priorities.
func ReconcileManagedRules(family int, managedPriorities []int, desired []DesiredRule) error {
	prioSet := make(map[int]struct{}, len(managedPriorities))
	for _, p := range managedPriorities {
		prioSet[p] = struct{}{}
	}

	existing, err := ListRules(family)
	if err != nil {
		if family == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
			return nil
		}
		return err
	}

	// Filter desired to matching family
	var want []DesiredRule
	for _, d := range desired {
		if d.Family == family {
			want = append(want, d)
		}
	}

	var currentManaged []RuleInfo
	for _, r := range existing {
		if _, ok := prioSet[r.Priority]; ok {
			currentManaged = append(currentManaged, r)
		}
	}

	var errs []error

	// 1. Add missing desired rules first (so active VPN routing doesn't blip during table switch)
	for _, d := range want {
		found := false
		for _, cur := range currentManaged {
			if d.matches(cur) {
				found = true
				break
			}
		}
		if found {
			continue
		}
		if err := netlink.RuleAdd(d.toNetlinkRule()); err != nil && !errors.Is(err, unix.EEXIST) {
			errs = append(errs, fmt.Errorf("add rule (%s): %w", d, err))
		}
	}

	// 2. Delete stale rules at our managed priorities
	for _, cur := range currentManaged {
		keep := false
		for _, d := range want {
			if d.matches(cur) {
				keep = true
				break
			}
		}
		if keep {
			continue
		}
		if err := deleteRuleInfo(cur); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("delete stale rule prio=%d iif=%s table=%d: %w", cur.Priority, cur.IifName, cur.Table, err))
		}
	}

	return errors.Join(errs...)
}

// CleanManagedRules removes all IPv4 and IPv6 FIB rules at every priority this daemon owns.
func CleanManagedRules(priorities []int) error {
	var errs []error
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := ListRules(fam)
		if err != nil {
			if fam == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		prioSet := make(map[int]struct{}, len(priorities))
		for _, p := range priorities {
			prioSet[p] = struct{}{}
		}
		for _, r := range rules {
			if _, ok := prioSet[r.Priority]; !ok {
				continue
			}
			if err := deleteRuleInfo(r); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("clean rule family=%d prio=%d iif=%s: %w", fam, r.Priority, r.IifName, err))
			}
		}
	}
	return errors.Join(errs...)
}

func deleteRuleInfo(r RuleInfo) error {
	nr := netlink.NewRule()
	nr.Family = r.Family
	nr.Priority = r.Priority
	nr.IifName = r.IifName
	nr.OifName = r.OifName
	nr.Type = r.Type
	if r.Type == unix.FR_ACT_TO_TBL || r.Table > 0 {
		nr.Table = r.Table
	}
	if r.Mark != 0 || r.HasMask {
		nr.Mark = r.Mark
		if r.HasMask {
			m := r.Mask
			nr.Mask = &m
		}
	}
	if r.HasUIDRange {
		nr.UIDRange = netlink.NewRuleUIDRange(r.UIDStart, r.UIDEnd)
	}
	nr.Invert = r.Invert
	return netlink.RuleDel(nr)
}

func trimNull(b []byte) string {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return string(b)
}

func isPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// RFC 1918 (10/8, 172.16/12, 192.168/16) or CGNAT (100.64/10) or link-local (169.254/16)
	switch {
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return true
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127:
		return true
	default:
		return false
	}
}

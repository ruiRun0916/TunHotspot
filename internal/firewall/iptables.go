package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	ChainV4Forward = "vpnhs_fwd"
	ChainV4DNSIn   = "vpnhs_dns_in"
	ChainV4Nat     = "vpnhs_nat"
	ChainV4DNSNat  = "vpnhs_dns_nat"
	ChainV4Mangle  = "vpnhs_mangle"

	ChainV6Filter = "vpnhs_v6_flt"
	ChainV6Nat    = "vpnhs_v6_nat"
)

type DownstreamSpec struct {
	Interface string
	IPv4      string
	Subnet    string
	DNSUDP    int // 0 if disabled/not bound
	DNSTCP    int // 0 if disabled/not bound
}

type UpstreamSpec struct {
	Interface string
	HasIPv6   bool
}

type DesiredState struct {
	Downstreams    []DownstreamSpec
	UpstreamsV4    []UpstreamSpec // primary VPN upstreams (+ fallback WAN if !LeakProtection)
	UpstreamsV6    []UpstreamSpec // IPv6-capable upstreams for nat66 mode
	BlockedMACs    []string
	LeakProtection bool
	DNSEnabled     bool
	DNSHijackAll   bool
	ClampMSS       bool
	IPv6Mode       string // "block", "nat66", "system"
}

type ApplyResult struct {
	EffectiveIPv6Mode string
	Warnings          []string
}

type Manager struct {
	iptBin         string
	iptRestoreBin  string
	ip6Bin         string
	ip6RestoreBin  string
	ndcBin         string
	mu             sync.Mutex
	nat66Probed    bool
	nat66Supported bool
	ipfwdEnabled   map[string]bool
}

func NewManager() *Manager {
	return &Manager{
		iptBin:        resolveBin("/system/bin/iptables", "iptables"),
		iptRestoreBin: resolveBin("/system/bin/iptables-restore", "iptables-restore"),
		ip6Bin:        resolveBin("/system/bin/ip6tables", "ip6tables"),
		ip6RestoreBin: resolveBin("/system/bin/ip6tables-restore", "ip6tables-restore"),
		ndcBin:        resolveBin("/system/bin/ndc", "ndc"),
		ipfwdEnabled:  make(map[string]bool),
	}
}

func resolveBin(preferred, fallback string) string {
	if _, err := os.Stat(preferred); err == nil {
		return preferred
	}
	if p, err := exec.LookPath(fallback); err == nil {
		return p
	}
	return preferred
}

// SupportsIPv6NAT probes whether the kernel supports ip6tables nat table.
func (m *Manager) SupportsIPv6NAT(ctx context.Context) bool {
	m.mu.Lock()
	if m.nat66Probed {
		ok := m.nat66Supported
		m.mu.Unlock()
		return ok
	}
	m.mu.Unlock()

	_, err := m.runCmd(ctx, m.ip6Bin, "-w", "-t", "nat", "-L", "POSTROUTING", "-n")
	ok := err == nil

	m.mu.Lock()
	m.nat66Probed = true
	m.nat66Supported = ok
	m.mu.Unlock()
	return ok
}

// Apply reconciles all IPv4/IPv6 chains, base jumps, and ip_forward state atomically.
func (m *Manager) Apply(ctx context.Context, state DesiredState) (ApplyResult, error) {
	res := ApplyResult{EffectiveIPv6Mode: state.IPv6Mode}
	if len(state.Downstreams) == 0 {
		err := m.Clean(ctx)
		return res, err
	}

	var errs []error

	// 1. Ensure IP forwarding for active downstreams and disable for departed ones
	m.syncIPForward(ctx, state.Downstreams, &res.Warnings)

	// 2. Apply IPv4 filter + nat chains in one atomic iptables-restore commit
	v4Script := BuildIPv4Restore(state)
	if err := m.runRestore(ctx, m.iptRestoreBin, v4Script); err != nil {
		errs = append(errs, fmt.Errorf("ipv4 iptables-restore: %w", err))
	} else {
		// Ensure base chain jumps are at position 1
		if err := m.ensureTopJump(ctx, m.iptBin, "filter", "FORWARD", ChainV4Forward); err != nil {
			errs = append(errs, err)
		}
		if err := m.ensureTopJump(ctx, m.iptBin, "nat", "POSTROUTING", ChainV4Nat); err != nil {
			errs = append(errs, err)
		}
		if hasActiveDNS(state) {
			if err := m.ensureTopJump(ctx, m.iptBin, "filter", "INPUT", ChainV4DNSIn); err != nil {
				errs = append(errs, err)
			}
			if err := m.ensureTopJump(ctx, m.iptBin, "nat", "PREROUTING", ChainV4DNSNat); err != nil {
				errs = append(errs, err)
			}
		} else {
			_ = m.deleteJumpRepeated(ctx, m.iptBin, "filter", "INPUT", ChainV4DNSIn)
			_ = m.deleteJumpRepeated(ctx, m.iptBin, "nat", "PREROUTING", ChainV4DNSNat)
		}
	}

	// 3. Best-effort TCP MSS clamping (mangle FORWARD)
	if state.ClampMSS && len(state.UpstreamsV4) > 0 {
		mangleScript := BuildIPv4MangleRestore(state)
		if err := m.runRestore(ctx, m.iptRestoreBin, mangleScript); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("TCPMSS clamp skipped: %v", err))
		} else if err := m.ensureTopJump(ctx, m.iptBin, "mangle", "FORWARD", ChainV4Mangle); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("TCPMSS jump skipped: %v", err))
		}
	} else {
		_ = m.deleteJumpRepeated(ctx, m.iptBin, "mangle", "FORWARD", ChainV4Mangle)
		_ = m.runRestore(ctx, m.iptRestoreBin, "*mangle\n:"+ChainV4Mangle+" - [0:0]\n-X "+ChainV4Mangle+"\nCOMMIT\n")
	}

	// 4. IPv6 handling
	effectiveV6 := state.IPv6Mode
	if effectiveV6 == "nat66" {
		if len(state.UpstreamsV6) == 0 {
			effectiveV6 = "block"
			res.Warnings = append(res.Warnings, "IPv6 NAT66: active upstream has no IPv6 route, falling back to IPv6 block")
		} else if !m.SupportsIPv6NAT(ctx) {
			effectiveV6 = "block"
			res.Warnings = append(res.Warnings, "IPv6 NAT66: kernel lacks ip6table_nat, falling back to IPv6 block")
		}
	}
	res.EffectiveIPv6Mode = effectiveV6

	switch effectiveV6 {
	case "block":
		_ = m.deleteJumpRepeated(ctx, m.ip6Bin, "nat", "POSTROUTING", ChainV6Nat)
		if m.SupportsIPv6NAT(ctx) {
			_ = m.runRestore(ctx, m.ip6RestoreBin, "*nat\n:"+ChainV6Nat+" - [0:0]\n-X "+ChainV6Nat+"\nCOMMIT\n")
		}
		script := BuildIPv6BlockRestore(state)
		if err := m.runRestore(ctx, m.ip6RestoreBin, script); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("ip6tables block failed: %v", err))
		} else {
			for _, base := range []string{"INPUT", "FORWARD", "OUTPUT"} {
				if err := m.ensureTopJump(ctx, m.ip6Bin, "filter", base, ChainV6Filter); err != nil {
					res.Warnings = append(res.Warnings, err.Error())
				}
			}
		}
	case "nat66":
		_ = m.deleteJumpRepeated(ctx, m.ip6Bin, "filter", "INPUT", ChainV6Filter)
		_ = m.deleteJumpRepeated(ctx, m.ip6Bin, "filter", "OUTPUT", ChainV6Filter)
		script := BuildIPv6NAT66Restore(state)
		if err := m.runRestore(ctx, m.ip6RestoreBin, script); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("ip6tables nat66 failed: %v", err))
		} else {
			if err := m.ensureTopJump(ctx, m.ip6Bin, "filter", "FORWARD", ChainV6Filter); err != nil {
				res.Warnings = append(res.Warnings, err.Error())
			}
			if err := m.ensureTopJump(ctx, m.ip6Bin, "nat", "POSTROUTING", ChainV6Nat); err != nil {
				res.Warnings = append(res.Warnings, err.Error())
			}
		}
	default: // "system"
		m.cleanIPv6(ctx)
	}

	return res, errors.Join(errs...)
}

// Clean deterministically removes every jump, chain, and ipfwd token owned by this module.
func (m *Manager) Clean(ctx context.Context) error {
	var errs []error

	// Disable any ndc ipfwd tokens we opened
	m.mu.Lock()
	toDisable := make([]string, 0, len(m.ipfwdEnabled))
	for iface := range m.ipfwdEnabled {
		toDisable = append(toDisable, iface)
	}
	m.ipfwdEnabled = make(map[string]bool)
	m.mu.Unlock()
	for _, iface := range toDisable {
		_, _ = m.runCmd(ctx, m.ndcBin, "ipfwd", "disable", "vpnhotspot_"+iface)
	}

	// Remove IPv4 jumps before flushing/deleting chains
	_ = m.deleteJumpRepeated(ctx, m.iptBin, "filter", "FORWARD", ChainV4Forward)
	_ = m.deleteJumpRepeated(ctx, m.iptBin, "filter", "INPUT", ChainV4DNSIn)
	_ = m.deleteJumpRepeated(ctx, m.iptBin, "nat", "POSTROUTING", ChainV4Nat)
	_ = m.deleteJumpRepeated(ctx, m.iptBin, "nat", "PREROUTING", ChainV4DNSNat)
	_ = m.deleteJumpRepeated(ctx, m.iptBin, "mangle", "FORWARD", ChainV4Mangle)

	v4Clean := strings.Join([]string{
		"*filter",
		":" + ChainV4Forward + " - [0:0]",
		":" + ChainV4DNSIn + " - [0:0]",
		"-X " + ChainV4Forward,
		"-X " + ChainV4DNSIn,
		"COMMIT",
		"*nat",
		":" + ChainV4Nat + " - [0:0]",
		":" + ChainV4DNSNat + " - [0:0]",
		"-X " + ChainV4Nat,
		"-X " + ChainV4DNSNat,
		"COMMIT",
		"",
	}, "\n")
	if err := m.runRestore(ctx, m.iptRestoreBin, v4Clean); err != nil {
		errs = append(errs, fmt.Errorf("clean ipv4 chains: %w", err))
	}
	// Mangle clean is best-effort
	_ = m.runRestore(ctx, m.iptRestoreBin, "*mangle\n:"+ChainV4Mangle+" - [0:0]\n-X "+ChainV4Mangle+"\nCOMMIT\n")

	m.cleanIPv6(ctx)
	return errors.Join(errs...)
}

func (m *Manager) cleanIPv6(ctx context.Context) {
	for _, base := range []string{"INPUT", "FORWARD", "OUTPUT"} {
		_ = m.deleteJumpRepeated(ctx, m.ip6Bin, "filter", base, ChainV6Filter)
	}
	_ = m.deleteJumpRepeated(ctx, m.ip6Bin, "nat", "POSTROUTING", ChainV6Nat)

	_ = m.runRestore(ctx, m.ip6RestoreBin, "*filter\n:"+ChainV6Filter+" - [0:0]\n-X "+ChainV6Filter+"\nCOMMIT\n")
	if m.SupportsIPv6NAT(ctx) {
		_ = m.runRestore(ctx, m.ip6RestoreBin, "*nat\n:"+ChainV6Nat+" - [0:0]\n-X "+ChainV6Nat+"\nCOMMIT\n")
	}
}

func (m *Manager) syncIPForward(ctx context.Context, downstreams []DownstreamSpec, warnings *[]string) {
	want := make(map[string]bool, len(downstreams))
	for _, d := range downstreams {
		want[d.Interface] = true
	}

	m.mu.Lock()
	var toAdd, toRemove []string
	for iface := range want {
		if !m.ipfwdEnabled[iface] {
			toAdd = append(toAdd, iface)
		}
	}
	for iface := range m.ipfwdEnabled {
		if !want[iface] {
			toRemove = append(toRemove, iface)
		}
	}
	m.mu.Unlock()

	for _, iface := range toRemove {
		_, _ = m.runCmd(ctx, m.ndcBin, "ipfwd", "disable", "vpnhotspot_"+iface)
		m.mu.Lock()
		delete(m.ipfwdEnabled, iface)
		m.mu.Unlock()
	}

	for _, iface := range toAdd {
		out, err := m.runCmd(ctx, m.ndcBin, "ipfwd", "enable", "vpnhotspot_"+iface)
		if err != nil || !strings.Contains(out, "200 ") {
			if werr := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); werr != nil {
				*warnings = append(*warnings, fmt.Sprintf("ip_forward fallback failed for %s: %v", iface, werr))
			}
		} else {
			m.mu.Lock()
			m.ipfwdEnabled[iface] = true
			m.mu.Unlock()
		}
	}
}

// BuildIPv4Restore builds an atomic iptables-restore (--noflush) script for filter + nat.
func BuildIPv4Restore(state DesiredState) string {
	var b strings.Builder

	// *filter
	b.WriteString("*filter\n")
	b.WriteString(":" + ChainV4Forward + " - [0:0]\n")
	for _, d := range state.Downstreams {
		if !safeToken(d.Interface) {
			continue
		}
		for _, mac := range state.BlockedMACs {
			if safeToken(mac) {
				fmt.Fprintf(&b, "-A %s -i %s -m mac --mac-source %s -j REJECT --reject-with icmp-admin-prohibited\n",
					ChainV4Forward, d.Interface, mac)
			}
		}
		for _, u := range state.UpstreamsV4 {
			if !safeToken(u.Interface) {
				continue
			}
			fmt.Fprintf(&b, "-A %s -i %s -o %s -j ACCEPT\n", ChainV4Forward, d.Interface, u.Interface)
			fmt.Fprintf(&b, "-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
				ChainV4Forward, u.Interface, d.Interface)
		}
		if state.LeakProtection {
			fmt.Fprintf(&b, "-A %s -i %s ! -o %s -j REJECT --reject-with icmp-net-unreachable\n",
				ChainV4Forward, d.Interface, d.Interface)
		}
	}

	b.WriteString(":" + ChainV4DNSIn + " - [0:0]\n")
	if state.DNSEnabled {
		for _, d := range state.Downstreams {
			if !safeToken(d.Interface) || !safeToken(d.IPv4) {
				continue
			}
			if d.DNSUDP > 0 {
				fmt.Fprintf(&b, "-A %s -i %s -d %s -p udp --dport %d -m conntrack --ctorigdstport 53 -j ACCEPT\n",
					ChainV4DNSIn, d.Interface, d.IPv4, d.DNSUDP)
				fmt.Fprintf(&b, "-A %s -p udp --dport %d -j REJECT --reject-with icmp-port-unreachable\n",
					ChainV4DNSIn, d.DNSUDP)
			}
			if d.DNSTCP > 0 {
				fmt.Fprintf(&b, "-A %s -i %s -d %s -p tcp --dport %d -m conntrack --ctorigdstport 53 -j ACCEPT\n",
					ChainV4DNSIn, d.Interface, d.IPv4, d.DNSTCP)
				fmt.Fprintf(&b, "-A %s -p tcp --dport %d -j REJECT --reject-with tcp-reset\n",
					ChainV4DNSIn, d.DNSTCP)
			}
			if d.DNSUDP > 0 || d.DNSTCP > 0 {
				fmt.Fprintf(&b, "-A %s -i %s -d %s -p udp --dport 53 -j REJECT --reject-with icmp-port-unreachable\n",
					ChainV4DNSIn, d.Interface, d.IPv4)
				fmt.Fprintf(&b, "-A %s -i %s -d %s -p tcp --dport 53 -j REJECT --reject-with tcp-reset\n",
					ChainV4DNSIn, d.Interface, d.IPv4)
			}
		}
	}
	b.WriteString("COMMIT\n")

	// *nat
	b.WriteString("*nat\n")
	b.WriteString(":" + ChainV4Nat + " - [0:0]\n")
	for _, d := range state.Downstreams {
		if !safeToken(d.Subnet) {
			continue
		}
		for _, u := range state.UpstreamsV4 {
			if !safeToken(u.Interface) {
				continue
			}
			fmt.Fprintf(&b, "-A %s -s %s -o %s -j MASQUERADE\n", ChainV4Nat, d.Subnet, u.Interface)
		}
	}

	b.WriteString(":" + ChainV4DNSNat + " - [0:0]\n")
	if state.DNSEnabled {
		for _, d := range state.Downstreams {
			if !safeToken(d.Interface) || !safeToken(d.IPv4) || (d.DNSUDP == 0 && d.DNSTCP == 0) {
				continue
			}
			for _, mac := range state.BlockedMACs {
				if safeToken(mac) {
					fmt.Fprintf(&b, "-A %s -i %s -m mac --mac-source %s -p udp --dport 53 -j RETURN\n",
						ChainV4DNSNat, d.Interface, mac)
					fmt.Fprintf(&b, "-A %s -i %s -m mac --mac-source %s -p tcp --dport 53 -j RETURN\n",
						ChainV4DNSNat, d.Interface, mac)
				}
			}
			dstFilter := ""
			if !state.DNSHijackAll {
				dstFilter = "-d " + d.IPv4 + " "
			}
			if d.DNSUDP > 0 {
				fmt.Fprintf(&b, "-A %s -i %s %s-p udp --dport 53 -j DNAT --to-destination %s:%d\n",
					ChainV4DNSNat, d.Interface, dstFilter, d.IPv4, d.DNSUDP)
			}
			if d.DNSTCP > 0 {
				fmt.Fprintf(&b, "-A %s -i %s %s-p tcp --dport 53 -j DNAT --to-destination %s:%d\n",
					ChainV4DNSNat, d.Interface, dstFilter, d.IPv4, d.DNSTCP)
			}
		}
	}
	b.WriteString("COMMIT\n")

	return b.String()
}

// BuildIPv4MangleRestore builds the best-effort TCPMSS clamping rules to avoid
// PMTU stalls when forwarding over lower-MTU VPN tunnels (WireGuard/OpenVPN/TUN).
func BuildIPv4MangleRestore(state DesiredState) string {
	var b strings.Builder
	b.WriteString("*mangle\n")
	b.WriteString(":" + ChainV4Mangle + " - [0:0]\n")
	for _, d := range state.Downstreams {
		if !safeToken(d.Interface) {
			continue
		}
		for _, u := range state.UpstreamsV4 {
			if !safeToken(u.Interface) {
				continue
			}
			fmt.Fprintf(&b, "-A %s -i %s -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n",
				ChainV4Mangle, d.Interface, u.Interface)
			fmt.Fprintf(&b, "-A %s -i %s -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n",
				ChainV4Mangle, u.Interface, d.Interface)
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// BuildIPv6BlockRestore blocks IPv6 input/forward/output (including native RAs) on downstreams.
func BuildIPv6BlockRestore(state DesiredState) string {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + ChainV6Filter + " - [0:0]\n")
	for _, d := range state.Downstreams {
		if !safeToken(d.Interface) {
			continue
		}
		fmt.Fprintf(&b, "-A %s -i %s -j REJECT\n", ChainV6Filter, d.Interface)
		fmt.Fprintf(&b, "-A %s -o %s -j REJECT\n", ChainV6Filter, d.Interface)
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// BuildIPv6NAT66Restore configures kernel ip6table_nat MASQUERADE + forwarding through IPv6-capable VPNs.
func BuildIPv6NAT66Restore(state DesiredState) string {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + ChainV6Filter + " - [0:0]\n")
	for _, d := range state.Downstreams {
		if !safeToken(d.Interface) {
			continue
		}
		for _, mac := range state.BlockedMACs {
			if safeToken(mac) {
				fmt.Fprintf(&b, "-A %s -i %s -m mac --mac-source %s -j REJECT\n", ChainV6Filter, d.Interface, mac)
			}
		}
		for _, u := range state.UpstreamsV6 {
			if !safeToken(u.Interface) {
				continue
			}
			fmt.Fprintf(&b, "-A %s -i %s -o %s -j ACCEPT\n", ChainV6Filter, d.Interface, u.Interface)
			fmt.Fprintf(&b, "-A %s -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
				ChainV6Filter, u.Interface, d.Interface)
		}
		if state.LeakProtection {
			fmt.Fprintf(&b, "-A %s -i %s ! -o %s -j REJECT\n", ChainV6Filter, d.Interface, d.Interface)
		}
	}
	b.WriteString("COMMIT\n")

	b.WriteString("*nat\n")
	b.WriteString(":" + ChainV6Nat + " - [0:0]\n")
	for _, u := range state.UpstreamsV6 {
		if !safeToken(u.Interface) {
			continue
		}
		fmt.Fprintf(&b, "-A %s -o %s -j MASQUERADE\n", ChainV6Nat, u.Interface)
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func (m *Manager) ensureTopJump(ctx context.Context, bin, table, baseChain, targetChain string) error {
	out, err := m.runCmd(ctx, bin, "-w", "-t", table, "-S", baseChain)
	if err == nil {
		wantLine := fmt.Sprintf("-A %s -j %s", baseChain, targetChain)
		rules := make([]string, 0)
		count := 0
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-A "+baseChain+" ") {
				rules = append(rules, line)
				if line == wantLine {
					count++
				}
			}
		}
		if count == 1 && len(rules) > 0 && rules[0] == wantLine {
			return nil // Already uniquely at position 1
		}
		if count > 0 {
			_ = m.deleteJumpRepeated(ctx, bin, table, baseChain, targetChain)
		}
	}
	if _, err := m.runCmd(ctx, bin, "-w", "-t", table, "-I", baseChain, "1", "-j", targetChain); err != nil {
		return fmt.Errorf("%s -t %s -I %s 1 -j %s: %w", bin, table, baseChain, targetChain, err)
	}
	return nil
}

func (m *Manager) deleteJumpRepeated(ctx context.Context, bin, table, baseChain, targetChain string) error {
	for i := 0; i < 16; i++ {
		if _, err := m.runCmd(ctx, bin, "-w", "-t", table, "-D", baseChain, "-j", targetChain); err != nil {
			return nil
		}
	}
	return nil
}

func (m *Manager) runRestore(ctx context.Context, bin, input string) error {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, bin, "-w", "--noflush")
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %w (%s)", bin, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (m *Manager) runCmd(ctx context.Context, bin string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, bin, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func hasActiveDNS(state DesiredState) bool {
	if !state.DNSEnabled {
		return false
	}
	for _, d := range state.Downstreams {
		if d.DNSUDP > 0 || d.DNSTCP > 0 {
			return true
		}
	}
	return false
}

func safeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return false
		}
	}
	return true
}

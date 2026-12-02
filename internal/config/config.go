package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	DefaultDataDir    = "/data/adb/vpnhotspot"
	DefaultConfigPath = DefaultDataDir + "/config.json"
	DefaultSocketPath = DefaultDataDir + "/daemon.sock"
	DefaultPIDPath    = DefaultDataDir + "/daemon.pid"
	DefaultLockPath   = DefaultDataDir + "/daemon.lock"
	DefaultLogPath    = DefaultDataDir + "/daemon.log"

	IPv6ModeBlock  = "block"
	IPv6ModeNAT66  = "nat66"
	IPv6ModeSystem = "system"
)

type DNSConfig struct {
	Enabled         bool     `json:"enabled"`
	HijackAll       bool     `json:"hijack_all"`
	UpstreamServers []string `json:"upstream_servers"`
	FallbackServers []string `json:"fallback_servers"`
	TimeoutMs       int      `json:"timeout_ms"`
}

type Config struct {
	Enabled              bool      `json:"enabled"`
	LeakProtection       bool      `json:"leak_protection"`
	DisableTetherOffload bool      `json:"disable_tether_offload"`
	IPv6Mode             string    `json:"ipv6_mode"`
	ClampMSS             bool      `json:"clamp_mss"`
	UpstreamInterfaces   []string  `json:"upstream_interfaces"`
	FallbackInterfaces   []string  `json:"fallback_interfaces"`
	DownstreamInclude    []string  `json:"downstream_include"`
	DownstreamExclude    []string  `json:"downstream_exclude"`
	BlockedMACs          []string  `json:"blocked_macs"`
	DNS                  DNSConfig `json:"dns"`
	LogLevel             string    `json:"log_level"`
}

func Default() Config {
	return Config{
		Enabled:              true,
		LeakProtection:       false,
		DisableTetherOffload: true,
		IPv6Mode:             IPv6ModeBlock,
		ClampMSS:             true,
		UpstreamInterfaces:   []string{},
		FallbackInterfaces:   []string{},
		DownstreamInclude:    []string{},
		DownstreamExclude:    []string{},
		BlockedMACs:          []string{},
		DNS: DNSConfig{
			Enabled:         true,
			HijackAll:       false,
			UpstreamServers: []string{},
			FallbackServers: []string{"1.1.1.1:53", "8.8.8.8:53"},
			TimeoutMs:       3000,
		},
		LogLevel: "info",
	}
}

// NormalizeAndValidate cleans whitespace, canonicalizes MAC addresses and DNS
// host:port values, fills safe defaults for omitted fields, and validates patterns.
func (c *Config) NormalizeAndValidate() error {
	if c.IPv6Mode == "" {
		c.IPv6Mode = IPv6ModeBlock
	}
	c.IPv6Mode = strings.ToLower(strings.TrimSpace(c.IPv6Mode))
	switch c.IPv6Mode {
	case IPv6ModeBlock, IPv6ModeNAT66, IPv6ModeSystem:
	default:
		return fmt.Errorf("invalid ipv6_mode %q (expected block, nat66, or system)", c.IPv6Mode)
	}

	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log_level %q (expected debug, info, warn, or error)", c.LogLevel)
	}

	var err error
	if c.UpstreamInterfaces, err = cleanPatterns("upstream_interfaces", c.UpstreamInterfaces); err != nil {
		return err
	}
	if c.FallbackInterfaces, err = cleanPatterns("fallback_interfaces", c.FallbackInterfaces); err != nil {
		return err
	}
	if c.DownstreamInclude, err = cleanPatterns("downstream_include", c.DownstreamInclude); err != nil {
		return err
	}
	if c.DownstreamExclude, err = cleanPatterns("downstream_exclude", c.DownstreamExclude); err != nil {
		return err
	}

	macs := make([]string, 0, len(c.BlockedMACs))
	for _, raw := range c.BlockedMACs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		hw, err := NormalizeMAC(raw)
		if err != nil {
			return fmt.Errorf("blocked_macs: %w", err)
		}
		if !slices.Contains(macs, hw) {
			macs = append(macs, hw)
		}
	}
	slices.Sort(macs)
	c.BlockedMACs = macs

	if c.DNS.TimeoutMs <= 0 {
		c.DNS.TimeoutMs = 3000
	} else if c.DNS.TimeoutMs < 500 {
		c.DNS.TimeoutMs = 500
	} else if c.DNS.TimeoutMs > 30000 {
		c.DNS.TimeoutMs = 30000
	}

	if c.DNS.UpstreamServers, err = cleanDNSServers("dns.upstream_servers", c.DNS.UpstreamServers); err != nil {
		return err
	}
	if c.DNS.FallbackServers, err = cleanDNSServers("dns.fallback_servers", c.DNS.FallbackServers); err != nil {
		return err
	}
	if len(c.DNS.FallbackServers) == 0 {
		c.DNS.FallbackServers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return nil
}

func NormalizeMAC(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("invalid MAC address %q", raw)
	}
	return strings.ToLower(hw.String()), nil
}

func cleanPatterns(field string, values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, err := CompilePattern(v); err != nil {
			return nil, fmt.Errorf("%s pattern %q: %w", field, v, err)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// CompilePattern supports exact names, shell-like globs (e.g. "tun*", "p2p-*"),
// or regexes prefixed with "re:" (or containing regex anchors like "^tun[0-9]+$").
func CompilePattern(pattern string) (*regexp.Regexp, error) {
	if strings.HasPrefix(pattern, "re:") {
		return regexp.Compile(strings.TrimPrefix(pattern, "re:"))
	}
	if strings.ContainsAny(pattern, "^$[]()+?{}|\\") {
		return regexp.Compile(pattern)
	}
	var b strings.Builder
	b.WriteByte('^')
	for _, ch := range pattern {
		if ch == '*' {
			b.WriteString(".*")
		} else {
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}

func cleanDNSServers(field string, values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		addr, err := NormalizeDNSAddr(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		if !slices.Contains(out, addr) {
			out = append(out, addr)
		}
	}
	return out, nil
}

func NormalizeDNSAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if ip := net.ParseIP(raw); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("invalid DNS server %q (expected IP or IP:port)", raw)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("DNS server %q must use an IP address, not a hostname", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid DNS port in %q", raw)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, nil
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func Save(path string, cfg Config) error {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp config %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

func (c Config) Clone() Config {
	out := c
	out.UpstreamInterfaces = slices.Clone(c.UpstreamInterfaces)
	out.FallbackInterfaces = slices.Clone(c.FallbackInterfaces)
	out.DownstreamInclude = slices.Clone(c.DownstreamInclude)
	out.DownstreamExclude = slices.Clone(c.DownstreamExclude)
	out.BlockedMACs = slices.Clone(c.BlockedMACs)
	out.DNS.UpstreamServers = slices.Clone(c.DNS.UpstreamServers)
	out.DNS.FallbackServers = slices.Clone(c.DNS.FallbackServers)
	return out
}

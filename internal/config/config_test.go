package config

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefaultAndSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load missing file failed: %v", err)
	}
	if !cfg.Enabled || cfg.LeakProtection || cfg.IPv6Mode != IPv6ModeBlock || !cfg.DNS.Enabled {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfg.BlockedMACs = []string{"AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55"}
	cfg.DNS.UpstreamServers = []string{"172.19.0.2", "1.1.1.1:5353"}
	cfg.UpstreamInterfaces = []string{"tun*", "^wg[0-9]+$"}
	cfg.IPv6Mode = "NAT66"

	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load saved file failed: %v", err)
	}
	wantMACs := []string{"00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff"}
	if !reflect.DeepEqual(loaded.BlockedMACs, wantMACs) {
		t.Fatalf("BlockedMACs = %v, want %v", loaded.BlockedMACs, wantMACs)
	}
	wantDNS := []string{"172.19.0.2:53", "1.1.1.1:5353"}
	if !reflect.DeepEqual(loaded.DNS.UpstreamServers, wantDNS) {
		t.Fatalf("UpstreamServers = %v, want %v", loaded.DNS.UpstreamServers, wantDNS)
	}
	if loaded.IPv6Mode != IPv6ModeNAT66 {
		t.Fatalf("IPv6Mode = %q, want %q", loaded.IPv6Mode, IPv6ModeNAT66)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"bad ipv6 mode", func(c *Config) { c.IPv6Mode = "invalid" }},
		{"bad log level", func(c *Config) { c.LogLevel = "trace" }},
		{"bad mac", func(c *Config) { c.BlockedMACs = []string{"not-a-mac"} }},
		{"bad dns hostname", func(c *Config) { c.DNS.UpstreamServers = []string{"dns.google:53"} }},
		{"bad dns port", func(c *Config) { c.DNS.UpstreamServers = []string{"1.1.1.1:99999"} }},
		{"bad regex", func(c *Config) { c.UpstreamInterfaces = []string{"re:[invalid"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.edit(&cfg)
			if err := cfg.NormalizeAndValidate(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestCompilePattern(t *testing.T) {
	re, err := CompilePattern("p2p-*")
	if err != nil {
		t.Fatal(err)
	}
	if !re.MatchString("p2p-wlan0-0") || re.MatchString("wlan0") {
		t.Fatalf("glob matching failed")
	}

	re2, err := CompilePattern("^tun[0-9]+$")
	if err != nil {
		t.Fatal(err)
	}
	if !re2.MatchString("tun0") || re2.MatchString("tunabc") {
		t.Fatalf("regex matching failed")
	}
}

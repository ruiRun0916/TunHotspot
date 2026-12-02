package daemon

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/ruiRun0916/VPNHotspot-/internal/config"
	"github.com/ruiRun0916/VPNHotspot-/internal/netstate"
	"github.com/vishvananda/netlink"
)

func TestLoggerRingAndLevel(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "daemon.log")
	l := NewLogger(logPath, "info", false)
	defer l.Close()

	l.Log("debug", "hidden debug line")
	l.Log("info", "visible info %d", 1)
	l.Log("warn", "visible warn %d", 2)

	lines := l.Recent(10)
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2: %v", len(lines), lines)
	}
	l.SetLevel("debug")
	l.Log("debug", "now visible")
	if got := len(l.Recent(10)); got != 3 {
		t.Fatalf("got %d lines after debug enable, want 3", got)
	}
}

func TestBuildClients(t *testing.T) {
	topo := netstate.Topology{
		Downstreams: []netstate.DownstreamInfo{
			{Interface: "ap0", IPv4: "192.168.43.1", Subnet: "192.168.43.0/24"},
		},
		Neighbours: []netstate.NeighInfo{
			{LinkName: "ap0", IP: net.ParseIP("192.168.43.100"), MAC: "aa:bb:cc:dd:ee:01", State: netlink.NUD_REACHABLE},
			{LinkName: "ap0", IP: net.ParseIP("192.168.43.101"), MAC: "aa:bb:cc:dd:ee:02", State: netlink.NUD_STALE},
			{LinkName: "wlan0", IP: net.ParseIP("192.168.1.1"), MAC: "11:22:33:44:55:66", State: netlink.NUD_REACHABLE},
		},
	}

	clients := BuildClients(topo, []string{"aa:bb:cc:dd:ee:02"})
	if len(clients) != 2 {
		t.Fatalf("got %d clients, want 2: %+v", len(clients), clients)
	}
	if clients[0].MAC != "aa:bb:cc:dd:ee:01" || clients[0].Blocked || clients[0].State != "REACHABLE" {
		t.Fatalf("unexpected client[0]: %+v", clients[0])
	}
	if clients[1].MAC != "aa:bb:cc:dd:ee:02" || !clients[1].Blocked || clients[1].State != "STALE" {
		t.Fatalf("unexpected client[1]: %+v", clients[1])
	}
}

func TestIPCServerAndClient(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath: filepath.Join(dir, "config.json"),
		SocketPath: filepath.Join(dir, "daemon.sock"),
		PIDPath:    filepath.Join(dir, "daemon.pid"),
		LockPath:   filepath.Join(dir, "daemon.lock"),
		LogPath:    filepath.Join(dir, "daemon.log"),
		Version:    "test-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.logger.Close()

	srv, err := d.startIPC()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	d.logger.Log("info", "ipc smoke test")

	client := NewIPCClient(d.opts.SocketPath)

	var st Status
	if err := client.DoJSON("GET", "/status", nil, &st); err != nil {
		t.Fatalf("GET /status failed: %v", err)
	}
	if !st.Running || st.Version != "test-v1" {
		t.Fatalf("unexpected status: %+v", st)
	}

	var cfg config.Config
	if err := client.DoJSON("GET", "/config", nil, &cfg); err != nil {
		t.Fatalf("GET /config failed: %v", err)
	}
	if !cfg.Enabled || cfg.IPv6Mode != config.IPv6ModeBlock {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	var logsResp struct {
		Lines []string `json:"lines"`
	}
	if err := client.DoJSON("GET", "/logs?lines=10", nil, &logsResp); err != nil {
		t.Fatalf("GET /logs failed: %v", err)
	}
	if len(logsResp.Lines) == 0 {
		t.Fatalf("expected non-empty logs response")
	}
}

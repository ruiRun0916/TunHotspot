package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ruiRun0916/VPNHotspot-/internal/android"
	"github.com/ruiRun0916/VPNHotspot-/internal/config"
	"github.com/ruiRun0916/VPNHotspot-/internal/daemon"
	"github.com/ruiRun0916/VPNHotspot-/internal/firewall"
	"github.com/ruiRun0916/VPNHotspot-/internal/netstate"
	"golang.org/x/sys/unix"
)

var version = "v1.0.0"

type globalFlags struct {
	dataDir    string
	configPath string
	socketPath string
	pidPath    string
	lockPath   string
	logPath    string
}

func (g *globalFlags) resolve() {
	if g.dataDir == "" {
		g.dataDir = config.DefaultDataDir
	}
	if g.configPath == "" {
		g.configPath = filepath.Join(g.dataDir, "config.json")
	}
	if g.socketPath == "" {
		g.socketPath = filepath.Join(g.dataDir, "daemon.sock")
	}
	if g.pidPath == "" {
		g.pidPath = filepath.Join(g.dataDir, "daemon.pid")
	}
	if g.lockPath == "" {
		g.lockPath = filepath.Join(g.dataDir, "daemon.lock")
	}
	if g.logPath == "" {
		g.logPath = filepath.Join(g.dataDir, "daemon.log")
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	var gf globalFlags
	rootFS := flag.NewFlagSet("vpnhotspotd", flag.ContinueOnError)
	rootFS.StringVar(&gf.dataDir, "data-dir", config.DefaultDataDir, "runtime & config directory")
	rootFS.StringVar(&gf.configPath, "config", "", "override config.json path")
	rootFS.StringVar(&gf.socketPath, "socket", "", "override daemon unix socket path")
	rootFS.Usage = printUsage

	if err := rootFS.Parse(args); err != nil {
		return err
	}
	gf.resolve()

	rest := rootFS.Args()
	if len(rest) == 0 {
		printUsage()
		return nil
	}
	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "daemon":
		return cmdDaemon(gf, cmdArgs)
	case "start":
		return cmdStart(gf, cmdArgs)
	case "stop":
		return cmdStop(gf)
	case "restart":
		_ = cmdStop(gf)
		return cmdStart(gf, cmdArgs)
	case "status":
		return cmdStatus(gf, cmdArgs)
	case "toggle":
		return cmdToggle(gf, cmdArgs, "toggle")
	case "enable":
		return cmdToggle(gf, cmdArgs, "enable")
	case "disable":
		return cmdToggle(gf, cmdArgs, "disable")
	case "reload":
		return cmdReload(gf, cmdArgs)
	case "clean":
		return cmdClean(gf, cmdArgs)
	case "config":
		return cmdConfig(gf, cmdArgs)
	case "block":
		return cmdBlock(gf, cmdArgs, true)
	case "unblock":
		return cmdBlock(gf, cmdArgs, false)
	case "interfaces":
		return cmdInterfaces(gf, cmdArgs)
	case "logs":
		return cmdLogs(gf, cmdArgs)
	case "version", "-v", "--version":
		fmt.Printf("vpnhotspotd %s\n", version)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command %q (run 'vpnhotspotd help')", cmd)
	}
}

func printUsage() {
	fmt.Printf(`vpnhotspotd %s - KernelSU VPN Hotspot Daemon (Go)

Usage:
  vpnhotspotd [global flags] <command> [args]

Global flags:
  --data-dir <dir>   Runtime & config directory (default %s)
  --config <path>    Override config.json path
  --socket <path>    Override daemon unix socket path

Commands:
  daemon [--foreground]        Run the persistent Netlink-driven daemon
  start [--json]               Start daemon in background if not running
  stop                         Gracefully stop daemon and clean rules
  restart                      Restart daemon
  status [--json] [--refresh]  Show live VPN/hotspot/DNS/client status
  toggle|enable|disable        Toggle or set VPN hotspot sharing enabled state
  reload                       Reload config.json into running daemon
  clean [--json]               Deterministically remove all rules and chains
  config get                   Print current config.json
  config set [--base64 B64]    Update config.json (stdin JSON or --base64)
  config reset                 Reset config.json to defaults
  block <mac>                  Block a hotspot client MAC
  unblock <mac>                Unblock a hotspot client MAC
  interfaces [--json]          List network interfaces and detected roles
  logs [--lines N] [--json]    Show recent daemon logs
  version                      Print version
`, version, config.DefaultDataDir)
}

func cmdDaemon(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fg := fs.Bool("foreground", false, "also log to stderr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	d, err := daemon.New(daemon.Options{
		ConfigPath: gf.configPath,
		SocketPath: gf.socketPath,
		PIDPath:    gf.pidPath,
		LockPath:   gf.lockPath,
		LogPath:    gf.logPath,
		Version:    version,
		Foreground: *fg,
	})
	if err != nil {
		return err
	}
	return d.Run(context.Background())
}

func cmdStart(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ipc := daemon.NewIPCClient(gf.socketPath)
	var st daemon.Status
	if err := ipc.DoJSON("GET", "/status", nil, &st); err == nil {
		return printStatus(st, *asJSON)
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	if err := os.MkdirAll(gf.dataDir, 0o755); err != nil {
		return err
	}

	cmd := exec.Command(exe, "--data-dir", gf.dataDir, "--config", gf.configPath, "--socket", gf.socketPath, "daemon")
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn daemon: %w", err)
	}
	_ = cmd.Process.Release()

	// Wait briefly for Unix socket readiness
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if err := ipc.DoJSON("GET", "/status", nil, &st); err == nil {
			return printStatus(st, *asJSON)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("daemon spawned but did not become ready on %s", gf.socketPath)
}

func cmdStop(gf globalFlags) error {
	ipc := daemon.NewIPCClient(gf.socketPath)
	var ack map[string]any
	if err := ipc.DoJSON("POST", "/stop", nil, &ack); err == nil {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			var st daemon.Status
			if err := ipc.DoJSON("GET", "/status", nil, &st); err != nil {
				fmt.Println("vpnhotspotd stopped")
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Fallback: signal PID file directly
	if data, err := os.ReadFile(gf.pidPath); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 1 {
			_ = unix.Kill(pid, unix.SIGTERM)
			time.Sleep(300 * time.Millisecond)
		}
	}
	fmt.Println("vpnhotspotd stopped")
	return nil
}

func cmdStatus(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	refresh := fs.Bool("refresh", false, "force immediate reconcile before reading status")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ipc := daemon.NewIPCClient(gf.socketPath)
	path := "/status"
	if *refresh {
		path = "/status?refresh=1"
	}
	var st daemon.Status
	if err := ipc.DoJSON("GET", path, nil, &st); err != nil {
		st = buildOfflineStatus(gf)
	}
	return printStatus(st, *asJSON)
}

func cmdToggle(gf globalFlags, args []string, action string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ipc := daemon.NewIPCClient(gf.socketPath)
	var st daemon.Status
	if err := ipc.DoJSON("POST", "/"+action, nil, &st); err == nil {
		return printStatus(st, *asJSON)
	}

	// Daemon is not running: mutate config on disk cleanly
	cfg, err := config.Load(gf.configPath)
	if err != nil {
		return err
	}
	switch action {
	case "toggle":
		cfg.Enabled = !cfg.Enabled
	case "enable":
		cfg.Enabled = true
	case "disable":
		cfg.Enabled = false
	}
	if err := config.Save(gf.configPath, cfg); err != nil {
		return err
	}
	return printStatus(buildOfflineStatus(gf), *asJSON)
}

func cmdReload(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ipc := daemon.NewIPCClient(gf.socketPath)
	var st daemon.Status
	if err := ipc.DoJSON("POST", "/reload", nil, &st); err != nil {
		return fmt.Errorf("reload failed (is daemon running?): %w", err)
	}
	return printStatus(st, *asJSON)
}

func cmdClean(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ipc := daemon.NewIPCClient(gf.socketPath)
	var st daemon.Status
	if err := ipc.DoJSON("POST", "/clean", nil, &st); err == nil {
		return printStatus(st, *asJSON)
	}

	// Offline deterministic clean (used by uninstall.sh or crash recovery)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err1 := netstate.CleanManagedRules(android.AllManagedPriorities())
	err2 := firewall.NewManager().Clean(ctx)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("clean errors: rules=%v firewall=%v", err1, err2)
	}
	if *asJSON {
		return printJSON(map[string]any{"cleaned": true})
	}
	fmt.Println("Cleaned all VPN Hotspot ip rules and iptables/ip6tables chains.")
	return nil
}

func cmdConfig(gf globalFlags, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("expected subcommand: get, set, or reset")
	}
	switch args[0] {
	case "get":
		ipc := daemon.NewIPCClient(gf.socketPath)
		var cfg config.Config
		if err := ipc.DoJSON("GET", "/config", nil, &cfg); err != nil {
			var loadErr error
			cfg, loadErr = config.Load(gf.configPath)
			if loadErr != nil {
				return loadErr
			}
		}
		return printJSON(cfg)

	case "set":
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		b64 := fs.String("base64", "", "base64-encoded JSON config")
		file := fs.String("file", "", "JSON config file path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var raw []byte
		var err error
		switch {
		case *b64 != "":
			raw, err = base64.StdEncoding.DecodeString(*b64)
		case *file != "":
			raw, err = os.ReadFile(*file)
		default:
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		}
		if err != nil {
			return fmt.Errorf("read config input: %w", err)
		}
		cfg := config.Default()
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("parse config JSON: %w", err)
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			return err
		}

		ipc := daemon.NewIPCClient(gf.socketPath)
		var st daemon.Status
		if err := ipc.DoJSON("POST", "/config", cfg, &st); err == nil {
			return printJSON(st)
		}
		if err := config.Save(gf.configPath, cfg); err != nil {
			return err
		}
		return printJSON(buildOfflineStatus(gf))

	case "reset":
		cfg := config.Default()
		ipc := daemon.NewIPCClient(gf.socketPath)
		var st daemon.Status
		if err := ipc.DoJSON("POST", "/config", cfg, &st); err == nil {
			return printJSON(st)
		}
		if err := config.Save(gf.configPath, cfg); err != nil {
			return err
		}
		return printJSON(cfg)

	default:
		return fmt.Errorf("unknown config subcommand %q", args[0])
	}
}

func cmdBlock(gf globalFlags, args []string, block bool) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vpnhotspotd block|unblock <mac>")
	}
	mac, err := config.NormalizeMAC(args[0])
	if err != nil {
		return err
	}

	endpoint := "/block"
	if !block {
		endpoint = "/unblock"
	}
	ipc := daemon.NewIPCClient(gf.socketPath)
	var st daemon.Status
	if err := ipc.DoJSON("POST", endpoint, map[string]string{"mac": mac}, &st); err == nil {
		return printJSON(st)
	}

	cfg, err := config.Load(gf.configPath)
	if err != nil {
		return err
	}
	if block {
		if !slices.Contains(cfg.BlockedMACs, mac) {
			cfg.BlockedMACs = append(cfg.BlockedMACs, mac)
		}
	} else {
		cfg.BlockedMACs = slices.DeleteFunc(cfg.BlockedMACs, func(s string) bool { return s == mac })
	}
	if err := config.Save(gf.configPath, cfg); err != nil {
		return err
	}
	return printJSON(cfg)
}

func cmdInterfaces(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("interfaces", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(gf.configPath)
	if err != nil {
		return err
	}
	raw, err := netstate.ReadRawSnapshot()
	if err != nil {
		return err
	}
	sdk := android.DetectSDKLevel(context.Background())
	topo := netstate.Classify(raw, cfg, android.PrioritiesForSDK(sdk))
	if *asJSON {
		return printJSON(topo.Interfaces)
	}
	for _, iface := range topo.Interfaces {
		state := "DOWN"
		if iface.Up {
			state = "UP"
		}
		fmt.Printf("%-14s %-4s role=%-10s ipv4=%v\n", iface.Name, state, iface.Role, iface.IPv4)
	}
	return nil
}

func cmdLogs(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	lines := fs.Int("lines", 150, "number of recent lines")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ipc := daemon.NewIPCClient(gf.socketPath)
	var resp struct {
		Lines []string `json:"lines"`
	}
	if err := ipc.DoJSON("GET", fmt.Sprintf("/logs?lines=%d", *lines), nil, &resp); err != nil {
		resp.Lines = tailFile(gf.logPath, *lines)
	}
	if *asJSON {
		return printJSON(resp)
	}
	for _, line := range resp.Lines {
		fmt.Println(line)
	}
	return nil
}

func buildOfflineStatus(gf globalFlags) daemon.Status {
	cfg, _ := config.Load(gf.configPath)
	sdk := android.DetectSDKLevel(context.Background())
	st := daemon.Status{
		Running:           false,
		Version:           version,
		AndroidSDK:        sdk,
		Enabled:           cfg.Enabled,
		RoutingActive:     false,
		EffectiveMode:     "stopped",
		EffectiveIPv6Mode: cfg.IPv6Mode,
	}
	if raw, err := netstate.ReadRawSnapshot(); err == nil {
		topo := netstate.Classify(raw, cfg, android.PrioritiesForSDK(sdk))
		st.Upstreams = topo.Upstreams
		st.Fallback = topo.Fallback
		st.Interfaces = topo.Interfaces
		st.Clients = daemon.BuildClients(topo, cfg.BlockedMACs)
		for _, dn := range topo.Downstreams {
			st.Downstreams = append(st.Downstreams, daemon.DownstreamStatus{DownstreamInfo: dn})
		}
	}
	if android.IsAndroid() {
		if v, err := android.GetTetherOffloadDisabled(context.Background()); err == nil {
			st.TetherOffloadDisabled = &v
		}
	}
	return st
}

func printStatus(st daemon.Status, asJSON bool) error {
	if asJSON {
		return printJSON(st)
	}
	runStr := "STOPPED"
	if st.Running {
		runStr = fmt.Sprintf("RUNNING (pid=%d, uptime=%ds)", st.PID, st.UptimeSeconds)
	}
	fmt.Printf("Daemon:     %s\n", runStr)
	fmt.Printf("Enabled:    %v (mode=%s, ipv6=%s)\n", st.Enabled, st.EffectiveMode, st.EffectiveIPv6Mode)

	ups := make([]string, 0, len(st.Upstreams))
	for _, u := range st.Upstreams {
		ups = append(ups, fmt.Sprintf("%s (table %d, netId %d)", u.Interface, u.Table, u.NetID))
	}
	if len(ups) == 0 {
		fmt.Println("VPN:        none")
	} else {
		fmt.Printf("VPN:        %s\n", strings.Join(ups, ", "))
	}
	if st.Fallback != nil {
		fmt.Printf("Fallback:   %s (table %d)\n", st.Fallback.Interface, st.Fallback.Table)
	}
	if len(st.Downstreams) == 0 {
		fmt.Println("Hotspot:    none active")
	} else {
		downs := make([]string, 0, len(st.Downstreams))
		for _, d := range st.Downstreams {
			downs = append(downs, fmt.Sprintf("%s (%s, dns=%d/%d)", d.Interface, d.IPv4, d.DNSUDPPort, d.DNSTCPPort))
		}
		fmt.Printf("Hotspot:    %s\n", strings.Join(downs, ", "))
	}
	fmt.Printf("DNS Proxy:  queries=%d failed=%d servers=%v\n", st.DNS.TotalQueries, st.DNS.FailedQueries, st.DNS.Servers)
	fmt.Printf("Clients:    %d\n", len(st.Clients))
	if st.LastError != "" {
		fmt.Printf("Last Error: %s\n", st.LastError)
	}
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func tailFile(path string, maxLines int) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) == 1 && all[0] == "" {
		return nil
	}
	if maxLines > 0 && len(all) > maxLines {
		return all[len(all)-maxLines:]
	}
	return all
}

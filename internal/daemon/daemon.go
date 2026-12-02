package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ruiRun0916/VPNHotspot-/internal/android"
	"github.com/ruiRun0916/VPNHotspot-/internal/config"
	"github.com/ruiRun0916/VPNHotspot-/internal/dnsproxy"
	"github.com/ruiRun0916/VPNHotspot-/internal/firewall"
	"github.com/ruiRun0916/VPNHotspot-/internal/netstate"
	"golang.org/x/sys/unix"
)

type Options struct {
	ConfigPath string
	SocketPath string
	PIDPath    string
	LockPath   string
	LogPath    string
	Version    string
	Foreground bool
}

type DownstreamStatus struct {
	netstate.DownstreamInfo
	DNSUDPPort int `json:"dns_udp_port,omitempty"`
	DNSTCPPort int `json:"dns_tcp_port,omitempty"`
}

type Status struct {
	Running               bool                        `json:"running"`
	Version               string                      `json:"version"`
	PID                   int                         `json:"pid"`
	StartedAt             time.Time                   `json:"started_at"`
	UptimeSeconds         int64                       `json:"uptime_seconds"`
	AndroidSDK            int                         `json:"android_sdk"`
	Enabled               bool                        `json:"enabled"`
	RoutingActive         bool                        `json:"routing_active"`
	EffectiveMode         string                      `json:"effective_mode"` // "disabled", "idle", "vpn", "fallback", "blocked"
	EffectiveIPv6Mode     string                      `json:"effective_ipv6_mode"`
	TetherOffloadDisabled *bool                       `json:"tether_offload_disabled,omitempty"`
	Upstreams             []netstate.UpstreamInfo     `json:"upstreams"`
	Fallback              *netstate.UpstreamInfo      `json:"fallback,omitempty"`
	Downstreams           []DownstreamStatus          `json:"downstreams"`
	Interfaces            []netstate.InterfaceSummary `json:"interfaces"`
	Clients               []Client                    `json:"clients"`
	DNS                   dnsproxy.Stats              `json:"dns"`
	Warnings              []string                    `json:"warnings,omitempty"`
	LastError             string                      `json:"last_error,omitempty"`
	LastReconcile         time.Time                   `json:"last_reconcile"`
}

type dnsCacheKey struct {
	iface   string
	ifindex int
	netID   uint32
}

type Daemon struct {
	opts      Options
	logger    *Logger
	fw        *firewall.Manager
	dns       *dnsproxy.Manager
	sdk       int
	prio      android.RulePriorities
	startedAt time.Time

	mu         sync.RWMutex
	cfg        config.Config
	status     Status
	dnsCache   map[dnsCacheKey]android.DiscoveredDNS
	lastDNSUp  dnsCacheKey
	rulesDirty bool

	reconcileCh chan struct{}
	syncReqCh   chan chan error
	stopOnce    sync.Once
	cancel      context.CancelFunc
	lockFile    *os.File
}

func New(opts Options) (*Daemon, error) {
	if opts.ConfigPath == "" {
		opts.ConfigPath = config.DefaultConfigPath
	}
	if opts.SocketPath == "" {
		opts.SocketPath = config.DefaultSocketPath
	}
	if opts.PIDPath == "" {
		opts.PIDPath = config.DefaultPIDPath
	}
	if opts.LockPath == "" {
		opts.LockPath = config.DefaultLockPath
	}
	if opts.LogPath == "" {
		opts.LogPath = config.DefaultLogPath
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		return nil, err
	}

	logger := NewLogger(opts.LogPath, cfg.LogLevel, opts.Foreground)
	d := &Daemon{
		opts:        opts,
		logger:      logger,
		fw:          firewall.NewManager(),
		dns:         dnsproxy.NewManager(logger.Log),
		startedAt:   time.Now(),
		cfg:         cfg,
		dnsCache:    make(map[dnsCacheKey]android.DiscoveredDNS),
		rulesDirty:  true,
		reconcileCh: make(chan struct{}, 1),
		syncReqCh:   make(chan chan error, 8),
	}
	return d, nil
}

func (d *Daemon) Run(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	d.cancel = cancel
	defer cancel()
	defer d.logger.Close()

	if err := d.acquireLock(); err != nil {
		return err
	}
	defer d.releaseLock()

	if err := android.ProtectOOM(); err != nil {
		d.logger.Log("debug", "oom_score_adj update skipped: %v", err)
	}

	d.sdk = android.DetectSDKLevel(ctx)
	d.prio = android.PrioritiesForSDK(d.sdk)
	d.logger.Log("info", "vpnhotspotd %s starting (pid=%d, sdk=%d, rule_prio=%d/%d/%d)",
		d.opts.Version, os.Getpid(), d.sdk, d.prio.Primary, d.prio.Fallback, d.prio.DisableSystem)

	ipcSrv, err := d.startIPC()
	if err != nil {
		return fmt.Errorf("start IPC server: %w", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = ipcSrv.Shutdown(shutCtx)
		_ = os.Remove(d.opts.SocketPath)
	}()

	// Wait for Android boot completion in background to apply tether offload setting safely
	go func() {
		android.WaitBootCompleted(ctx)
		if ctx.Err() != nil {
			return
		}
		d.applyTetherOffload(ctx)
		d.triggerReconcile()
	}()

	// Start OS signal handler (SIGTERM/SIGINT -> graceful shutdown; SIGHUP -> reload config)
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, unix.SIGINT, unix.SIGTERM, unix.SIGHUP)
	defer signal.Stop(sigCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-sigCh:
				if sig == unix.SIGHUP {
					d.logger.Log("info", "received SIGHUP, reloading config")
					if err := d.ReloadConfig(); err != nil {
						d.logger.Log("error", "config reload failed: %v", err)
					}
				} else {
					d.logger.Log("info", "received signal %v, shutting down cleanly", sig)
					d.Stop()
					return
				}
			}
		}
	}()

	// Start single-socket rtnetlink multicast event monitor
	mon, err := netstate.NewMonitor()
	if err != nil {
		d.logger.Log("warn", "netlink monitor unavailable (%v); falling back to 5s timer", err)
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					d.triggerReconcile()
				}
			}
		}()
	} else {
		go func() {
			if err := mon.Run(ctx, func(evType uint16) {
				d.triggerReconcile()
			}); err != nil && ctx.Err() == nil {
				d.logger.Log("error", "netlink monitor stopped: %v", err)
			}
		}()
	}

	// Perform initial reconcile immediately
	if err := d.reconcileOnce(ctx, true); err != nil {
		d.logger.Log("warn", "initial reconcile warning: %v", err)
	}

	// Single-owner debounced reconcile loop
	const debounceWindow = 200 * time.Millisecond
	debounce := time.NewTimer(time.Hour)
	if !debounce.Stop() {
		select {
		case <-debounce.C:
		default:
		}
	}
	pending := false

	for {
		select {
		case <-ctx.Done():
			debounce.Stop()
			d.shutdownCleanup()
			return nil

		case <-d.reconcileCh:
			if !pending {
				pending = true
				debounce.Reset(debounceWindow)
			}

		case <-debounce.C:
			pending = false
			if err := d.reconcileOnce(ctx, false); err != nil {
				d.logger.Log("warn", "reconcile error: %v", err)
			}

		case replyCh := <-d.syncReqCh:
			if pending {
				if !debounce.Stop() {
					select {
					case <-debounce.C:
					default:
					}
				}
				pending = false
			}
			err := d.reconcileOnce(ctx, true)
			replyCh <- err
		}
	}
}

func (d *Daemon) Stop() {
	d.stopOnce.Do(func() {
		if d.cancel != nil {
			d.cancel()
		}
	})
}

func (d *Daemon) triggerReconcile() {
	select {
	case d.reconcileCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) ReconcileSync(ctx context.Context) error {
	reply := make(chan error, 1)
	select {
	case d.syncReqCh <- reply:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Daemon) ReloadConfig() error {
	cfg, err := config.Load(d.opts.ConfigPath)
	if err != nil {
		return err
	}
	return d.UpdateConfig(cfg, false)
}

func (d *Daemon) UpdateConfig(cfg config.Config, persist bool) error {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return err
	}
	if persist {
		if err := config.Save(d.opts.ConfigPath, cfg); err != nil {
			return err
		}
	}
	d.mu.Lock()
	d.cfg = cfg.Clone()
	d.dnsCache = make(map[dnsCacheKey]android.DiscoveredDNS)
	d.mu.Unlock()

	d.logger.SetLevel(cfg.LogLevel)
	d.applyTetherOffload(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.ReconcileSync(ctx)
}

func (d *Daemon) GetConfig() config.Config {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg.Clone()
}

func (d *Daemon) GetStatus() Status {
	d.mu.RLock()
	st := d.status
	blockedMACs := slices.Clone(d.cfg.BlockedMACs)
	d.mu.RUnlock()
	st.Running = true
	st.Version = d.opts.Version
	st.PID = os.Getpid()
	st.StartedAt = d.startedAt
	st.UptimeSeconds = int64(time.Since(d.startedAt).Seconds())
	st.AndroidSDK = d.sdk
	st.DNS = d.dns.Stats()

	// Refresh live neighbours on demand so WebUI/CLI always show up-to-date clients
	// without waking the daemon on noisy kernel ARP/ND events.
	if len(st.Downstreams) > 0 {
		idxMap := make(map[int]string, len(st.Downstreams))
		downs := make([]netstate.DownstreamInfo, 0, len(st.Downstreams))
		for _, ds := range st.Downstreams {
			idxMap[ds.IfIndex] = ds.Interface
			downs = append(downs, ds.DownstreamInfo)
		}
		neighs := netstate.ReadNeighbours(idxMap)
		st.Clients = BuildClients(netstate.Topology{
			Downstreams: downs,
			Neighbours:  neighs,
		}, blockedMACs)
	}
	return st
}

// CleanNow performs deterministic full cleanup of all rules, chains, and DNS listeners.
func (d *Daemon) CleanNow(ctx context.Context) error {
	d.logger.Log("info", "running deterministic routing and firewall clean")
	d.dns.StopAll()
	err1 := netstate.CleanManagedRules(android.AllManagedPriorities())
	err2 := d.fw.Clean(ctx)
	combined := errors.Join(err1, err2)
	if combined == nil {
		d.mu.Lock()
		d.rulesDirty = false
		d.mu.Unlock()
	}
	return combined
}

func (d *Daemon) applyTetherOffload(ctx context.Context) {
	if !android.IsAndroid() {
		return
	}
	cfg := d.GetConfig()
	if !cfg.DisableTetherOffload {
		return
	}
	disabled, err := android.GetTetherOffloadDisabled(ctx)
	if err == nil && disabled {
		return
	}
	if err := android.SetTetherOffloadDisabled(ctx, true); err != nil {
		d.logger.Log("warn", "failed to disable tethering hardware offload: %v", err)
	} else {
		d.logger.Log("info", "disabled Android tethering hardware offload (tether_offload_disabled=1)")
	}
}

func (d *Daemon) reconcileOnce(ctx context.Context, forceDNSRefresh bool) error {
	cfg := d.GetConfig()

	raw, err := netstate.ReadRawSnapshot()
	if err != nil {
		d.recordError(cfg, fmt.Errorf("read netlink snapshot: %w", err))
		return err
	}
	topo := netstate.Classify(raw, cfg, d.prio)
	clients := BuildClients(topo, cfg.BlockedMACs)

	var offloadDisabled *bool
	if android.IsAndroid() {
		if v, err := android.GetTetherOffloadDisabled(ctx); err == nil {
			offloadDisabled = &v
		}
	}

	// If disabled or no active hotspot downstreams: cleanly withdraw all state once
	if !cfg.Enabled || len(topo.Downstreams) == 0 {
		d.dns.StopAll()
		var combined error
		d.mu.RLock()
		dirty := d.rulesDirty
		d.mu.RUnlock()
		if dirty {
			ruleErr := netstate.CleanManagedRules(android.AllManagedPriorities())
			fwErr := d.fw.Clean(ctx)
			combined = errors.Join(ruleErr, fwErr)
			if combined == nil {
				d.mu.Lock()
				d.rulesDirty = false
				d.mu.Unlock()
			}
		}

		mode := "idle"
		if !cfg.Enabled {
			mode = "disabled"
		}
		d.publishStatus(Status{
			Enabled:               cfg.Enabled,
			RoutingActive:         false,
			EffectiveMode:         mode,
			EffectiveIPv6Mode:     cfg.IPv6Mode,
			TetherOffloadDisabled: offloadDisabled,
			Upstreams:             topo.Upstreams,
			Fallback:              topo.Fallback,
			Downstreams:           wrapDownstreams(topo.Downstreams, nil),
			Interfaces:            topo.Interfaces,
			Clients:               clients,
			LastError:             errString(combined),
			LastReconcile:         time.Now(),
		})
		return combined
	}

	// Determine allowed upstreams
	allowedV4 := make([]netstate.UpstreamInfo, 0, len(topo.Upstreams)+1)
	allowedV4 = append(allowedV4, topo.Upstreams...)
	if !cfg.LeakProtection && topo.Fallback != nil {
		allowedV4 = append(allowedV4, *topo.Fallback)
	}

	effectiveMode := "blocked"
	if len(topo.Upstreams) > 0 {
		effectiveMode = "vpn"
	} else if !cfg.LeakProtection && topo.Fallback != nil {
		effectiveMode = "fallback"
	}

	// Resolve IPv6 NAT66 capability
	useIPv6NAT := cfg.IPv6Mode == config.IPv6ModeNAT66 && d.fw.SupportsIPv6NAT(ctx)
	var allowedV6 []netstate.UpstreamInfo
	if useIPv6NAT {
		for _, u := range allowedV4 {
			if u.HasIPv6 {
				allowedV6 = append(allowedV6, u)
			}
		}
		if len(allowedV6) == 0 {
			useIPv6NAT = false
		}
	}

	// Build desired FIB ip rules
	var desiredRules []netstate.DesiredRule
	for _, down := range topo.Downstreams {
		for _, u := range topo.Upstreams {
			desiredRules = append(desiredRules, netstate.DesiredRule{
				Family:   unix.AF_INET,
				Priority: d.prio.Primary,
				IifName:  down.Interface,
				Table:    u.Table,
				Action:   unix.FR_ACT_TO_TBL,
			})
		}
		if !cfg.LeakProtection && topo.Fallback != nil {
			desiredRules = append(desiredRules, netstate.DesiredRule{
				Family:   unix.AF_INET,
				Priority: d.prio.Fallback,
				IifName:  down.Interface,
				Table:    topo.Fallback.Table,
				Action:   unix.FR_ACT_TO_TBL,
			})
		}
		if cfg.LeakProtection {
			desiredRules = append(desiredRules, netstate.DesiredRule{
				Family:   unix.AF_INET,
				Priority: d.prio.DisableSystem,
				IifName:  down.Interface,
				Action:   unix.FR_ACT_UNREACHABLE,
			})
		}

		if useIPv6NAT {
			for _, u := range allowedV6 {
				p := d.prio.Primary
				if topo.Fallback != nil && u.Interface == topo.Fallback.Interface {
					p = d.prio.Fallback
				}
				desiredRules = append(desiredRules, netstate.DesiredRule{
					Family:   unix.AF_INET6,
					Priority: p,
					IifName:  down.Interface,
					Table:    u.Table,
					Action:   unix.FR_ACT_TO_TBL,
				})
			}
			if cfg.LeakProtection {
				desiredRules = append(desiredRules, netstate.DesiredRule{
					Family:   unix.AF_INET6,
					Priority: d.prio.DisableSystem,
					IifName:  down.Interface,
					Action:   unix.FR_ACT_UNREACHABLE,
				})
			}
		}
	}

	// Configure DNS proxy upstream + downstream listeners
	var dnsPorts map[string]dnsproxy.ListenerPorts
	if cfg.DNS.Enabled {
		d.syncDNSUpstream(ctx, cfg, topo, forceDNSRefresh)
		bindings := make([]dnsproxy.DownstreamBinding, 0, len(topo.Downstreams))
		for _, down := range topo.Downstreams {
			bindings = append(bindings, dnsproxy.DownstreamBinding{
				Interface: down.Interface,
				IPv4:      down.IPv4,
				ReplyMark: down.ReplyMark,
			})
		}
		dnsPorts = d.dns.SyncDownstreams(bindings)
	} else {
		d.dns.StopAll()
	}

	// Mark rules dirty before applying mutations so later idle/disabled cleanup will withdraw them.
	d.mu.Lock()
	d.rulesDirty = true
	d.mu.Unlock()

	// Reconcile IPv4 & IPv6 ip rules
	managedPrios := android.AllManagedPriorities()
	v4RuleErr := netstate.ReconcileManagedRules(unix.AF_INET, managedPrios, desiredRules)
	v6RuleErr := netstate.ReconcileManagedRules(unix.AF_INET6, managedPrios, desiredRules)

	// Reconcile iptables / ip6tables / ip_forward
	fwState := firewall.DesiredState{
		BlockedMACs:    cfg.BlockedMACs,
		LeakProtection: cfg.LeakProtection,
		DNSEnabled:     cfg.DNS.Enabled,
		DNSHijackAll:   cfg.DNS.HijackAll,
		ClampMSS:       cfg.ClampMSS,
		IPv6Mode:       cfg.IPv6Mode,
	}
	for _, down := range topo.Downstreams {
		lp := dnsPorts[down.Interface]
		fwState.Downstreams = append(fwState.Downstreams, firewall.DownstreamSpec{
			Interface: down.Interface,
			IPv4:      down.IPv4,
			Subnet:    down.Subnet,
			DNSUDP:    lp.UDP,
			DNSTCP:    lp.TCP,
		})
	}
	for _, u := range allowedV4 {
		fwState.UpstreamsV4 = append(fwState.UpstreamsV4, firewall.UpstreamSpec{
			Interface: u.Interface,
			HasIPv6:   u.HasIPv6,
		})
	}
	for _, u := range allowedV6 {
		fwState.UpstreamsV6 = append(fwState.UpstreamsV6, firewall.UpstreamSpec{
			Interface: u.Interface,
			HasIPv6:   u.HasIPv6,
		})
	}

	fwRes, fwErr := d.fw.Apply(ctx, fwState)
	combined := errors.Join(v4RuleErr, v6RuleErr, fwErr)

	d.logStateTransition(effectiveMode, topo, fwRes.EffectiveIPv6Mode)

	d.publishStatus(Status{
		Enabled:               cfg.Enabled,
		RoutingActive:         true,
		EffectiveMode:         effectiveMode,
		EffectiveIPv6Mode:     fwRes.EffectiveIPv6Mode,
		TetherOffloadDisabled: offloadDisabled,
		Upstreams:             topo.Upstreams,
		Fallback:              topo.Fallback,
		Downstreams:           wrapDownstreams(topo.Downstreams, dnsPorts),
		Interfaces:            topo.Interfaces,
		Clients:               clients,
		Warnings:              fwRes.Warnings,
		LastError:             errString(combined),
		LastReconcile:         time.Now(),
	})

	return combined
}

func (d *Daemon) syncDNSUpstream(ctx context.Context, cfg config.Config, topo netstate.Topology, forceRefresh bool) {
	var selected *netstate.UpstreamInfo
	if len(topo.Upstreams) > 0 {
		selected = &topo.Upstreams[0]
	} else if !cfg.LeakProtection && topo.Fallback != nil {
		selected = topo.Fallback
	}

	timeout := time.Duration(cfg.DNS.TimeoutMs) * time.Millisecond
	if selected == nil {
		d.dns.SetUpstream(dnsproxy.UpstreamTarget{Timeout: timeout})
		return
	}

	if len(cfg.DNS.UpstreamServers) > 0 {
		d.dns.SetUpstream(dnsproxy.UpstreamTarget{
			Interface: selected.Interface,
			NetID:     selected.NetID,
			Servers:   cfg.DNS.UpstreamServers,
			Timeout:   timeout,
		})
		return
	}

	key := dnsCacheKey{
		iface:   selected.Interface,
		ifindex: selected.IfIndex,
		netID:   selected.NetID,
	}

	d.mu.Lock()
	discovered, cached := d.dnsCache[key]
	upstreamChanged := d.lastDNSUp != key
	d.lastDNSUp = key
	d.mu.Unlock()

	if !cached || forceRefresh {
		discovered = android.DiscoverUpstreamDNS(ctx, selected.Interface, selected.NetID)
		d.mu.Lock()
		d.dnsCache[key] = discovered
		d.mu.Unlock()

		// ConnectivityService can lag slightly behind netlink when tun0 first starts;
		// schedule one delayed refresh if no DNS servers were published yet.
		if upstreamChanged && len(discovered.Servers) == 0 && android.IsAndroid() {
			go func(expected dnsCacheKey) {
				timer := time.NewTimer(1500 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				d.mu.RLock()
				stillSame := d.lastDNSUp == expected
				d.mu.RUnlock()
				if stillSame {
					d.mu.Lock()
					delete(d.dnsCache, expected)
					d.mu.Unlock()
					d.triggerReconcile()
				}
			}(key)
		}
	}

	netID := selected.NetID
	if netID == 0 && discovered.NetID != 0 {
		netID = discovered.NetID
	}

	servers := make([]string, 0, len(discovered.Servers)+len(cfg.DNS.FallbackServers))
	for _, s := range discovered.Servers {
		if !selected.HasIPv6 && isIPv6HostPort(s) {
			continue
		}
		if !slices.Contains(servers, s) {
			servers = append(servers, s)
		}
	}
	for _, s := range cfg.DNS.FallbackServers {
		if !selected.HasIPv6 && isIPv6HostPort(s) {
			continue
		}
		if !slices.Contains(servers, s) {
			servers = append(servers, s)
		}
	}

	d.dns.SetUpstream(dnsproxy.UpstreamTarget{
		Interface: selected.Interface,
		NetID:     netID,
		Servers:   servers,
		Timeout:   timeout,
	})
}

func (d *Daemon) logStateTransition(mode string, topo netstate.Topology, ipv6Mode string) {
	d.mu.RLock()
	prev := d.status
	d.mu.RUnlock()

	sameDown := len(prev.Downstreams) == len(topo.Downstreams)
	if sameDown {
		for i := range topo.Downstreams {
			if prev.Downstreams[i].Interface != topo.Downstreams[i].Interface {
				sameDown = false
				break
			}
		}
	}
	sameUp := len(prev.Upstreams) == len(topo.Upstreams)
	if sameUp {
		for i := range topo.Upstreams {
			if prev.Upstreams[i].Interface != topo.Upstreams[i].Interface || prev.Upstreams[i].Table != topo.Upstreams[i].Table {
				sameUp = false
				break
			}
		}
	}
	if prev.EffectiveMode != mode || prev.EffectiveIPv6Mode != ipv6Mode || !sameDown || !sameUp {
		downNames := make([]string, 0, len(topo.Downstreams))
		for _, dn := range topo.Downstreams {
			downNames = append(downNames, fmt.Sprintf("%s(%s)", dn.Interface, dn.IPv4))
		}
		upNames := make([]string, 0, len(topo.Upstreams))
		for _, u := range topo.Upstreams {
			upNames = append(upNames, fmt.Sprintf("%s[tbl=%d,net=%d]", u.Interface, u.Table, u.NetID))
		}
		fb := "none"
		if topo.Fallback != nil {
			fb = fmt.Sprintf("%s[tbl=%d]", topo.Fallback.Interface, topo.Fallback.Table)
		}
		d.logger.Log("info", "routing reconciled: mode=%s ipv6=%s down=[%s] vpn=[%s] fallback=%s",
			mode, ipv6Mode, strings.Join(downNames, ","), strings.Join(upNames, ","), fb)
	}
}

func (d *Daemon) publishStatus(st Status) {
	d.mu.Lock()
	d.status = st
	d.mu.Unlock()
}

func (d *Daemon) recordError(cfg config.Config, err error) {
	d.mu.Lock()
	d.status.Enabled = cfg.Enabled
	d.status.LastError = err.Error()
	d.status.LastReconcile = time.Now()
	d.mu.Unlock()
}

func (d *Daemon) shutdownCleanup() {
	d.logger.Log("info", "cleaning up routing, firewall, and DNS listeners before exit")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := d.CleanNow(ctx); err != nil {
		d.logger.Log("warn", "shutdown cleanup error: %v", err)
	}
}

func (d *Daemon) acquireLock() error {
	if err := os.MkdirAll(filepath.Dir(d.opts.LockPath), 0o755); err != nil {
		return fmt.Errorf("mkdir lock dir: %w", err)
	}
	f, err := os.OpenFile(d.opts.LockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return fmt.Errorf("another vpnhotspotd instance is already running (%w)", err)
	}
	d.lockFile = f
	_ = os.WriteFile(d.opts.PIDPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
	return nil
}

func (d *Daemon) releaseLock() {
	_ = os.Remove(d.opts.PIDPath)
	if d.lockFile != nil {
		_ = unix.Flock(int(d.lockFile.Fd()), unix.LOCK_UN)
		_ = d.lockFile.Close()
		d.lockFile = nil
	}
}

func wrapDownstreams(downs []netstate.DownstreamInfo, ports map[string]dnsproxy.ListenerPorts) []DownstreamStatus {
	out := make([]DownstreamStatus, 0, len(downs))
	for _, dn := range downs {
		lp := ports[dn.Interface]
		out = append(out, DownstreamStatus{
			DownstreamInfo: dn,
			DNSUDPPort:     lp.UDP,
			DNSTCPPort:     lp.TCP,
		})
	}
	return out
}

func isIPv6HostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

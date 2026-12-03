use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rtnetlink::packet_route::neighbour::NeighbourState;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::UnixListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, oneshot};
use tokio::time;

use crate::android::{
    self, ConnectivityInfo, DiscoveredDns, RulePriorities, ALL_MANAGED_PRIORITIES, BYPASS_MARK,
};
use crate::config::{self, Config, IPV6_MODE_NAT66};
use crate::conntrack::{self, DownstreamSubnet};
use crate::dnsproxy::{DnsPorts, DnsProxyManager, DnsStats, DownstreamBinding, UpstreamTarget};
use crate::firewall::{DesiredState, DownstreamSpec, FirewallManager, UpstreamSpec};
use crate::module_status::{self, ModuleStatusUpdater};
use crate::netstate::{
    self, DesiredRule, DownstreamInfo, EventMonitor, Family, InterfaceSummary, NetlinkClient,
    PolicyAction, RawSnapshot, Topology, UpstreamInfo,
};

pub const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const MAX_RING_LINES: usize = 500;
const MAX_LOG_BYTES: u64 = 1 << 20;

#[derive(Clone, Debug)]
pub struct DaemonPaths {
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub socket_path: PathBuf,
    pub pid_path: PathBuf,
    pub lock_path: PathBuf,
    pub log_path: PathBuf,
}

impl DaemonPaths {
    pub fn new(data_dir: PathBuf, config_override: Option<PathBuf>, socket_override: Option<PathBuf>) -> Self {
        let config_path = config_override.unwrap_or_else(|| data_dir.join("config.json"));
        let socket_path = socket_override.unwrap_or_else(|| data_dir.join("daemon.sock"));
        let pid_path = data_dir.join("daemon.pid");
        let lock_path = data_dir.join("daemon.lock");
        let log_path = data_dir.join("daemon.log");
        Self {
            data_dir,
            config_path,
            socket_path,
            pid_path,
            lock_path,
            log_path,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientInfo {
    pub interface: String,
    pub mac: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub hostname: String,
    pub state: String,
    pub blocked: bool,
    #[serde(default)]
    pub bypass: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DownstreamStatus {
    #[serde(flatten)]
    pub info: DownstreamInfo,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub dns_udp_port: u16,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub dns_tcp_port: u16,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub dns_direct_udp_port: u16,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub dns_direct_tcp_port: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    pub running: bool,
    pub version: String,
    pub runtime: String,
    pub pid: u32,
    pub rss_kb: u64,
    pub uptime_seconds: u64,
    pub android_sdk: i32,
    pub enabled: bool,
    pub routing_active: bool,
    pub effective_mode: String,
    pub effective_ipv6_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tether_offload_disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conntrack_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conntrack_max: Option<u64>,
    pub upstreams: Vec<UpstreamInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<UpstreamInfo>,
    pub downstreams: Vec<DownstreamStatus>,
    pub interfaces: Vec<InterfaceSummary>,
    pub clients: Vec<ClientInfo>,
    pub dns: DnsStats,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    pub last_reconcile_unix: u64,
}

// =========================================================================
// Ring + Rotating File Logger
// =========================================================================

fn parse_level(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "debug" => 0,
        "info" | "" => 1,
        "warn" | "warning" => 2,
        "error" => 3,
        _ => 1,
    }
}

struct LoggerInner {
    level: u8,
    ring: VecDeque<String>,
    file_path: PathBuf,
    file: Option<File>,
    file_bytes: u64,
    also_stderr: bool,
}

#[derive(Clone)]
pub struct Logger {
    inner: Arc<Mutex<LoggerInner>>,
}

impl Logger {
    pub fn new(file_path: PathBuf, level: &str, also_stderr: bool) -> Self {
        let mut inner = LoggerInner {
            level: parse_level(level),
            ring: VecDeque::with_capacity(MAX_RING_LINES),
            file_path,
            file: None,
            file_bytes: 0,
            also_stderr,
        };
        inner.open_file();
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    pub fn set_level(&self, level: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.level = parse_level(level);
        }
    }

    pub fn log(&self, level: &str, msg: impl AsRef<str>) {
        let lvl = parse_level(level);
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if lvl < g.level {
            return;
        }
        let ts = format_local_timestamp();
        let tag = level.to_ascii_uppercase();
        let line = format!("{ts} [{tag}] {}", msg.as_ref());

        if g.ring.len() >= MAX_RING_LINES {
            g.ring.pop_front();
        }
        g.ring.push_back(line.clone());

        if g.also_stderr {
            eprintln!("{line}");
        }
        if let Some(f) = g.file.as_mut() {
            if writeln!(f, "{line}").is_ok() {
                g.file_bytes += (line.len() + 1) as u64;
                if g.file_bytes >= MAX_LOG_BYTES {
                    g.rotate();
                }
            }
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<String> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        let n = if limit == 0 || limit > g.ring.len() {
            g.ring.len()
        } else {
            limit
        };
        g.ring.iter().skip(g.ring.len() - n).cloned().collect()
    }
}

impl LoggerInner {
    fn open_file(&mut self) {
        if self.file_path.as_os_str().is_empty() {
            return;
        }
        if let Some(parent) = self.file_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
        {
            self.file_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(f);
        }
    }

    fn rotate(&mut self) {
        self.file = None;
        let old = PathBuf::from(format!("{}.old", self.file_path.display()));
        let _ = fs::rename(&self.file_path, old);
        self.file_bytes = 0;
        self.open_file();
    }
}

fn format_local_timestamp() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            );
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

// =========================================================================
// Client Aggregation
// =========================================================================

pub fn build_clients(
    topo: &Topology,
    blocked_macs: &[String],
    bypass_macs: &[String],
) -> Vec<ClientInfo> {
    let down_set: HashSet<&str> = topo
        .downstreams
        .iter()
        .map(|d| d.interface.as_str())
        .collect();
    let blocked_set: HashSet<String> = blocked_macs
        .iter()
        .map(|m| m.to_ascii_lowercase())
        .collect();
    let bypass_set: HashSet<String> = bypass_macs
        .iter()
        .map(|m| m.to_ascii_lowercase())
        .collect();
    let leases = android::read_dhcp_leases();

    let mut by_key: HashMap<(String, String), ClientInfo> = HashMap::new();
    for n in &topo.neighbours {
        if !down_set.contains(n.link_name.as_str()) {
            continue;
        }
        let key = (n.link_name.clone(), n.mac.clone());
        let st_name = nud_state_name(n.state);
        let entry = by_key.entry(key).or_insert_with(|| ClientInfo {
            interface: n.link_name.clone(),
            mac: n.mac.clone(),
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            hostname: leases.get(&n.mac).cloned().unwrap_or_default(),
            state: st_name.to_string(),
            blocked: blocked_set.contains(&n.mac),
            bypass: bypass_set.contains(&n.mac),
        });
        if state_rank(st_name) < state_rank(&entry.state) {
            entry.state = st_name.to_string();
        }
        match n.ip {
            IpAddr::V4(v4) => {
                let s = v4.to_string();
                if !entry.ipv4.contains(&s) {
                    entry.ipv4.push(s);
                }
            }
            IpAddr::V6(v6) => {
                if (v6.segments()[0] & 0xffc0) != 0xfe80 {
                    let s = v6.to_string();
                    if !entry.ipv6.contains(&s) {
                        entry.ipv6.push(s);
                    }
                }
            }
        }
    }

    let mut clients: Vec<ClientInfo> = by_key.into_values().collect();
    for c in &mut clients {
        c.ipv4.sort();
        c.ipv6.sort();
    }
    clients.sort_by(|a, b| a.interface.cmp(&b.interface).then_with(|| a.mac.cmp(&b.mac)));
    clients
}

fn nud_state_name(state: NeighbourState) -> &'static str {
    match state {
        NeighbourState::Reachable => "REACHABLE",
        NeighbourState::Permanent => "PERMANENT",
        NeighbourState::Delay => "DELAY",
        NeighbourState::Probe => "PROBE",
        NeighbourState::Stale => "STALE",
        NeighbourState::Incomplete => "INCOMPLETE",
        _ => "UNKNOWN",
    }
}

fn state_rank(name: &str) -> u8 {
    match name {
        "REACHABLE" => 0,
        "PERMANENT" => 1,
        "DELAY" => 2,
        "PROBE" => 3,
        "STALE" => 4,
        _ => 5,
    }
}

// =========================================================================
// Lightweight Unix Domain Socket JSON-RPC IPC (Zero HTTP bloat!)
// =========================================================================

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status { #[serde(default)] refresh: bool },
    GetConfig,
    SetConfig { config: Box<Config> },
    Toggle,
    Enable,
    Disable,
    Reload,
    Clean,
    Block { mac: String },
    Unblock { mac: String },
    Bypass { mac: String },
    Unbypass { mac: String },
    Logs { #[serde(default)] lines: usize },
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl IpcResponse {
    fn ok_json<T: Serialize>(v: &T) -> Self {
        Self {
            ok: true,
            data: serde_json::to_value(v).ok(),
            error: None,
        }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

/// Blocking IPC client used by short-lived CLI invocations (fast, zero runtime startup needed).
pub fn ipc_call(socket_path: &Path, req: &IpcRequest) -> Result<serde_json::Value, String> {
    let mut stream = StdUnixStream::connect(socket_path)
        .map_err(|e| format!("connect {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(12)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("ipc write: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("ipc read: {e}"))?;
    let resp: IpcResponse =
        serde_json::from_str(line.trim()).map_err(|e| format!("ipc decode: {e}"))?;
    if resp.ok {
        Ok(resp.data.unwrap_or(serde_json::Value::Null))
    } else {
        Err(resp.error.unwrap_or_else(|| "unknown daemon error".into()))
    }
}

// =========================================================================
// Core Single-Owner Event-Driven Daemon
// =========================================================================

enum ControlMsg {
    Reconcile {
        refresh_sys: bool,
        force_fw: bool,
    },
    ConnRecheck,
    GraceExpired,
    Ipc {
        req: IpcRequest,
        reply: oneshot::Sender<IpcResponse>,
    },
    BootCompleted,
    ReloadFromDisk,
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    iface: String,
    ifindex: u32,
    net_id: u32,
}

/// Compact fingerprint of active links and UID-range VPN rules used to avoid
/// running `dumpsys connectivity` when topology hasn't actually changed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TopoSig {
    links: Vec<(u32, String, bool)>,
    vpn_rule_tables: Vec<u32>,
}

/// Fingerprint of the active egress path used to trigger selective conntrack
/// flush whenever hotspot packets start leaving via a different upstream.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EgressSig {
    mode: String,
    upstreams: Vec<(String, u32, u32)>,
}

struct LockGuard {
    _file: File,
    pid_path: PathBuf,
    socket_path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.pid_path);
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn acquire_lock(paths: &DaemonPaths) -> Result<LockGuard, String> {
    fs::create_dir_all(&paths.data_dir)
        .map_err(|e| format!("mkdir {}: {e}", paths.data_dir.display()))?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&paths.lock_path)
        .map_err(|e| format!("open lock {}: {e}", paths.lock_path.display()))?;

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(format!(
            "another vpnhotspotd instance is already running ({})",
            io::Error::last_os_error()
        ));
    }
    let _ = fs::write(&paths.pid_path, format!("{}\n", std::process::id()));
    Ok(LockGuard {
        _file: file,
        pid_path: paths.pid_path.clone(),
        socket_path: paths.socket_path.clone(),
    })
}

pub async fn run_daemon(paths: DaemonPaths, foreground: bool) -> Result<(), String> {
    let _lock = acquire_lock(&paths)?;
    let cfg = config::load(&paths.config_path)?;
    let logger = Logger::new(paths.log_path.clone(), &cfg.log_level, foreground);

    if let Err(e) = android::protect_oom() {
        logger.log("debug", format!("oom_score_adj update skipped: {e}"));
    }

    let sdk = android::detect_sdk_level().await;
    let prio = RulePriorities::for_sdk(sdk);
    logger.log(
        "info",
        format!(
            "vpnhotspotd {} (Rust) starting (pid={}, sdk={}, rule_prio={}/{}/{}/{})",
            VERSION,
            std::process::id(),
            sdk,
            prio.bypass,
            prio.primary,
            prio.fallback,
            prio.disable_system
        ),
    );

    let nl = NetlinkClient::new().map_err(|e| format!("init rtnetlink: {e}"))?;
    let fw = FirewallManager::new();
    let log_cb = {
        let l = logger.clone();
        Arc::new(move |lvl: &str, msg: String| l.log(lvl, msg))
    };
    let dns_mgr = DnsProxyManager::new(log_cb);
    dns_mgr.set_fake_ip_ttl(cfg.dns.fake_ip_ttl);

    let (tx, mut rx) = mpsc::channel::<ControlMsg>(64);

    // 1. Start root-only Unix domain socket IPC server
    let _ = fs::remove_file(&paths.socket_path);
    let ipc_listener = UnixListener::bind(&paths.socket_path)
        .map_err(|e| format!("bind unix {}: {e}", paths.socket_path.display()))?;
    let _ = fs::set_permissions(&paths.socket_path, fs::Permissions::from_mode(0o600));
    let ipc_tx = tx.clone();
    let ipc_log = logger.clone();
    let ipc_task = tokio::spawn(async move {
        loop {
            match ipc_listener.accept().await {
                Ok((stream, _)) => {
                    let tx = ipc_tx.clone();
                    tokio::spawn(async move {
                        handle_ipc_stream(stream, tx).await;
                    });
                }
                Err(e) => {
                    ipc_log.log("error", format!("ipc accept error: {e}"));
                    time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    // 2. Background boot_completed watcher for tether_offload_disabled
    let boot_tx = tx.clone();
    let boot_task = tokio::spawn(async move {
        android::wait_boot_completed().await;
        let _ = boot_tx.send(ControlMsg::BootCompleted).await;
    });

    // 3. Signals (SIGTERM/SIGINT -> clean shutdown; SIGHUP -> reload config)
    let sig_tx = tx.clone();
    let sig_log = logger.clone();
    let sig_task = tokio::spawn(async move {
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = async { if let Some(s) = sigterm.as_mut() { s.recv().await } else { std::future::pending().await } } => {
                    sig_log.log("info", "received SIGTERM, shutting down cleanly");
                    let _ = sig_tx.send(ControlMsg::Shutdown).await;
                    return;
                }
                _ = async { if let Some(s) = sigint.as_mut() { s.recv().await } else { std::future::pending().await } } => {
                    sig_log.log("info", "received SIGINT, shutting down cleanly");
                    let _ = sig_tx.send(ControlMsg::Shutdown).await;
                    return;
                }
                _ = async { if let Some(s) = sighup.as_mut() { s.recv().await } else { std::future::pending().await } } => {
                    sig_log.log("info", "received SIGHUP, reloading config");
                    let _ = sig_tx.send(ControlMsg::ReloadFromDisk).await;
                }
            }
        }
    });

    // 4. Single-socket async rtnetlink multicast monitor (zero idle wakeups!)
    let nl_tx = tx.clone();
    let nl_log = logger.clone();
    let nl_task = tokio::spawn(async move {
        match EventMonitor::new() {
            Ok(mut mon) => loop {
                match mon.next_relevant().await {
                    Ok(true) => {
                        let _ = nl_tx.try_send(ControlMsg::Reconcile {
                            refresh_sys: false,
                            force_fw: false,
                        });
                    }
                    Ok(false) => {}
                    Err(e) => {
                        nl_log.log("warn", format!("netlink monitor ended ({e}); reconnecting"));
                        time::sleep(Duration::from_secs(2)).await;
                        match EventMonitor::new() {
                            Ok(new_mon) => {
                                mon = new_mon;
                                let _ = nl_tx.try_send(ControlMsg::Reconcile {
                                    refresh_sys: true,
                                    force_fw: false,
                                });
                            }
                            Err(e2) => {
                                nl_log.log("error", format!("netlink monitor reconnect failed: {e2}"));
                            }
                        }
                    }
                }
            },
            Err(e) => {
                nl_log.log(
                    "warn",
                    format!("netlink monitor unavailable ({e}); falling back to 5s timer"),
                );
                let mut tick = time::interval(Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    let _ = nl_tx.try_send(ControlMsg::Reconcile {
                        refresh_sys: false,
                        force_fw: false,
                    });
                }
            }
        }
    });

    // Owner state (single-threaded, zero mutex contention!)
    let started_at = Instant::now();
    let mut state = DaemonState {
        paths: paths.clone(),
        cfg,
        sdk,
        prio,
        started_at,
        status: Status::default(),
        rules_dirty: true,
        offload_state: None,
        last_topo_sig: None,
        conn_info: ConnectivityInfo::default(),
        conn_fetched_at: None,
        conn_recheck_armed: false,
        dns_cache: HashMap::new(),
        last_dns_up: None,
        vpn_seen: false,
        vpn_lost_at: None,
        grace_timer_armed: false,
        last_egress_sig: None,
        last_fallback_sig: None,
        egress_interrupted: false,
        module_status: ModuleStatusUpdater::discover(),
        logger: logger.clone(),
        nl,
        fw,
        dns_mgr,
        tx: tx.clone(),
    };

    // Initial reconcile immediately
    if let Err(e) = state.reconcile_once(true, true).await {
        logger.log("warn", format!("initial reconcile warning: {e}"));
    }

    // Single-owner debounced event loop
    let debounce_delay = Duration::from_millis(200);
    let mut pending_reconcile = false;
    let mut pending_refresh_sys = false;
    let mut pending_force_fw = false;
    let debounce_sleep = time::sleep(Duration::from_secs(86400));
    tokio::pin!(debounce_sleep);

    loop {
        tokio::select! {
            _ = &mut debounce_sleep, if pending_reconcile => {
                let refresh_sys = pending_refresh_sys;
                let force_fw = pending_force_fw;
                pending_reconcile = false;
                pending_refresh_sys = false;
                pending_force_fw = false;
                if let Err(e) = state.reconcile_once(refresh_sys, force_fw).await {
                    logger.log("warn", format!("reconcile error: {e}"));
                }
            }

            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                match msg {
                    ControlMsg::Reconcile { refresh_sys, force_fw } => {
                        pending_refresh_sys |= refresh_sys;
                        pending_force_fw |= force_fw;
                        if !pending_reconcile {
                            pending_reconcile = true;
                            debounce_sleep.as_mut().reset(time::Instant::now() + debounce_delay);
                        }
                    }
                    ControlMsg::ConnRecheck => {
                        state.conn_recheck_armed = false;
                        if let Err(e) = state.reconcile_once(true, false).await {
                            logger.log("warn", format!("connectivity recheck error: {e}"));
                        }
                    }
                    ControlMsg::GraceExpired => {
                        state.grace_timer_armed = false;
                        if let Err(e) = state.reconcile_once(false, false).await {
                            logger.log("warn", format!("grace expiry reconcile error: {e}"));
                        }
                    }
                    ControlMsg::BootCompleted => {
                        state.apply_tether_offload().await;
                        if let Err(e) = state.reconcile_once(true, false).await {
                            logger.log("warn", format!("post-boot reconcile warning: {e}"));
                        }
                    }
                    ControlMsg::ReloadFromDisk => {
                        match config::load(&state.paths.config_path) {
                            Ok(new_cfg) => {
                                if let Err(e) = state.apply_new_config(new_cfg, false).await {
                                    logger.log("error", format!("apply reloaded config failed: {e}"));
                                }
                            }
                            Err(e) => logger.log("error", format!("reload config failed: {e}")),
                        }
                    }
                    ControlMsg::Ipc { req, reply } => {
                        let should_stop = matches!(req, IpcRequest::Stop);
                        let resp = state.handle_ipc(req).await;
                        let _ = reply.send(resp);
                        if should_stop {
                            break;
                        }
                    }
                    ControlMsg::Shutdown => {
                        break;
                    }
                }
            }
        }
    }

    // Graceful cleanup
    ipc_task.abort();
    boot_task.abort();
    sig_task.abort();
    nl_task.abort();

    logger.log("info", "cleaning up routing, firewall, and DNS listeners before exit");
    if let Err(e) = state.clean_now().await {
        logger.log("warn", format!("shutdown cleanup error: {e}"));
    }
    if state.cfg.module_status {
        let stopped = module_status::format_status_prefix("stopped", &[], &[]);
        state.module_status.update(Some(&stopped));
    }

    Ok(())
}

async fn handle_ipc_stream(stream: tokio::net::UnixStream, tx: mpsc::Sender<ControlMsg>) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = TokioBufReader::new(read_half);
    let mut line = String::new();
    let Ok(Ok(n)) = time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await else {
        return;
    };
    if n == 0 {
        return;
    }

    let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(req) => {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx.send(ControlMsg::Ipc { req, reply: reply_tx }).await.is_ok() {
                time::timeout(Duration::from_secs(12), reply_rx)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_else(|| IpcResponse::err("daemon request timed out"))
            } else {
                IpcResponse::err("daemon shutting down")
            }
        }
        Err(e) => IpcResponse::err(format!("invalid ipc request: {e}")),
    };

    if let Ok(mut raw) = serde_json::to_string(&resp) {
        raw.push('\n');
        let _ = write_half.write_all(raw.as_bytes()).await;
        let _ = write_half.flush().await;
    }
}

struct DaemonState {
    paths: DaemonPaths,
    cfg: Config,
    sdk: i32,
    prio: RulePriorities,
    started_at: Instant,
    status: Status,
    rules_dirty: bool,
    offload_state: Option<bool>,
    last_topo_sig: Option<TopoSig>,
    conn_info: ConnectivityInfo,
    conn_fetched_at: Option<Instant>,
    conn_recheck_armed: bool,
    dns_cache: HashMap<DnsCacheKey, DiscoveredDns>,
    last_dns_up: Option<DnsCacheKey>,
    vpn_seen: bool,
    vpn_lost_at: Option<Instant>,
    grace_timer_armed: bool,
    last_egress_sig: Option<EgressSig>,
    last_fallback_sig: Option<(String, u32)>,
    egress_interrupted: bool,
    module_status: ModuleStatusUpdater,
    logger: Logger,
    nl: NetlinkClient,
    fw: FirewallManager,
    dns_mgr: DnsProxyManager,
    tx: mpsc::Sender<ControlMsg>,
}

impl DaemonState {
    async fn handle_ipc(&mut self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Status { refresh } => {
                if refresh {
                    let _ = self.reconcile_once(true, true).await;
                }
                let st = self.live_status().await;
                IpcResponse::ok_json(&st)
            }
            IpcRequest::GetConfig => IpcResponse::ok_json(&self.cfg),
            IpcRequest::SetConfig { mut config } => {
                if let Err(e) = config.normalize_and_validate() {
                    return IpcResponse::err(e);
                }
                if let Err(e) = self.apply_new_config(*config, true).await {
                    return IpcResponse::err(e);
                }
                let st = self.live_status().await;
                IpcResponse::ok_json(&st)
            }
            IpcRequest::Toggle => {
                let mut next = self.cfg.clone();
                next.enabled = !next.enabled;
                if let Err(e) = self.apply_new_config(next, true).await {
                    return IpcResponse::err(e);
                }
                IpcResponse::ok_json(&self.live_status().await)
            }
            IpcRequest::Enable => {
                let mut next = self.cfg.clone();
                next.enabled = true;
                if let Err(e) = self.apply_new_config(next, true).await {
                    return IpcResponse::err(e);
                }
                IpcResponse::ok_json(&self.live_status().await)
            }
            IpcRequest::Disable => {
                let mut next = self.cfg.clone();
                next.enabled = false;
                if let Err(e) = self.apply_new_config(next, true).await {
                    return IpcResponse::err(e);
                }
                IpcResponse::ok_json(&self.live_status().await)
            }
            IpcRequest::Reload => match config::load(&self.paths.config_path) {
                Ok(cfg) => {
                    let _ = self.apply_new_config(cfg, false).await;
                    IpcResponse::ok_json(&self.live_status().await)
                }
                Err(e) => IpcResponse::err(e),
            },
            IpcRequest::Clean => {
                let clean_res = self.clean_now().await;
                if self.cfg.enabled {
                    let _ = self.reconcile_once(true, true).await;
                }
                match clean_res {
                    Ok(()) => IpcResponse::ok_json(&self.live_status().await),
                    Err(e) => IpcResponse::err(e),
                }
            }
            IpcRequest::Block { mac } => match config::normalize_mac(&mac) {
                Ok(norm) => {
                    let mut next = self.cfg.clone();
                    if !next.blocked_macs.contains(&norm) {
                        next.blocked_macs.push(norm);
                    }
                    if let Err(e) = self.apply_new_config(next, true).await {
                        return IpcResponse::err(e);
                    }
                    IpcResponse::ok_json(&self.live_status().await)
                }
                Err(e) => IpcResponse::err(e),
            },
            IpcRequest::Unblock { mac } => match config::normalize_mac(&mac) {
                Ok(norm) => {
                    let mut next = self.cfg.clone();
                    next.blocked_macs.retain(|m| m != &norm);
                    if let Err(e) = self.apply_new_config(next, true).await {
                        return IpcResponse::err(e);
                    }
                    IpcResponse::ok_json(&self.live_status().await)
                }
                Err(e) => IpcResponse::err(e),
            },
            IpcRequest::Bypass { mac } => match config::normalize_mac(&mac) {
                Ok(norm) => {
                    let mut next = self.cfg.clone();
                    if !next.bypass_macs.contains(&norm) {
                        next.bypass_macs.push(norm);
                    }
                    if let Err(e) = self.apply_new_config(next, true).await {
                        return IpcResponse::err(e);
                    }
                    IpcResponse::ok_json(&self.live_status().await)
                }
                Err(e) => IpcResponse::err(e),
            },
            IpcRequest::Unbypass { mac } => match config::normalize_mac(&mac) {
                Ok(norm) => {
                    let mut next = self.cfg.clone();
                    next.bypass_macs.retain(|m| m != &norm);
                    if let Err(e) = self.apply_new_config(next, true).await {
                        return IpcResponse::err(e);
                    }
                    IpcResponse::ok_json(&self.live_status().await)
                }
                Err(e) => IpcResponse::err(e),
            },
            IpcRequest::Logs { lines } => {
                let n = if lines == 0 { 150 } else { lines };
                let out = serde_json::json!({ "lines": self.logger.recent(n) });
                IpcResponse::ok_json(&out)
            }
            IpcRequest::Stop => IpcResponse::ok_json(&serde_json::json!({ "stopping": true })),
        }
    }

    async fn apply_new_config(&mut self, mut cfg: Config, persist: bool) -> Result<(), String> {
        cfg.normalize_and_validate()?;
        if persist {
            config::save(&self.paths.config_path, &cfg)?;
        }
        self.cfg = cfg;
        self.logger.set_level(&self.cfg.log_level);
        self.dns_mgr.set_fake_ip_ttl(self.cfg.dns.fake_ip_ttl);
        self.dns_cache.clear();
        self.conn_fetched_at = None;
        self.fw.invalidate_cache();
        self.apply_tether_offload().await;
        let _ = self.reconcile_once(true, true).await;
        Ok(())
    }

    async fn live_status(&self) -> Status {
        let mut st = self.status.clone();
        st.running = true;
        st.version = VERSION.to_string();
        st.runtime = "rust".to_string();
        st.pid = std::process::id();
        st.rss_kb = android::current_rss_kb();
        st.uptime_seconds = self.started_at.elapsed().as_secs();
        st.android_sdk = self.sdk;
        st.dns = self.dns_mgr.stats();

        if st.routing_active
            && st.dns.consecutive_failures >= 5
            && !st.dns.upstream_interface.is_empty()
        {
            st.warnings.push(format!(
                "DNS 上游 {} 连续 {} 次查询失败，代理 App 可能被系统冻结或已断开",
                st.dns.upstream_interface, st.dns.consecutive_failures
            ));
        }

        if let Some((count, max)) = android::conntrack_usage() {
            st.conntrack_count = Some(count);
            st.conntrack_max = Some(max);
            if max > 0 && count.saturating_mul(100) / max >= 90 {
                st.warnings.push(format!(
                    "内核连接跟踪表占用偏高 ({count}/{max})，可能影响新连接建立"
                ));
            }
        }

        // On-demand live client refresh without noisy kernel NEIGH wakeups
        if !st.downstreams.is_empty() {
            let idx_map: HashMap<u32, String> = st
                .downstreams
                .iter()
                .map(|d| (d.info.ifindex, d.info.interface.clone()))
                .collect();
            let neighbours = self.nl.read_neighbours(&idx_map).await;
            let topo = Topology {
                downstreams: st.downstreams.iter().map(|d| d.info.clone()).collect(),
                neighbours,
                ..Default::default()
            };
            st.clients = build_clients(&topo, &self.cfg.blocked_macs, &self.cfg.bypass_macs);
        }
        st
    }

    async fn apply_tether_offload(&mut self) {
        if !android::is_android() {
            return;
        }
        let current = android::get_tether_offload_disabled().await.ok();
        self.offload_state = current;
        if !self.cfg.disable_tether_offload || current == Some(true) {
            return;
        }
        match android::set_tether_offload_disabled(true).await {
            Ok(()) => {
                self.offload_state = Some(true);
                self.logger.log(
                    "info",
                    "disabled Android tethering hardware offload (tether_offload_disabled=1)",
                );
            }
            Err(e) => self
                .logger
                .log("warn", format!("failed to disable tether offload: {e}")),
        }
    }

    async fn clean_now(&mut self) -> Result<(), String> {
        self.logger
            .log("info", "running deterministic routing and firewall clean");
        self.dns_mgr.stop_all();
        let e1 = self.nl.clean_managed_rules(&ALL_MANAGED_PRIORITIES).await;
        let e2 = self.fw.clean().await;
        let err = join_errs([e1.err(), e2.err()]);
        if err.is_none() {
            self.rules_dirty = false;
        }
        match err {
            Some(msg) => Err(msg),
            None => Ok(()),
        }
    }

    fn update_module_status(&mut self) {
        if !self.cfg.module_status {
            self.module_status.update(None);
            return;
        }
        let ups: Vec<String> = self
            .status
            .upstreams
            .iter()
            .map(|u| u.interface.clone())
            .collect();
        let downs: Vec<String> = self
            .status
            .downstreams
            .iter()
            .map(|d| d.info.interface.clone())
            .collect();
        let prefix =
            module_status::format_status_prefix(&self.status.effective_mode, &ups, &downs);
        self.module_status.update(Some(&prefix));
    }

    async fn reconcile_once(&mut self, refresh_sys: bool, force_fw: bool) -> Result<(), String> {
        let raw = match self.nl.read_raw_snapshot().await {
            Ok(s) => s,
            Err(e) => {
                self.status.enabled = self.cfg.enabled;
                self.status.last_error = format!("read netlink snapshot: {e}");
                self.status.last_reconcile_unix = now_unix();
                return Err(e);
            }
        };

        // Query dumpsys connectivity only when topology changed, forced, or >60s stale.
        let topo_sig = compute_topo_sig(&raw);
        let topo_changed = self.last_topo_sig.as_ref() != Some(&topo_sig);
        self.last_topo_sig = Some(topo_sig);

        let should_query_conn = android::is_android()
            && (refresh_sys
                || topo_changed
                || self
                    .conn_fetched_at
                    .is_none_or(|t| t.elapsed() > Duration::from_secs(60)));
        if should_query_conn {
            self.conn_info = android::query_connectivity().await;
            self.conn_fetched_at = Some(Instant::now());
        }
        if topo_changed && android::is_android() && !self.conn_recheck_armed {
            self.conn_recheck_armed = true;
            let tx = self.tx.clone();
            tokio::spawn(async move {
                time::sleep(Duration::from_millis(1500)).await;
                let _ = tx.try_send(ControlMsg::ConnRecheck);
            });
        }

        // Refresh tether_offload_disabled only on explicit/startup refresh; reuse cache otherwise.
        if android::is_android() && (refresh_sys || self.offload_state.is_none()) {
            self.offload_state = android::get_tether_offload_disabled().await.ok();
        }
        let offload_disabled = self.offload_state;

        let topo = netstate::classify(&raw, &self.cfg, self.prio, &self.conn_info.vpn_interfaces);
        let clients = build_clients(&topo, &self.cfg.blocked_macs, &self.cfg.bypass_macs);

        // Disabled or no active hotspot downstreams: withdraw cleanly once
        if !self.cfg.enabled || topo.downstreams.is_empty() {
            self.dns_mgr.stop_all();
            self.vpn_seen = false;
            self.vpn_lost_at = None;
            self.grace_timer_armed = false;
            self.last_egress_sig = None;
            self.last_fallback_sig = None;
            self.egress_interrupted = false;

            let mut combined_err = None;
            if self.rules_dirty {
                let e1 = self.nl.clean_managed_rules(&ALL_MANAGED_PRIORITIES).await;
                let e2 = self.fw.clean().await;
                combined_err = join_errs([e1.err(), e2.err()]);
                if combined_err.is_none() {
                    self.rules_dirty = false;
                }
            }

            let mode = if !self.cfg.enabled {
                "disabled"
            } else {
                "idle"
            };
            self.status = Status {
                enabled: self.cfg.enabled,
                routing_active: false,
                effective_mode: mode.to_string(),
                effective_ipv6_mode: self.cfg.ipv6_mode.clone(),
                tether_offload_disabled: offload_disabled,
                upstreams: topo.upstreams,
                fallback: topo.fallback,
                downstreams: wrap_downstreams(&topo.downstreams, &HashMap::new()),
                interfaces: topo.interfaces,
                clients,
                last_error: combined_err.clone().unwrap_or_default(),
                last_reconcile_unix: now_unix(),
                ..Default::default()
            };
            self.update_module_status();
            return match combined_err {
                Some(e) => Err(e),
                None => Ok(()),
            };
        }

        // VPN reconnect grace period: avoid leaking to fallback during brief proxy restarts.
        let mut in_grace = false;
        if !topo.upstreams.is_empty() {
            self.vpn_seen = true;
            self.vpn_lost_at = None;
            self.grace_timer_armed = false;
        } else if self.vpn_seen
            && !self.cfg.leak_protection
            && topo.fallback.is_some()
            && self.cfg.vpn_grace_seconds > 0
        {
            let lost_at = *self.vpn_lost_at.get_or_insert_with(Instant::now);
            let grace = Duration::from_secs(self.cfg.vpn_grace_seconds);
            if lost_at.elapsed() < grace {
                in_grace = true;
                if !self.grace_timer_armed {
                    self.grace_timer_armed = true;
                    let wait = grace.saturating_sub(lost_at.elapsed()) + Duration::from_millis(80);
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        time::sleep(wait).await;
                        let _ = tx.try_send(ControlMsg::GraceExpired);
                    });
                }
            } else {
                self.vpn_seen = false;
                self.vpn_lost_at = None;
                self.grace_timer_armed = false;
            }
        } else {
            self.vpn_lost_at = None;
            self.grace_timer_armed = false;
        }

        let effective_leak = self.cfg.leak_protection || in_grace;

        // Allowed IPv4 upstreams
        let mut allowed_v4 = topo.upstreams.clone();
        if !effective_leak {
            if let Some(fb) = &topo.fallback {
                allowed_v4.push(fb.clone());
            }
        }

        let effective_mode = if !topo.upstreams.is_empty() {
            "vpn"
        } else if in_grace {
            "grace"
        } else if !effective_leak && topo.fallback.is_some() {
            "fallback"
        } else {
            "blocked"
        };

        // Per-client direct bypass (MAC -> fallback WAN, blocked takes precedence)
        let active_bypass_macs: Vec<String> = self
            .cfg
            .bypass_macs
            .iter()
            .filter(|m| !self.cfg.blocked_macs.iter().any(|b| b.eq_ignore_ascii_case(m)))
            .cloned()
            .collect();
        let bypass_upstream = if !active_bypass_macs.is_empty() {
            topo.fallback.clone()
        } else {
            None
        };

        // IPv6 NAT66 eligibility
        let mut use_ipv6_nat =
            self.cfg.ipv6_mode == IPV6_MODE_NAT66 && self.fw.supports_ipv6_nat().await;
        let mut allowed_v6 = Vec::new();
        if use_ipv6_nat {
            for u in &allowed_v4 {
                if u.has_ipv6 {
                    allowed_v6.push(u.clone());
                }
            }
            if allowed_v6.is_empty() {
                use_ipv6_nat = false;
            }
        }

        // Desired FIB rules
        let mut desired_rules = Vec::new();
        for down in &topo.downstreams {
            if let Some(fb) = &bypass_upstream {
                desired_rules.push(
                    DesiredRule::new(
                        Family::V4,
                        self.prio.bypass,
                        &down.interface,
                        fb.table,
                        PolicyAction::ToTable,
                    )
                    .with_mark(BYPASS_MARK, BYPASS_MARK),
                );
            }
            for u in &topo.upstreams {
                desired_rules.push(DesiredRule::new(
                    Family::V4,
                    self.prio.primary,
                    &down.interface,
                    u.table,
                    PolicyAction::ToTable,
                ));
            }
            if !effective_leak {
                if let Some(fb) = &topo.fallback {
                    desired_rules.push(DesiredRule::new(
                        Family::V4,
                        self.prio.fallback,
                        &down.interface,
                        fb.table,
                        PolicyAction::ToTable,
                    ));
                }
            }
            if effective_leak {
                desired_rules.push(DesiredRule::new(
                    Family::V4,
                    self.prio.disable_system,
                    &down.interface,
                    0,
                    PolicyAction::Unreachable,
                ));
            }

            if use_ipv6_nat {
                for u in &allowed_v6 {
                    let p = if topo
                        .fallback
                        .as_ref()
                        .is_some_and(|fb| fb.interface == u.interface)
                    {
                        self.prio.fallback
                    } else {
                        self.prio.primary
                    };
                    desired_rules.push(DesiredRule::new(
                        Family::V6,
                        p,
                        &down.interface,
                        u.table,
                        PolicyAction::ToTable,
                    ));
                }
                if effective_leak {
                    desired_rules.push(DesiredRule::new(
                        Family::V6,
                        self.prio.disable_system,
                        &down.interface,
                        0,
                        PolicyAction::Unreachable,
                    ));
                }
            }
        }

        // Sync DNS proxy upstream + downstream listeners
        let with_direct_dns = bypass_upstream.is_some();
        let dns_ports = if self.cfg.dns.enabled {
            self.sync_dns_upstream(&topo, effective_leak, bypass_upstream.as_ref(), refresh_sys)
                .await;
            let bindings: Vec<DownstreamBinding> = topo
                .downstreams
                .iter()
                .filter_map(|d| {
                    d.ipv4.parse::<Ipv4Addr>().ok().map(|ipv4| DownstreamBinding {
                        interface: d.interface.clone(),
                        ipv4,
                        reply_mark: d.reply_mark,
                    })
                })
                .collect();
            self.dns_mgr.sync_downstreams(&bindings, with_direct_dns)
        } else {
            self.dns_mgr.stop_all();
            HashMap::new()
        };

        // Mark dirty before applying mutations
        self.rules_dirty = true;

        let v4_rule_err = self
            .nl
            .reconcile_managed_rules(Family::V4, &ALL_MANAGED_PRIORITIES, &desired_rules)
            .await
            .err();
        let v6_rule_err = self
            .nl
            .reconcile_managed_rules(Family::V6, &ALL_MANAGED_PRIORITIES, &desired_rules)
            .await
            .err();

        let fw_state = DesiredState {
            downstreams: topo
                .downstreams
                .iter()
                .map(|d| {
                    let lp = dns_ports.get(&d.interface).copied().unwrap_or_default();
                    DownstreamSpec {
                        interface: d.interface.clone(),
                        ipv4: d.ipv4.clone(),
                        subnet: d.subnet.clone(),
                        dns_udp: lp.tunnel.udp,
                        dns_tcp: lp.tunnel.tcp,
                        dns_direct_udp: lp.direct.udp,
                        dns_direct_tcp: lp.direct.tcp,
                    }
                })
                .collect(),
            upstreams_v4: allowed_v4
                .iter()
                .map(|u| UpstreamSpec {
                    interface: u.interface.clone(),
                })
                .collect(),
            upstreams_v6: allowed_v6
                .iter()
                .map(|u| UpstreamSpec {
                    interface: u.interface.clone(),
                })
                .collect(),
            blocked_macs: self.cfg.blocked_macs.clone(),
            bypass_macs: active_bypass_macs,
            bypass_upstream: bypass_upstream.as_ref().map(|u| UpstreamSpec {
                interface: u.interface.clone(),
            }),
            leak_protection: effective_leak,
            dns_enabled: self.cfg.dns.enabled,
            dns_hijack_all: self.cfg.dns.hijack_all,
            clamp_mss: self.cfg.clamp_mss,
            ttl_fix: self.cfg.ttl_fix,
            ipv6_mode: self.cfg.ipv6_mode.clone(),
        };

        let (fw_res, fw_err) = match self.fw.apply(&fw_state, force_fw).await {
            Ok(res) => (res, None),
            Err(e) => (
                crate::firewall::ApplyResult {
                    effective_ipv6_mode: self.cfg.ipv6_mode.clone(),
                    warnings: Vec::new(),
                },
                Some(e),
            ),
        };

        // Selective conntrack flush AFTER new routes & firewall are installed so
        // reconnecting hotspot flows immediately land on the new egress path.
        self.maybe_flush_conntrack(effective_mode, &topo, &clients);

        let combined_err = join_errs([v4_rule_err, v6_rule_err, fw_err]);
        self.log_transition(effective_mode, &topo, &fw_res.effective_ipv6_mode);

        self.status = Status {
            enabled: self.cfg.enabled,
            routing_active: true,
            effective_mode: effective_mode.to_string(),
            effective_ipv6_mode: fw_res.effective_ipv6_mode,
            tether_offload_disabled: offload_disabled,
            upstreams: topo.upstreams,
            fallback: topo.fallback,
            downstreams: wrap_downstreams(&topo.downstreams, &dns_ports),
            interfaces: topo.interfaces,
            clients,
            warnings: fw_res.warnings,
            last_error: combined_err.clone().unwrap_or_default(),
            last_reconcile_unix: now_unix(),
            ..Default::default()
        };
        self.update_module_status();

        match combined_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn maybe_flush_conntrack(&mut self, mode: &str, topo: &Topology, clients: &[ClientInfo]) {
        if !self.cfg.flush_conntrack {
            return;
        }
        let fb_sig = topo.fallback.as_ref().map(|f| (f.interface.clone(), f.ifindex));
        let fb_changed = fb_sig != self.last_fallback_sig;
        self.last_fallback_sig = fb_sig;

        let active_egress = match mode {
            "vpn" => Some(EgressSig {
                mode: "vpn".to_string(),
                upstreams: topo
                    .upstreams
                    .iter()
                    .map(|u| (u.interface.clone(), u.ifindex, u.table))
                    .collect(),
            }),
            "fallback" => topo.fallback.as_ref().map(|f| EgressSig {
                mode: "fallback".to_string(),
                upstreams: vec![(f.interface.clone(), f.ifindex, f.table)],
            }),
            _ => {
                // Entering grace or blocked: mark interrupted so resuming VPN always flushes.
                self.egress_interrupted = true;
                None
            }
        };

        let Some(new_sig) = active_egress else {
            return;
        };

        let main_changed = self.egress_interrupted || self.last_egress_sig.as_ref() != Some(&new_sig);
        self.last_egress_sig = Some(new_sig);
        self.egress_interrupted = false;

        if !main_changed && !(fb_changed && !self.cfg.bypass_macs.is_empty()) {
            return;
        }

        let subnets: Vec<DownstreamSubnet> = topo
            .downstreams
            .iter()
            .filter_map(|d| DownstreamSubnet::parse(&d.subnet, &d.ipv4))
            .collect();
        if subnets.is_empty() {
            return;
        }

        // Preserve bypass clients' active flows if only the VPN path changed (not fallback WAN).
        let skip_ips: Vec<Ipv4Addr> = if main_changed && !fb_changed {
            clients
                .iter()
                .filter(|c| c.bypass && !c.blocked)
                .flat_map(|c| c.ipv4.iter().filter_map(|ip| ip.parse::<Ipv4Addr>().ok()))
                .collect()
        } else {
            Vec::new()
        };

        match conntrack::flush_downstream_flows(&subnets, &skip_ips) {
            Ok(stats) if stats.deleted > 0 => {
                self.logger.log(
                    "info",
                    format!(
                        "flushed {} stale hotspot conntrack entries ({} scanned)",
                        stats.deleted, stats.scanned
                    ),
                );
            }
            Ok(_) => {}
            Err(e) => {
                self.logger
                    .log("debug", format!("conntrack selective flush skipped: {e}"));
            }
        }
    }

    async fn sync_dns_upstream(
        &mut self,
        topo: &Topology,
        effective_leak: bool,
        bypass_upstream: Option<&UpstreamInfo>,
        force_refresh: bool,
    ) {
        let timeout = Duration::from_millis(self.cfg.dns.timeout_ms);

        // 1. Primary (tunnel) DNS upstream
        let selected = if !topo.upstreams.is_empty() {
            Some(&topo.upstreams[0])
        } else if !effective_leak {
            topo.fallback.as_ref()
        } else {
            None
        };
        match selected {
            Some(up) => {
                let custom = self.cfg.dns.upstream_servers.clone();
                let target = self
                    .build_dns_target(up, &custom, timeout, force_refresh, true)
                    .await;
                self.dns_mgr.set_upstream(target);
            }
            None => {
                self.dns_mgr.set_upstream(UpstreamTarget {
                    timeout,
                    ..Default::default()
                });
            }
        }

        // 2. Direct (bypass MAC) DNS upstream
        match bypass_upstream {
            Some(fb) => {
                let target = self
                    .build_dns_target(fb, &[], timeout, force_refresh, false)
                    .await;
                self.dns_mgr.set_direct_upstream(target);
            }
            None => {
                self.dns_mgr.set_direct_upstream(UpstreamTarget {
                    timeout,
                    ..Default::default()
                });
            }
        }
    }

    async fn build_dns_target(
        &mut self,
        up: &UpstreamInfo,
        custom_servers: &[String],
        timeout: Duration,
        force_refresh: bool,
        track_primary: bool,
    ) -> UpstreamTarget {
        if !custom_servers.is_empty() {
            let servers: Vec<SocketAddr> = custom_servers
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            return UpstreamTarget {
                interface: up.interface.clone(),
                net_id: up.net_id,
                servers,
                timeout,
            };
        }

        let key = DnsCacheKey {
            iface: up.interface.clone(),
            ifindex: up.ifindex,
            net_id: up.net_id,
        };
        let upstream_changed = if track_primary {
            let changed = self.last_dns_up.as_ref() != Some(&key);
            self.last_dns_up = Some(key.clone());
            changed
        } else {
            false
        };

        let discovered = if !force_refresh && self.dns_cache.contains_key(&key) {
            self.dns_cache[&key].clone()
        } else {
            let mut d = self
                .conn_info
                .dns_by_iface
                .get(&up.interface)
                .cloned()
                .unwrap_or_default();
            if d.net_id == 0 {
                d.net_id = up.net_id;
            }
            if d.servers.is_empty() && d.net_id > 0 {
                d.servers = android::discover_dns_resolver(d.net_id).await;
            }
            self.dns_cache.insert(key.clone(), d.clone());

            // One-shot delayed refresh if ConnectivityService lagged slightly behind netlink
            if upstream_changed
                && d.servers.is_empty()
                && android::is_android()
                && !self.conn_recheck_armed
            {
                self.conn_recheck_armed = true;
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    time::sleep(Duration::from_millis(1500)).await;
                    let _ = tx.try_send(ControlMsg::ConnRecheck);
                });
            }
            d
        };

        let net_id = if up.net_id > 0 {
            up.net_id
        } else {
            discovered.net_id
        };

        // Prefer IPv4 DNS servers first; include IPv6 DNS only if upstream has IPv6 routes
        let mut servers: Vec<SocketAddr> = Vec::new();
        for raw in discovered
            .servers
            .iter()
            .chain(self.cfg.dns.fallback_servers.iter())
        {
            let Ok(sa) = raw.parse::<SocketAddr>() else {
                continue;
            };
            if sa.is_ipv6() && !up.has_ipv6 {
                continue;
            }
            if !servers.contains(&sa) {
                servers.push(sa);
            }
        }

        UpstreamTarget {
            interface: up.interface.clone(),
            net_id,
            servers,
            timeout,
        }
    }

    fn log_transition(&self, mode: &str, topo: &Topology, ipv6_mode: &str) {
        let same_down = self.status.downstreams.len() == topo.downstreams.len()
            && self
                .status
                .downstreams
                .iter()
                .zip(&topo.downstreams)
                .all(|(a, b)| a.info.interface == b.interface);
        let same_up = self.status.upstreams.len() == topo.upstreams.len()
            && self
                .status
                .upstreams
                .iter()
                .zip(&topo.upstreams)
                .all(|(a, b)| a.interface == b.interface && a.table == b.table);

        if self.status.effective_mode != mode
            || self.status.effective_ipv6_mode != ipv6_mode
            || !same_down
            || !same_up
        {
            let downs: Vec<String> = topo
                .downstreams
                .iter()
                .map(|d| format!("{}({})", d.interface, d.ipv4))
                .collect();
            let ups: Vec<String> = topo
                .upstreams
                .iter()
                .map(|u| format!("{}[tbl={},net={}]", u.interface, u.table, u.net_id))
                .collect();
            let fb = topo
                .fallback
                .as_ref()
                .map(|f| format!("{}[tbl={}]", f.interface, f.table))
                .unwrap_or_else(|| "none".to_string());
            self.logger.log(
                "info",
                format!(
                    "routing reconciled: mode={mode} ipv6={ipv6_mode} down=[{}] vpn=[{}] fallback={fb}",
                    downs.join(","),
                    ups.join(",")
                ),
            );
        }
    }
}

fn compute_topo_sig(raw: &RawSnapshot) -> TopoSig {
    let mut links: Vec<(u32, String, bool)> = raw
        .links
        .iter()
        .map(|l| (l.index, l.name.clone(), l.oper_up))
        .collect();
    links.sort_unstable();

    let mut vpn_rule_tables: Vec<u32> = raw
        .rules_v4
        .iter()
        .chain(raw.rules_v6.iter())
        .filter(|r| r.has_uid_range && r.table > 0 && r.priority >= 10_000)
        .map(|r| r.table)
        .collect();
    vpn_rule_tables.sort_unstable();
    vpn_rule_tables.dedup();

    TopoSig {
        links,
        vpn_rule_tables,
    }
}

fn wrap_downstreams(
    downs: &[DownstreamInfo],
    ports: &HashMap<String, DnsPorts>,
) -> Vec<DownstreamStatus> {
    downs
        .iter()
        .map(|d| {
            let lp = ports.get(&d.interface).copied().unwrap_or_default();
            DownstreamStatus {
                info: d.clone(),
                dns_udp_port: lp.tunnel.udp,
                dns_tcp_port: lp.tunnel.tcp,
                dns_direct_udp_port: lp.direct.udp,
                dns_direct_tcp_port: lp.direct.tcp,
            }
        })
        .collect()
}

fn join_errs<const N: usize>(errs: [Option<String>; N]) -> Option<String> {
    let parts: Vec<String> = errs.into_iter().flatten().collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstate::{LinkInfo, NeighInfo, RuleInfo};

    #[test]
    fn logger_ring_and_level_filter() {
        let dir = std::env::temp_dir().join(format!("vpnhs_log_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let logger = Logger::new(dir.join("daemon.log"), "info", false);
        logger.log("debug", "hidden");
        logger.log("info", "visible1");
        logger.log("warn", "visible2");
        assert_eq!(logger.recent(10).len(), 2);

        logger.set_level("debug");
        logger.log("debug", "now visible");
        assert_eq!(logger.recent(10).len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_clients_aggregates_and_flags_blocked_and_bypass() {
        let topo = Topology {
            downstreams: vec![DownstreamInfo {
                interface: "wlan2".into(),
                ifindex: 60,
                ipv4: "10.145.54.226".into(),
                subnet: "10.145.54.0/24".into(),
                local_net_id: 0,
                reply_mark: 0,
                reason: "tether-rule".into(),
            }],
            neighbours: vec![
                NeighInfo {
                    link_index: 60,
                    link_name: "wlan2".into(),
                    ip: "10.145.54.173".parse().unwrap(),
                    mac: "9e:4e:eb:e5:47:aa".into(),
                    state: NeighbourState::Reachable,
                },
                NeighInfo {
                    link_index: 60,
                    link_name: "wlan2".into(),
                    ip: "10.145.54.174".parse().unwrap(),
                    mac: "aa:bb:cc:dd:ee:02".into(),
                    state: NeighbourState::Stale,
                },
                NeighInfo {
                    link_index: 23,
                    link_name: "rmnet_data3".into(),
                    ip: "10.1.2.1".parse().unwrap(),
                    mac: "11:22:33:44:55:66".into(),
                    state: NeighbourState::Reachable,
                },
            ],
            ..Default::default()
        };

        let clients = build_clients(
            &topo,
            &["aa:bb:cc:dd:ee:02".into()],
            &["9e:4e:eb:e5:47:aa".into()],
        );
        assert_eq!(clients.len(), 2);
        assert_eq!(clients[0].mac, "9e:4e:eb:e5:47:aa");
        assert!(!clients[0].blocked);
        assert!(clients[0].bypass);
        assert_eq!(clients[0].state, "REACHABLE");
        assert_eq!(clients[1].mac, "aa:bb:cc:dd:ee:02");
        assert!(clients[1].blocked);
        assert!(!clients[1].bypass);
        assert_eq!(clients[1].state, "STALE");
    }

    #[test]
    fn topo_sig_detects_link_and_vpn_rule_changes() {
        let mut raw = RawSnapshot {
            links: vec![LinkInfo {
                index: 10,
                name: "wlan0".into(),
                oper_up: true,
                is_loopback: false,
                is_point_to_point: false,
                mtu: 1500,
                ipv4_addrs: Vec::new(),
                ipv6_addrs: Vec::new(),
            }],
            ..Default::default()
        };
        let s1 = compute_topo_sig(&raw);
        assert_eq!(s1, compute_topo_sig(&raw));

        raw.rules_v4.push(RuleInfo {
            family: Family::V4,
            priority: 12000,
            iif_name: String::new(),
            oif_name: String::new(),
            table: 1083,
            mark: 0,
            mask: 0,
            has_mask: false,
            has_uid_range: true,
            uid_start: 10000,
            uid_end: 19999,
            invert: false,
            action: PolicyAction::ToTable,
        });
        let s2 = compute_topo_sig(&raw);
        assert_ne!(s1, s2);
    }
}

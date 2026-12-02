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

use crate::android::{self, ConnectivityInfo, DiscoveredDns, RulePriorities, ALL_MANAGED_PRIORITIES};
use crate::config::{self, Config, IPV6_MODE_NAT66};
use crate::dnsproxy::{DnsProxyManager, DnsStats, DownstreamBinding, ListenerPorts, UpstreamTarget};
use crate::firewall::{DesiredState, DownstreamSpec, FirewallManager, UpstreamSpec};
use crate::netstate::{
    self, DesiredRule, DownstreamInfo, EventMonitor, Family, InterfaceSummary, NetlinkClient,
    PolicyAction, Topology, UpstreamInfo,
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
}

#[derive(Clone, Debug, Serialize)]
pub struct DownstreamStatus {
    #[serde(flatten)]
    pub info: DownstreamInfo,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub dns_udp_port: u16,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub dns_tcp_port: u16,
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

pub fn build_clients(topo: &Topology, blocked_macs: &[String]) -> Vec<ClientInfo> {
    let down_set: HashSet<&str> = topo
        .downstreams
        .iter()
        .map(|d| d.interface.as_str())
        .collect();
    let blocked_set: HashSet<String> = blocked_macs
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
    SetConfig { config: Config },
    Toggle,
    Enable,
    Disable,
    Reload,
    Clean,
    Block { mac: String },
    Unblock { mac: String },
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
    Reconcile { force_refresh: bool },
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
            "vpnhotspotd {} (Rust) starting (pid={}, sdk={}, rule_prio={}/{}/{})",
            VERSION,
            std::process::id(),
            sdk,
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
                            force_refresh: false,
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
                                    force_refresh: true,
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
                        force_refresh: false,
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
        conn_info: ConnectivityInfo::default(),
        conn_fetched_at: None,
        dns_cache: HashMap::new(),
        last_dns_up: None,
        logger: logger.clone(),
        nl,
        fw,
        dns_mgr,
        tx: tx.clone(),
    };

    // Initial reconcile immediately
    if let Err(e) = state.reconcile_once(true).await {
        logger.log("warn", format!("initial reconcile warning: {e}"));
    }

    // Single-owner debounced event loop
    let debounce_delay = Duration::from_millis(200);
    let mut pending_reconcile = false;
    let mut pending_force = false;
    let debounce_sleep = time::sleep(Duration::from_secs(86400));
    tokio::pin!(debounce_sleep);

    loop {
        tokio::select! {
            _ = &mut debounce_sleep, if pending_reconcile => {
                let force = pending_force;
                pending_reconcile = false;
                pending_force = false;
                if let Err(e) = state.reconcile_once(force).await {
                    logger.log("warn", format!("reconcile error: {e}"));
                }
            }

            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                match msg {
                    ControlMsg::Reconcile { force_refresh } => {
                        pending_force |= force_refresh;
                        if !pending_reconcile {
                            pending_reconcile = true;
                            debounce_sleep.as_mut().reset(time::Instant::now() + debounce_delay);
                        }
                    }
                    ControlMsg::BootCompleted => {
                        state.apply_tether_offload().await;
                        if let Err(e) = state.reconcile_once(true).await {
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
    conn_info: ConnectivityInfo,
    conn_fetched_at: Option<Instant>,
    dns_cache: HashMap<DnsCacheKey, DiscoveredDns>,
    last_dns_up: Option<DnsCacheKey>,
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
                    let _ = self.reconcile_once(true).await;
                }
                let st = self.live_status().await;
                IpcResponse::ok_json(&st)
            }
            IpcRequest::GetConfig => IpcResponse::ok_json(&self.cfg),
            IpcRequest::SetConfig { mut config } => {
                if let Err(e) = config.normalize_and_validate() {
                    return IpcResponse::err(e);
                }
                if let Err(e) = self.apply_new_config(config, true).await {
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
                    let _ = self.reconcile_once(true).await;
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
        self.dns_cache.clear();
        self.conn_fetched_at = None;
        self.apply_tether_offload().await;
        let _ = self.reconcile_once(true).await;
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
            st.clients = build_clients(&topo, &self.cfg.blocked_macs);
        }
        st
    }

    async fn apply_tether_offload(&self) {
        if !android::is_android() || !self.cfg.disable_tether_offload {
            return;
        }
        if android::get_tether_offload_disabled().await.unwrap_or(false) {
            return;
        }
        match android::set_tether_offload_disabled(true).await {
            Ok(()) => self.logger.log(
                "info",
                "disabled Android tethering hardware offload (tether_offload_disabled=1)",
            ),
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

    async fn reconcile_once(&mut self, force_refresh: bool) -> Result<(), String> {
        let raw = match self.nl.read_raw_snapshot().await {
            Ok(s) => s,
            Err(e) => {
                self.status.enabled = self.cfg.enabled;
                self.status.last_error = format!("read netlink snapshot: {e}");
                self.status.last_reconcile_unix = now_unix();
                return Err(e);
            }
        };

        // Refresh dumpsys connectivity snapshot when forced, stale (>5s), or a VPN-like link exists
        let should_query_conn = android::is_android()
            && (force_refresh
                || self
                    .conn_fetched_at
                    .is_none_or(|t| t.elapsed() > Duration::from_secs(5)));
        if should_query_conn {
            self.conn_info = android::query_connectivity().await;
            self.conn_fetched_at = Some(Instant::now());
        }

        let topo = netstate::classify(&raw, &self.cfg, self.prio, &self.conn_info.vpn_interfaces);
        let clients = build_clients(&topo, &self.cfg.blocked_macs);

        let offload_disabled = if android::is_android() {
            android::get_tether_offload_disabled().await.ok()
        } else {
            None
        };

        // Disabled or no active hotspot downstreams: withdraw cleanly once
        if !self.cfg.enabled || topo.downstreams.is_empty() {
            self.dns_mgr.stop_all();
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
            return match combined_err {
                Some(e) => Err(e),
                None => Ok(()),
            };
        }

        // Allowed IPv4 upstreams
        let mut allowed_v4 = topo.upstreams.clone();
        if !self.cfg.leak_protection {
            if let Some(fb) = &topo.fallback {
                allowed_v4.push(fb.clone());
            }
        }

        let effective_mode = if !topo.upstreams.is_empty() {
            "vpn"
        } else if !self.cfg.leak_protection && topo.fallback.is_some() {
            "fallback"
        } else {
            "blocked"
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
            for u in &topo.upstreams {
                desired_rules.push(DesiredRule {
                    family: Family::V4,
                    priority: self.prio.primary,
                    iif_name: down.interface.clone(),
                    table: u.table,
                    action: PolicyAction::ToTable,
                });
            }
            if !self.cfg.leak_protection {
                if let Some(fb) = &topo.fallback {
                    desired_rules.push(DesiredRule {
                        family: Family::V4,
                        priority: self.prio.fallback,
                        iif_name: down.interface.clone(),
                        table: fb.table,
                        action: PolicyAction::ToTable,
                    });
                }
            }
            if self.cfg.leak_protection {
                desired_rules.push(DesiredRule {
                    family: Family::V4,
                    priority: self.prio.disable_system,
                    iif_name: down.interface.clone(),
                    table: 0,
                    action: PolicyAction::Unreachable,
                });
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
                    desired_rules.push(DesiredRule {
                        family: Family::V6,
                        priority: p,
                        iif_name: down.interface.clone(),
                        table: u.table,
                        action: PolicyAction::ToTable,
                    });
                }
                if self.cfg.leak_protection {
                    desired_rules.push(DesiredRule {
                        family: Family::V6,
                        priority: self.prio.disable_system,
                        iif_name: down.interface.clone(),
                        table: 0,
                        action: PolicyAction::Unreachable,
                    });
                }
            }
        }

        // Sync DNS proxy upstream + downstream listeners
        let dns_ports = if self.cfg.dns.enabled {
            self.sync_dns_upstream(&topo, force_refresh).await;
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
            self.dns_mgr.sync_downstreams(&bindings)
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
                        dns_udp: lp.udp,
                        dns_tcp: lp.tcp,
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
            leak_protection: self.cfg.leak_protection,
            dns_enabled: self.cfg.dns.enabled,
            dns_hijack_all: self.cfg.dns.hijack_all,
            clamp_mss: self.cfg.clamp_mss,
            ipv6_mode: self.cfg.ipv6_mode.clone(),
        };

        let (fw_res, fw_err) = match self.fw.apply(&fw_state).await {
            Ok(res) => (res, None),
            Err(e) => (
                crate::firewall::ApplyResult {
                    effective_ipv6_mode: self.cfg.ipv6_mode.clone(),
                    warnings: Vec::new(),
                },
                Some(e),
            ),
        };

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

        match combined_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    async fn sync_dns_upstream(&mut self, topo: &Topology, force_refresh: bool) {
        let selected = if !topo.upstreams.is_empty() {
            Some(&topo.upstreams[0])
        } else if !self.cfg.leak_protection {
            topo.fallback.as_ref()
        } else {
            None
        };

        let timeout = Duration::from_millis(self.cfg.dns.timeout_ms);
        let Some(up) = selected else {
            self.dns_mgr.set_upstream(UpstreamTarget {
                timeout,
                ..Default::default()
            });
            return;
        };

        if !self.cfg.dns.upstream_servers.is_empty() {
            let servers: Vec<SocketAddr> = self
                .cfg
                .dns
                .upstream_servers
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            self.dns_mgr.set_upstream(UpstreamTarget {
                interface: up.interface.clone(),
                net_id: up.net_id,
                servers,
                timeout,
            });
            return;
        }

        let key = DnsCacheKey {
            iface: up.interface.clone(),
            ifindex: up.ifindex,
            net_id: up.net_id,
        };
        let upstream_changed = self.last_dns_up.as_ref() != Some(&key);
        self.last_dns_up = Some(key.clone());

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
            if upstream_changed && d.servers.is_empty() && android::is_android() {
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    time::sleep(Duration::from_millis(1500)).await;
                    let _ = tx
                        .try_send(ControlMsg::Reconcile {
                            force_refresh: true,
                        });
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

        self.dns_mgr.set_upstream(UpstreamTarget {
            interface: up.interface.clone(),
            net_id,
            servers,
            timeout,
        });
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

fn wrap_downstreams(
    downs: &[DownstreamInfo],
    ports: &HashMap<String, ListenerPorts>,
) -> Vec<DownstreamStatus> {
    downs
        .iter()
        .map(|d| {
            let lp = ports.get(&d.interface).copied().unwrap_or_default();
            DownstreamStatus {
                info: d.clone(),
                dns_udp_port: lp.udp,
                dns_tcp_port: lp.tcp,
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
    use crate::netstate::NeighInfo;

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
    fn build_clients_aggregates_and_flags_blocked() {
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

        let clients = build_clients(&topo, &["aa:bb:cc:dd:ee:02".into()]);
        assert_eq!(clients.len(), 2);
        assert_eq!(clients[0].mac, "9e:4e:eb:e5:47:aa");
        assert!(!clients[0].blocked);
        assert_eq!(clients[0].state, "REACHABLE");
        assert_eq!(clients[1].mac, "aa:bb:cc:dd:ee:02");
        assert!(clients[1].blocked);
        assert_eq!(clients[1].state, "STALE");
    }
}

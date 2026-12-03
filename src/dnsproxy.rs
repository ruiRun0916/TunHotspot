use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time;

use crate::android;
use crate::config::DEFAULT_FAKE_IP_TTL;

pub const RCODE_SERVFAIL: u8 = 2;
const MAX_DNS_PACKET: usize = 65_535;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    Tunnel,
    Direct,
}

impl Route {
    fn label(self) -> &'static str {
        match self {
            Route::Tunnel => "tunnel",
            Route::Direct => "direct",
        }
    }
}

#[derive(Clone, Debug)]
pub struct UpstreamTarget {
    pub interface: String,
    pub net_id: u32,
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
}

impl Default for UpstreamTarget {
    fn default() -> Self {
        Self {
            interface: String::new(),
            net_id: 0,
            servers: Vec::new(),
            timeout: Duration::from_secs(3),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownstreamBinding {
    pub interface: String,
    pub ipv4: Ipv4Addr,
    pub reply_mark: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListenerPorts {
    pub udp: u16,
    pub tcp: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsPorts {
    pub tunnel: ListenerPorts,
    pub direct: ListenerPorts,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DnsStats {
    pub total_queries: u64,
    pub failed_queries: u64,
    pub consecutive_failures: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub last_success_unix: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_interface: String,
    pub servers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub direct_interface: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub direct_servers: Vec<String>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

struct SharedState {
    upstream: RwLock<UpstreamTarget>,
    direct: RwLock<UpstreamTarget>,
    fake_ip_ttl: AtomicU32,
    total_q: AtomicU64,
    failed_q: AtomicU64,
    consecutive_fail: AtomicU64,
    last_ok_unix: AtomicU64,
    log: Arc<dyn Fn(&str, String) + Send + Sync>,
}

struct DownstreamListener {
    binding: DownstreamBinding,
    ports: ListenerPorts,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl DownstreamListener {
    fn stop(self) {
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

pub struct DnsProxyManager {
    shared: Arc<SharedState>,
    listeners: HashMap<(String, Route), DownstreamListener>,
}

impl DnsProxyManager {
    pub fn new(log: Arc<dyn Fn(&str, String) + Send + Sync>) -> Self {
        Self {
            shared: Arc::new(SharedState {
                upstream: RwLock::new(UpstreamTarget::default()),
                direct: RwLock::new(UpstreamTarget::default()),
                fake_ip_ttl: AtomicU32::new(DEFAULT_FAKE_IP_TTL),
                total_q: AtomicU64::new(0),
                failed_q: AtomicU64::new(0),
                consecutive_fail: AtomicU64::new(0),
                last_ok_unix: AtomicU64::new(0),
                log,
            }),
            listeners: HashMap::new(),
        }
    }

    pub fn set_fake_ip_ttl(&self, ttl: u32) {
        self.shared.fake_ip_ttl.store(ttl, Ordering::Relaxed);
    }

    pub fn set_upstream(&self, mut target: UpstreamTarget) {
        if target.timeout.is_zero() {
            target.timeout = Duration::from_secs(3);
        }
        if let Ok(mut guard) = self.shared.upstream.write() {
            let changed = guard.interface != target.interface
                || guard.net_id != target.net_id
                || guard.servers != target.servers;
            *guard = target;
            if changed {
                self.shared.consecutive_fail.store(0, Ordering::Relaxed);
            }
        }
    }

    pub fn set_direct_upstream(&self, mut target: UpstreamTarget) {
        if target.timeout.is_zero() {
            target.timeout = Duration::from_secs(3);
        }
        if let Ok(mut guard) = self.shared.direct.write() {
            *guard = target;
        }
    }

    pub fn stats(&self) -> DnsStats {
        let up = self
            .shared
            .upstream
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let dir = self
            .shared
            .direct
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        DnsStats {
            total_queries: self.shared.total_q.load(Ordering::Relaxed),
            failed_queries: self.shared.failed_q.load(Ordering::Relaxed),
            consecutive_failures: self.shared.consecutive_fail.load(Ordering::Relaxed),
            last_success_unix: self.shared.last_ok_unix.load(Ordering::Relaxed),
            upstream_interface: up.interface,
            servers: up.servers.into_iter().map(|s| s.to_string()).collect(),
            direct_interface: dir.interface,
            direct_servers: dir.servers.into_iter().map(|s| s.to_string()).collect(),
        }
    }

    pub fn sync_downstreams(
        &mut self,
        bindings: &[DownstreamBinding],
        with_direct: bool,
    ) -> HashMap<String, DnsPorts> {
        let mut want: HashMap<(&str, Route), &DownstreamBinding> = HashMap::new();
        for b in bindings {
            want.insert((b.interface.as_str(), Route::Tunnel), b);
            if with_direct {
                want.insert((b.interface.as_str(), Route::Direct), b);
            }
        }

        let to_remove: Vec<(String, Route)> = self
            .listeners
            .iter()
            .filter(|((iface, route), ln)| {
                want.get(&(iface.as_str(), *route))
                    .is_none_or(|b| ln.binding != **b)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in to_remove {
            if let Some(ln) = self.listeners.remove(&key) {
                ln.stop();
            }
        }

        let routes: &[Route] = if with_direct {
            &[Route::Tunnel, Route::Direct]
        } else {
            &[Route::Tunnel]
        };

        let mut ports: HashMap<String, DnsPorts> = HashMap::with_capacity(bindings.len());
        for b in bindings {
            let entry = ports.entry(b.interface.clone()).or_default();
            for &route in routes {
                let key = (b.interface.clone(), route);
                let lp = if let Some(existing) = self.listeners.get(&key) {
                    existing.ports
                } else {
                    match start_listener(b.clone(), route, self.shared.clone()) {
                        Ok(ln) => {
                            let p = ln.ports;
                            (self.shared.log)(
                                "info",
                                format!(
                                    "dns proxy listening on {} ({}) [{}] udp=:{} tcp=:{} mark=0x{:x}",
                                    b.interface,
                                    b.ipv4,
                                    route.label(),
                                    p.udp,
                                    p.tcp,
                                    b.reply_mark
                                ),
                            );
                            self.listeners.insert(key, ln);
                            p
                        }
                        Err(e) => {
                            (self.shared.log)(
                                "warn",
                                format!(
                                    "dns listener [{}] start failed for {} ({}): {e}",
                                    route.label(),
                                    b.interface,
                                    b.ipv4
                                ),
                            );
                            ListenerPorts::default()
                        }
                    }
                };
                match route {
                    Route::Tunnel => entry.tunnel = lp,
                    Route::Direct => entry.direct = lp,
                }
            }
        }
        ports
    }

    pub fn stop_all(&mut self) {
        for (_, ln) in self.listeners.drain() {
            ln.stop();
        }
    }
}

impl Drop for DnsProxyManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn start_listener(
    binding: DownstreamBinding,
    route: Route,
    shared: Arc<SharedState>,
) -> io::Result<DownstreamListener> {
    let bind_addr = SocketAddr::new(IpAddr::V4(binding.ipv4), 0);

    // UDP listener
    let udp_sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if binding.reply_mark != 0 {
        if let Err(e) = udp_sock.set_mark(binding.reply_mark) {
            if e.raw_os_error() != Some(libc::EPERM) {
                return Err(e);
            }
        }
    }
    udp_sock.bind(&bind_addr.into())?;
    udp_sock.set_nonblocking(true)?;
    let udp_std: std::net::UdpSocket = udp_sock.into();
    let udp_port = udp_std.local_addr()?.port();
    let udp = Arc::new(UdpSocket::from_std(udp_std)?);

    // TCP listener
    let tcp_sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    tcp_sock.set_reuse_address(true)?;
    if binding.reply_mark != 0 {
        if let Err(e) = tcp_sock.set_mark(binding.reply_mark) {
            if e.raw_os_error() != Some(libc::EPERM) {
                return Err(e);
            }
        }
    }
    tcp_sock.bind(&bind_addr.into())?;
    tcp_sock.listen(64)?;
    tcp_sock.set_nonblocking(true)?;
    let tcp_std: std::net::TcpListener = tcp_sock.into();
    let tcp_port = tcp_std.local_addr()?.port();
    let tcp = TcpListener::from_std(tcp_std)?;

    let udp_shared = shared.clone();
    let udp_iface = binding.interface.clone();
    let udp_task = tokio::spawn(async move {
        serve_udp(udp, udp_iface, route, udp_shared).await;
    });

    let tcp_iface = binding.interface.clone();
    let tcp_task = tokio::spawn(async move {
        serve_tcp(tcp, tcp_iface, route, shared).await;
    });

    Ok(DownstreamListener {
        binding,
        ports: ListenerPorts {
            udp: udp_port,
            tcp: tcp_port,
        },
        udp_task,
        tcp_task,
    })
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    iface: String,
    route: Route,
    shared: Arc<SharedState>,
) {
    let sem = Arc::new(Semaphore::new(256));
    let mut buf = vec![0u8; MAX_DNS_PACKET];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, src)) => {
                let query = buf[..n].to_vec();
                match sem.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let sock = socket.clone();
                        let st = shared.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(resp) = resolve_query(&st, route, &query, false).await {
                                if let Err(e) = sock.send_to(&resp, src).await {
                                    (st.log)("debug", format!("dns udp reply to {src}: {e}"));
                                }
                            }
                        });
                    }
                    Err(_) => {
                        if let Some(resp) = build_error_response(&query, RCODE_SERVFAIL) {
                            let _ = socket.send_to(&resp, src).await;
                        }
                    }
                }
            }
            Err(e) => {
                (shared.log)("debug", format!("dns udp recv {iface}: {e}"));
                time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    iface: String,
    route: Route,
    shared: Arc<SharedState>,
) {
    let sem = Arc::new(Semaphore::new(128));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if let Ok(permit) = sem.clone().try_acquire_owned() {
                    let st = shared.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_tcp_conn(stream, route, st).await;
                    });
                }
            }
            Err(e) => {
                (shared.log)("debug", format!("dns tcp accept {iface}: {e}"));
                time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_tcp_conn(mut stream: TcpStream, route: Route, shared: Arc<SharedState>) {
    let mut len_buf = [0u8; 2];
    loop {
        match time::timeout(Duration::from_secs(15), stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen == 0 || qlen > MAX_DNS_PACKET {
            return;
        }
        let mut query = vec![0u8; qlen];
        match time::timeout(Duration::from_secs(5), stream.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(resp) = resolve_query(&shared, route, &query, true).await else {
            return;
        };
        if resp.is_empty() || resp.len() > MAX_DNS_PACKET {
            return;
        }
        let out_len = (resp.len() as u16).to_be_bytes();
        let write_fut = async {
            stream.write_all(&out_len).await?;
            stream.write_all(&resp).await?;
            stream.flush().await
        };
        if time::timeout(Duration::from_secs(5), write_fut).await.is_err() {
            return;
        }
    }
}

async fn resolve_query(
    shared: &SharedState,
    route: Route,
    query: &[u8],
    use_tcp: bool,
) -> Option<Vec<u8>> {
    shared.total_q.fetch_add(1, Ordering::Relaxed);
    let target = match route {
        Route::Tunnel => shared.upstream.read().map(|g| g.clone()).unwrap_or_default(),
        Route::Direct => shared.direct.read().map(|g| g.clone()).unwrap_or_default(),
    };
    if target.servers.is_empty() {
        shared.failed_q.fetch_add(1, Ordering::Relaxed);
        return build_error_response(query, RCODE_SERVFAIL);
    }

    let mut last_err = None;
    for &server in &target.servers {
        match exchange_upstream(&target, server, query, use_tcp).await {
            Ok(mut resp) if resp.len() >= 12 => {
                if route == Route::Tunnel {
                    shared.consecutive_fail.store(0, Ordering::Relaxed);
                    shared.last_ok_unix.store(now_unix(), Ordering::Relaxed);
                    let max_ttl = shared.fake_ip_ttl.load(Ordering::Relaxed);
                    if max_ttl > 0 {
                        clamp_fake_ip_ttl(&mut resp, max_ttl);
                    }
                }
                return Some(resp);
            }
            Ok(_) => last_err = Some(io::Error::new(io::ErrorKind::InvalidData, "short DNS reply")),
            Err(e) => last_err = Some(e),
        }
    }

    shared.failed_q.fetch_add(1, Ordering::Relaxed);
    if route == Route::Tunnel && !target.interface.is_empty() {
        shared.consecutive_fail.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(err) = last_err {
        (shared.log)(
            "debug",
            format!(
                "dns upstream [{}] failed (q={} iface={}): {err}",
                route.label(),
                extract_question_name(query),
                target.interface
            ),
        );
    }
    build_error_response(query, RCODE_SERVFAIL)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn exchange_upstream(
    target: &UpstreamTarget,
    server: SocketAddr,
    query: &[u8],
    use_tcp: bool,
) -> io::Result<Vec<u8>> {
    let domain = match server {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let timeout = target.timeout;

    if use_tcp {
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        apply_upstream_sockopts(&sock, target)?;
        sock.set_nonblocking(true)?;
        // Non-blocking connect via tokio TcpSocket
        let tokio_sock = match server {
            SocketAddr::V4(_) => tokio::net::TcpSocket::from_std_stream(sock.into()),
            SocketAddr::V6(_) => tokio::net::TcpSocket::from_std_stream(sock.into()),
        };
        let mut stream = time::timeout(timeout, tokio_sock.connect(server))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp dns connect timeout"))??;
        let qlen = (query.len() as u16).to_be_bytes();
        time::timeout(timeout, async {
            stream.write_all(&qlen).await?;
            stream.write_all(query).await?;
            let mut rlen_buf = [0u8; 2];
            stream.read_exact(&mut rlen_buf).await?;
            let rlen = u16::from_be_bytes(rlen_buf) as usize;
            if rlen < 12 || rlen > MAX_DNS_PACKET {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid tcp dns response length {rlen}"),
                ));
            }
            let mut resp = vec![0u8; rlen];
            stream.read_exact(&mut resp).await?;
            Ok(resp)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp dns io timeout"))?
    } else {
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        apply_upstream_sockopts(&sock, target)?;
        let bind_any = match server {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        sock.bind(&bind_any.into())?;
        sock.set_nonblocking(true)?;
        let udp = UdpSocket::from_std(sock.into())?;
        udp.connect(server).await?;
        time::timeout(timeout, async {
            udp.send(query).await?;
            let mut buf = vec![0u8; 4096];
            let n = udp.recv(&mut buf).await?;
            buf.truncate(n);
            Ok(buf)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "udp dns io timeout"))?
    }
}

fn apply_upstream_sockopts(sock: &Socket, target: &UpstreamTarget) -> io::Result<()> {
    if target.net_id > 0 {
        sock.set_mark(android::explicit_net_mark(target.net_id))?;
    }
    if !target.interface.is_empty() {
        sock.bind_device(Some(target.interface.as_bytes()))?;
    }
    Ok(())
}

// =========================================================================
// Minimal RFC 1035 DNS wire helpers
// =========================================================================

/// If the DNS response contains any Fake-IP answer (`198.18.0.0/15` for A, or
/// `fc00::/18` for AAAA), clamps the TTL of all answer RRs to at most `max_ttl`.
/// Returns `true` if at least one TTL was modified.
pub fn clamp_fake_ip_ttl(resp: &mut [u8], max_ttl: u32) -> bool {
    if max_ttl == 0 || resp.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return false;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_name(resp, off) else {
            return false;
        };
        if next + 4 > resp.len() {
            return false;
        }
        off = next + 4;
    }

    let mut ttl_offsets = Vec::with_capacity(ancount as usize);
    let mut has_fake_ip = false;

    for _ in 0..ancount {
        let Some(name_end) = skip_name(resp, off) else {
            return false;
        };
        if name_end + 10 > resp.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([resp[name_end], resp[name_end + 1]]);
        let rclass = u16::from_be_bytes([resp[name_end + 2], resp[name_end + 3]]);
        let ttl_off = name_end + 4;
        let rdlen = u16::from_be_bytes([resp[name_end + 8], resp[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            return false;
        }

        ttl_offsets.push(ttl_off);
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(
                    resp[rdata_start],
                    resp[rdata_start + 1],
                    resp[rdata_start + 2],
                    resp[rdata_start + 3],
                );
                if is_fake_ip_v4(ip) {
                    has_fake_ip = true;
                }
            } else if rtype == 28 && rdlen == 16 {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&resp[rdata_start..rdata_end]);
                if is_fake_ip_v6(Ipv6Addr::from(bytes)) {
                    has_fake_ip = true;
                }
            }
        }
        off = rdata_end;
    }

    if !has_fake_ip {
        return false;
    }

    let mut changed = false;
    for ttl_off in ttl_offsets {
        let ttl = u32::from_be_bytes([
            resp[ttl_off],
            resp[ttl_off + 1],
            resp[ttl_off + 2],
            resp[ttl_off + 3],
        ]);
        if ttl > max_ttl {
            resp[ttl_off..ttl_off + 4].copy_from_slice(&max_ttl.to_be_bytes());
            changed = true;
        }
    }
    changed
}

#[inline]
fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // RFC 2544 / Clash / sing-box Fake-IPv4 range: 198.18.0.0/15
    o[0] == 198 && (o[1] & 0xfe) == 18
}

#[inline]
fn is_fake_ip_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    // Clash / sing-box default Fake-IPv6 range: fc00::/18
    b[0] == 0xfc && b[1] == 0x00 && (b[2] & 0xc0) == 0x00
}

pub fn build_error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }

    let mut qdcount = u16::from_be_bytes([query[4], query[5]]);
    let mut offset = 12usize;
    for _ in 0..qdcount {
        match skip_name(query, offset) {
            Some(next) if next + 4 <= query.len() => offset = next + 4,
            _ => {
                qdcount = 0;
                offset = 12;
                break;
            }
        }
    }

    let mut resp = query[..offset].to_vec();
    let resp_flags = 0x8000u16 | (flags & 0x7900) | 0x0080 | u16::from(rcode & 0x0F);
    resp[2..4].copy_from_slice(&resp_flags.to_be_bytes());
    resp[4..6].copy_from_slice(&qdcount.to_be_bytes());
    resp[6..8].copy_from_slice(&0u16.to_be_bytes());
    resp[8..10].copy_from_slice(&0u16.to_be_bytes());
    resp[10..12].copy_from_slice(&0u16.to_be_bytes());
    Some(resp)
}

pub fn extract_question_name(msg: &[u8]) -> String {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return String::new();
    }
    let mut labels = Vec::new();
    let mut off = 12usize;
    let mut jumps = 0u8;
    while off < msg.len() && jumps < 16 {
        let len = msg[off] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            if off + 1 >= msg.len() {
                break;
            }
            let ptr = (u16::from_be_bytes([msg[off], msg[off + 1]]) & 0x3FFF) as usize;
            if ptr >= msg.len() {
                break;
            }
            off = ptr;
            jumps += 1;
            continue;
        }
        if len & 0xC0 != 0 || off + 1 + len > msg.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&msg[off + 1..off + 1 + len]).into_owned());
        off += 1 + len;
    }
    labels.join(".")
}

fn skip_name(msg: &[u8], mut offset: usize) -> Option<usize> {
    while offset < msg.len() {
        let len = msg[offset] as usize;
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xC0 == 0xC0 {
            return (offset + 2 <= msg.len()).then_some(offset + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        offset += 1 + len;
        if offset > msg.len() {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_query(txid: u16, domain: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 12];
        buf[0..2].copy_from_slice(&txid.to_be_bytes());
        buf[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        buf[4..6].copy_from_slice(&1u16.to_be_bytes());
        for label in domain.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf
    }

    fn build_answer_response(q: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        r[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        r.extend_from_slice(&[0xC0, 0x0C]); // compression pointer to question name
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes()); // IN
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    #[test]
    fn wire_helpers_work() {
        let q = build_test_query(0x1234, "example.com");
        assert_eq!(extract_question_name(&q), "example.com");

        let resp = build_error_response(&q, RCODE_SERVFAIL).expect("servfail");
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_ne!(flags & 0x8000, 0);
        assert_eq!(flags & 0x000F, u16::from(RCODE_SERVFAIL));
    }

    #[test]
    fn fake_ip_ttl_clamped_for_v4_and_v6_only() {
        let q = build_test_query(0x2222, "google.com");

        // Fake-IPv4 (198.18.0.42) with TTL 600 -> clamped to 10
        let mut fake4 = build_answer_response(&q, 1, 600, &[198, 18, 0, 42]);
        assert!(clamp_fake_ip_ttl(&mut fake4, 10));
        let ttl_off = fake4.len() - 4 - 2 - 4;
        assert_eq!(
            u32::from_be_bytes(fake4[ttl_off..ttl_off + 4].try_into().unwrap()),
            10
        );
        // Already <= max_ttl -> no change
        assert!(!clamp_fake_ip_ttl(&mut fake4, 10));

        // Upper half of 198.18.0.0/15 (198.19.255.1) -> clamped
        let mut fake4b = build_answer_response(&q, 1, 300, &[198, 19, 255, 1]);
        assert!(clamp_fake_ip_ttl(&mut fake4b, 5));

        // Normal public IP (142.250.190.46) -> untouched
        let mut real4 = build_answer_response(&q, 1, 300, &[142, 250, 190, 46]);
        assert!(!clamp_fake_ip_ttl(&mut real4, 10));
        let ttl_off = real4.len() - 4 - 2 - 4;
        assert_eq!(
            u32::from_be_bytes(real4[ttl_off..ttl_off + 4].try_into().unwrap()),
            300
        );

        // Fake-IPv6 (fc00::1234 in fc00::/18) -> clamped
        let fake6_addr: Ipv6Addr = "fc00::1234".parse().unwrap();
        let mut fake6 = build_answer_response(&q, 28, 120, &fake6_addr.octets());
        assert!(clamp_fake_ip_ttl(&mut fake6, 10));

        // Non-Fake-IPv6 (2606:4700:4700::1111 and fc00:4000::1 outside /18) -> untouched
        let real6_addr: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut real6 = build_answer_response(&q, 28, 120, &real6_addr.octets());
        assert!(!clamp_fake_ip_ttl(&mut real6, 10));
        let outside6: Ipv6Addr = "fc00:4000::1".parse().unwrap();
        let mut out6 = build_answer_response(&q, 28, 120, &outside6.octets());
        assert!(!clamp_fake_ip_ttl(&mut out6, 10));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_forwards_udp_tcp_direct_and_servfail() {
        // Start mock upstream UDP + TCP DNS server (returns Fake-IP with TTL 300)
        let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = mock_udp.local_addr().unwrap();
        let mock_tcp = TcpListener::bind(addr).await.unwrap();

        // Separate mock direct upstream (returns real IP 1.2.3.4 with TTL 300)
        let direct_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_udp.local_addr().unwrap();

        let make_tunnel_reply = |q: &[u8]| build_answer_response(q, 1, 300, &[198, 18, 0, 7]);
        let make_direct_reply = |q: &[u8]| build_answer_response(q, 1, 300, &[1, 2, 3, 4]);

        let u_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, src)) = mock_udp.recv_from(&mut buf).await {
                let r = make_tunnel_reply(&buf[..n]);
                let _ = mock_udp.send_to(&r, src).await;
            }
        });
        let d_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, src)) = direct_udp.recv_from(&mut buf).await {
                let r = make_direct_reply(&buf[..n]);
                let _ = direct_udp.send_to(&r, src).await;
            }
        });
        let t_task = tokio::spawn(async move {
            while let Ok((mut c, _)) = mock_tcp.accept().await {
                tokio::spawn(async move {
                    let mut lb = [0u8; 2];
                    if c.read_exact(&mut lb).await.is_err() {
                        return;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                    if c.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    let r = make_tunnel_reply(&q);
                    let _ = c.write_all(&(r.len() as u16).to_be_bytes()).await;
                    let _ = c.write_all(&r).await;
                });
            }
        });

        let mut mgr = DnsProxyManager::new(Arc::new(|_, _| {}));
        mgr.set_fake_ip_ttl(10);
        mgr.set_upstream(UpstreamTarget {
            interface: String::new(),
            net_id: 0,
            servers: vec![addr],
            timeout: Duration::from_secs(2),
        });
        mgr.set_direct_upstream(UpstreamTarget {
            interface: String::new(),
            net_id: 0,
            servers: vec![direct_addr],
            timeout: Duration::from_secs(2),
        });
        let ports = mgr.sync_downstreams(
            &[DownstreamBinding {
                interface: "lo".into(),
                ipv4: Ipv4Addr::LOCALHOST,
                reply_mark: 0,
            }],
            true,
        );
        let lp = ports["lo"];
        assert!(lp.tunnel.udp > 0 && lp.tunnel.tcp > 0);
        assert!(lp.direct.udp > 0 && lp.direct.tcp > 0);
        assert_ne!(lp.tunnel.udp, lp.direct.udp);

        let q = build_test_query(0xABCD, "test.vpnhotspot.local");

        // Tunnel UDP check + Fake-IP TTL clamp verification
        let client_u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_u
            .send_to(
                &q,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lp.tunnel.udp),
            )
            .await
            .unwrap();
        let mut rbuf = [0u8; 4096];
        let (rn, _) = client_u.recv_from(&mut rbuf).await.unwrap();
        assert!(rn >= 12);
        assert_eq!(u16::from_be_bytes([rbuf[0], rbuf[1]]), 0xABCD);
        assert_eq!(&rbuf[rn - 4..rn], &[198, 18, 0, 7]);
        assert_eq!(
            u32::from_be_bytes(rbuf[rn - 10..rn - 6].try_into().unwrap()),
            10
        );

        // Direct UDP check (no Fake-IP clamp, goes to direct upstream)
        client_u
            .send_to(
                &q,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lp.direct.udp),
            )
            .await
            .unwrap();
        let (rn_dir, _) = client_u.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[rn_dir - 4..rn_dir], &[1, 2, 3, 4]);
        assert_eq!(
            u32::from_be_bytes(rbuf[rn_dir - 10..rn_dir - 6].try_into().unwrap()),
            300
        );

        // Tunnel TCP check
        let mut client_t = TcpStream::connect(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            lp.tunnel.tcp,
        ))
        .await
        .unwrap();
        client_t
            .write_all(&(q.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client_t.write_all(&q).await.unwrap();
        let mut lb = [0u8; 2];
        client_t.read_exact(&mut lb).await.unwrap();
        let mut tr = vec![0u8; u16::from_be_bytes(lb) as usize];
        client_t.read_exact(&mut tr).await.unwrap();
        assert_eq!(u16::from_be_bytes([tr[0], tr[1]]), 0xABCD);
        assert_eq!(u16::from_be_bytes([tr[2], tr[3]]), 0x8180);

        let st = mgr.stats();
        assert_eq!(st.consecutive_failures, 0);
        assert!(st.last_success_unix > 0);

        // SERVFAIL when no upstream servers
        mgr.set_upstream(UpstreamTarget::default());
        client_u
            .send_to(
                &q,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lp.tunnel.udp),
            )
            .await
            .unwrap();
        let (rn2, _) = client_u.recv_from(&mut rbuf).await.unwrap();
        assert!(rn2 >= 12);
        assert_eq!(
            u16::from_be_bytes([rbuf[2], rbuf[3]]) & 0x000F,
            u16::from(RCODE_SERVFAIL)
        );

        mgr.stop_all();
        u_task.abort();
        d_task.abort();
        t_task.abort();
    }
}

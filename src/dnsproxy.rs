use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time;

use crate::android;

pub const RCODE_SERVFAIL: u8 = 2;
const MAX_DNS_PACKET: usize = 65_535;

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

#[derive(Clone, Debug, Default, Serialize)]
pub struct DnsStats {
    pub total_queries: u64,
    pub failed_queries: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_interface: String,
    pub servers: Vec<String>,
}

struct SharedState {
    upstream: RwLock<UpstreamTarget>,
    total_q: AtomicU64,
    failed_q: AtomicU64,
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
    listeners: HashMap<String, DownstreamListener>,
}

impl DnsProxyManager {
    pub fn new(log: Arc<dyn Fn(&str, String) + Send + Sync>) -> Self {
        Self {
            shared: Arc::new(SharedState {
                upstream: RwLock::new(UpstreamTarget::default()),
                total_q: AtomicU64::new(0),
                failed_q: AtomicU64::new(0),
                log,
            }),
            listeners: HashMap::new(),
        }
    }

    pub fn set_upstream(&self, mut target: UpstreamTarget) {
        if target.timeout.is_zero() {
            target.timeout = Duration::from_secs(3);
        }
        if let Ok(mut guard) = self.shared.upstream.write() {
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
        DnsStats {
            total_queries: self.shared.total_q.load(Ordering::Relaxed),
            failed_queries: self.shared.failed_q.load(Ordering::Relaxed),
            upstream_interface: up.interface,
            servers: up.servers.into_iter().map(|s| s.to_string()).collect(),
        }
    }

    pub fn sync_downstreams(
        &mut self,
        bindings: &[DownstreamBinding],
    ) -> HashMap<String, ListenerPorts> {
        let want: HashMap<&str, &DownstreamBinding> = bindings
            .iter()
            .map(|b| (b.interface.as_str(), b))
            .collect();

        let to_remove: Vec<String> = self
            .listeners
            .iter()
            .filter(|(iface, ln)| {
                want.get(iface.as_str())
                    .map_or(true, |b| ln.binding != **b)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for iface in to_remove {
            if let Some(ln) = self.listeners.remove(&iface) {
                ln.stop();
            }
        }

        let mut ports = HashMap::with_capacity(bindings.len());
        for b in bindings {
            if let Some(existing) = self.listeners.get(&b.interface) {
                ports.insert(b.interface.clone(), existing.ports);
                continue;
            }
            match start_listener(b.clone(), self.shared.clone()) {
                Ok(ln) => {
                    let p = ln.ports;
                    (self.shared.log)(
                        "info",
                        format!(
                            "dns proxy listening on {} ({}) udp=:{} tcp=:{} mark=0x{:x}",
                            b.interface, b.ipv4, p.udp, p.tcp, b.reply_mark
                        ),
                    );
                    ports.insert(b.interface.clone(), p);
                    self.listeners.insert(b.interface.clone(), ln);
                }
                Err(e) => {
                    (self.shared.log)(
                        "warn",
                        format!("dns listener start failed for {} ({}): {e}", b.interface, b.ipv4),
                    );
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
        serve_udp(udp, udp_iface, udp_shared).await;
    });

    let tcp_iface = binding.interface.clone();
    let tcp_task = tokio::spawn(async move {
        serve_tcp(tcp, tcp_iface, shared).await;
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

async fn serve_udp(socket: Arc<UdpSocket>, iface: String, shared: Arc<SharedState>) {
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
                            if let Some(resp) = resolve_query(&st, &query, false).await {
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

async fn serve_tcp(listener: TcpListener, iface: String, shared: Arc<SharedState>) {
    let sem = Arc::new(Semaphore::new(128));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if let Ok(permit) = sem.clone().try_acquire_owned() {
                    let st = shared.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_tcp_conn(stream, st).await;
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

async fn handle_tcp_conn(mut stream: TcpStream, shared: Arc<SharedState>) {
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
        let Some(resp) = resolve_query(&shared, &query, true).await else {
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

async fn resolve_query(shared: &SharedState, query: &[u8], use_tcp: bool) -> Option<Vec<u8>> {
    shared.total_q.fetch_add(1, Ordering::Relaxed);
    let target = shared
        .upstream
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if target.servers.is_empty() {
        shared.failed_q.fetch_add(1, Ordering::Relaxed);
        return build_error_response(query, RCODE_SERVFAIL);
    }

    let mut last_err = None;
    for &server in &target.servers {
        match exchange_upstream(&target, server, query, use_tcp).await {
            Ok(resp) if resp.len() >= 12 => return Some(resp),
            Ok(_) => last_err = Some(io::Error::new(io::ErrorKind::InvalidData, "short DNS reply")),
            Err(e) => last_err = Some(e),
        }
    }

    shared.failed_q.fetch_add(1, Ordering::Relaxed);
    if let Some(err) = last_err {
        (shared.log)(
            "debug",
            format!(
                "dns upstream failed (q={} iface={}): {err}",
                extract_question_name(query),
                target.interface
            ),
        );
    }
    build_error_response(query, RCODE_SERVFAIL)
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

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_forwards_udp_tcp_and_servfail() {
        // Start mock upstream UDP + TCP DNS server
        let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = mock_udp.local_addr().unwrap();
        let mock_tcp = TcpListener::bind(addr).await.unwrap();

        let make_reply = |q: &[u8]| {
            let mut r = q.to_vec();
            r[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            r
        };

        let u_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, src)) = mock_udp.recv_from(&mut buf).await {
                let r = make_reply(&buf[..n]);
                let _ = mock_udp.send_to(&r, src).await;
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
                    let r = make_reply(&q);
                    let _ = c.write_all(&(r.len() as u16).to_be_bytes()).await;
                    let _ = c.write_all(&r).await;
                });
            }
        });

        let mut mgr = DnsProxyManager::new(Arc::new(|_, _| {}));
        mgr.set_upstream(UpstreamTarget {
            interface: String::new(),
            net_id: 0,
            servers: vec![addr],
            timeout: Duration::from_secs(2),
        });
        let ports = mgr.sync_downstreams(&[DownstreamBinding {
            interface: "lo".into(),
            ipv4: Ipv4Addr::LOCALHOST,
            reply_mark: 0,
        }]);
        let lp = ports["lo"];
        assert!(lp.udp > 0 && lp.tcp > 0);

        let q = build_test_query(0xABCD, "test.vpnhotspot.local");

        // UDP check
        let client_u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_u
            .send_to(&q, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lp.udp))
            .await
            .unwrap();
        let mut rbuf = [0u8; 4096];
        let (rn, _) = client_u.recv_from(&mut rbuf).await.unwrap();
        assert!(rn >= 12);
        assert_eq!(u16::from_be_bytes([rbuf[0], rbuf[1]]), 0xABCD);
        assert_eq!(u16::from_be_bytes([rbuf[2], rbuf[3]]), 0x8180);

        // TCP check
        let mut client_t =
            TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lp.tcp))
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

        // SERVFAIL when no upstream servers
        mgr.set_upstream(UpstreamTarget::default());
        client_u
            .send_to(&q, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lp.udp))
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
        t_task.abort();
    }
}

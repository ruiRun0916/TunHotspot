//! Minimal pure-Rust ctnetlink (`NETLINK_NETFILTER`) client for selectively
//! deleting IPv4 conntrack entries belonging to hotspot client subnets when
//! the upstream egress changes (e.g., VPN reconnect or Wi-Fi <-> cellular switch).
//!
//! Avoids spawning the external `conntrack` binary (which Android does not ship)
//! and never flushes the phone's own connections.

use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NETLINK_NETFILTER: libc::c_int = 12;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300; // NLM_F_ROOT | NLM_F_MATCH

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const MSG_CT_GET: u16 = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
const MSG_CT_DELETE: u16 = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;

const NFNETLINK_V0: u8 = 0;

const NLA_TYPE_MASK: u16 = 0x3FFF;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const MAX_COLLECTED_ENTRIES: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownstreamSubnet {
    pub network: u32,
    pub mask: u32,
    pub gateway: u32,
}

impl DownstreamSubnet {
    /// Parses a CIDR like `"10.184.142.0/24"` and gateway IP like `"10.184.142.95"`.
    pub fn parse(cidr: &str, gateway_ip: &str) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefix: u32 = prefix_str.parse().ok()?;
        if prefix == 0 || prefix > 32 {
            return None;
        }
        let mask = !0u32 << (32 - prefix);
        let network = u32::from(ip) & mask;
        let gateway = gateway_ip.parse::<Ipv4Addr>().ok().map(u32::from).unwrap_or(0);
        Some(Self {
            network,
            mask,
            gateway,
        })
    }

    pub fn matches_flow(&self, src: Ipv4Addr, dst: Ipv4Addr) -> bool {
        let s = u32::from(src);
        let d = u32::from(dst);
        if (s & self.mask) != self.network {
            return false;
        }
        if self.gateway != 0 && s == self.gateway {
            return false;
        }
        // Keep local subnet, gateway, loopback, multicast, and broadcast traffic intact.
        if (d & self.mask) == self.network
            || dst.is_loopback()
            || dst.is_multicast()
            || dst.is_broadcast()
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MatchedEntry {
    /// Raw `CTA_TUPLE_ORIG` nlattr bytes (header + payload, verbatim from kernel dump).
    tuple_orig_attr: Vec<u8>,
    /// Optional raw `CTA_ZONE` nlattr bytes if present on the entry.
    zone_attr: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushStats {
    pub scanned: usize,
    pub matched: usize,
    pub deleted: usize,
}

/// Dumps IPv4 conntrack entries over `NETLINK_NETFILTER` and deletes those whose
/// original tuple originates from one of `subnets` (and is not in `skip_ips`).
pub fn flush_downstream_flows(
    subnets: &[DownstreamSubnet],
    skip_ips: &[Ipv4Addr],
) -> io::Result<FlushStats> {
    if subnets.is_empty() {
        return Ok(FlushStats::default());
    }

    let sock = open_ctnetlink_socket()?;
    let mut seq = 1u32;

    // 1. Dump IPv4 conntrack table and collect matching tuples.
    let dump_req = build_dump_request(seq);
    send_all(&sock, &dump_req)?;

    let mut stats = FlushStats::default();
    let mut matches: Vec<MatchedEntry> = Vec::new();
    let mut recv_buf = vec![0u8; 65_536];

    'dump: loop {
        let n = recv_msg(&sock, &mut recv_buf)?;
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off + NLMSG_HDRLEN <= n {
            let nlmsg_len = read_u32_ne(&recv_buf[off..off + 4]) as usize;
            let nlmsg_type = read_u16_ne(&recv_buf[off + 4..off + 6]);
            if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > n {
                break;
            }
            let payload = &recv_buf[off + NLMSG_HDRLEN..off + nlmsg_len];

            match nlmsg_type {
                NLMSG_DONE => break 'dump,
                NLMSG_NOOP => {}
                NLMSG_ERROR => {
                    if payload.len() >= 4 {
                        let err = read_i32_ne(&payload[..4]);
                        if err != 0 {
                            return Err(io::Error::from_raw_os_error(-err));
                        }
                    }
                    break 'dump;
                }
                _ => {
                    stats.scanned += 1;
                    if matches.len() < MAX_COLLECTED_ENTRIES {
                        if let Some((src, dst, entry)) = parse_ct_entry(payload) {
                            if !skip_ips.contains(&src)
                                && subnets.iter().any(|s| s.matches_flow(src, dst))
                            {
                                stats.matched += 1;
                                matches.push(entry);
                            }
                        }
                    }
                }
            }

            off += align4(nlmsg_len);
        }
    }

    // 2. Delete each matched entry individually using its exact CTA_TUPLE_ORIG.
    for entry in &matches {
        seq = seq.wrapping_add(1);
        let Some(del_req) = build_delete_request(seq, entry) else {
            continue;
        };
        if send_all(&sock, &del_req).is_err() {
            continue;
        }
        if let Ok(n) = recv_msg(&sock, &mut recv_buf) {
            if let Some(rc) = parse_ack_error(&recv_buf[..n]) {
                if rc == 0 {
                    stats.deleted += 1;
                }
                // -ENOENT means the entry expired between dump and delete: ignore.
            }
        }
    }

    Ok(stats)
}

fn open_ctnetlink_socket() -> io::Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval).cast(),
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 0;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn send_all(fd: &OwnedFd, data: &[u8]) -> io::Result<()> {
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            data.as_ptr().cast(),
            data.len(),
            0,
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else if (sent as usize) != data.len() {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short netlink sendto",
        ))
    } else {
        Ok(())
    }
}

fn recv_msg(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(n as usize);
    }
}

// =========================================================================
// Pure wire encoding / decoding (unit-tested independently of kernel)
// =========================================================================

fn build_dump_request(seq: u32) -> [u8; NLMSG_HDRLEN + NFGENMSG_LEN] {
    let mut buf = [0u8; NLMSG_HDRLEN + NFGENMSG_LEN];
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
    buf[4..6].copy_from_slice(&MSG_CT_GET.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes());
    // struct nfgenmsg { u8 nfgen_family, u8 version, __be16 res_id }
    buf[16] = libc::AF_INET as u8;
    buf[17] = NFNETLINK_V0;
    buf[18..20].copy_from_slice(&0u16.to_be_bytes());
    buf
}

/// Builds an `IPCTNL_MSG_CT_DELETE` message for a single entry.
///
/// Safety invariant: NEVER emits a delete message without a non-empty `CTA_TUPLE_ORIG`
/// attribute, because the Linux kernel interprets an empty delete message as "flush
/// the entire system conntrack table".
fn build_delete_request(seq: u32, entry: &MatchedEntry) -> Option<Vec<u8>> {
    if entry.tuple_orig_attr.len() < 4 {
        return None;
    }
    let attr_len = read_u16_ne(&entry.tuple_orig_attr[0..2]) as usize;
    let attr_type = read_u16_ne(&entry.tuple_orig_attr[2..4]) & NLA_TYPE_MASK;
    if attr_type != CTA_TUPLE_ORIG || attr_len < 8 || attr_len > entry.tuple_orig_attr.len() {
        return None;
    }

    let tuple_padded = align4(entry.tuple_orig_attr.len());
    let zone_padded = entry
        .zone_attr
        .as_ref()
        .map_or(0, |z| align4(z.len()));
    let total_len = NLMSG_HDRLEN + NFGENMSG_LEN + tuple_padded + zone_padded;

    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&MSG_CT_DELETE.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes());
    buf[16] = libc::AF_INET as u8;
    buf[17] = NFNETLINK_V0;
    buf[18..20].copy_from_slice(&0u16.to_be_bytes());

    let mut pos = NLMSG_HDRLEN + NFGENMSG_LEN;
    buf[pos..pos + entry.tuple_orig_attr.len()].copy_from_slice(&entry.tuple_orig_attr);
    pos += tuple_padded;
    if let Some(zone) = &entry.zone_attr {
        buf[pos..pos + zone.len()].copy_from_slice(zone);
    }
    Some(buf)
}

/// Parses the payload (after `nlmsghdr`) of an `IPCTNL_MSG_CT_NEW` dump message.
/// Returns `(orig_src_v4, orig_dst_v4, MatchedEntry)` for IPv4 entries.
fn parse_ct_entry(payload: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, MatchedEntry)> {
    if payload.len() < NFGENMSG_LEN {
        return None;
    }
    if payload[0] != libc::AF_INET as u8 {
        return None;
    }

    let attrs = &payload[NFGENMSG_LEN..];
    let mut tuple_orig_raw: Option<&[u8]> = None;
    let mut tuple_orig_val: Option<&[u8]> = None;
    let mut zone_raw: Option<&[u8]> = None;

    for (raw, nla_type, val) in iter_nlattrs(attrs) {
        match nla_type {
            CTA_TUPLE_ORIG => {
                tuple_orig_raw = Some(raw);
                tuple_orig_val = Some(val);
            }
            CTA_ZONE => {
                zone_raw = Some(raw);
            }
            _ => {}
        }
    }

    let tuple_raw = tuple_orig_raw?;
    let tuple_val = tuple_orig_val?;

    let mut ip_val: Option<&[u8]> = None;
    for (_, nla_type, val) in iter_nlattrs(tuple_val) {
        if nla_type == CTA_TUPLE_IP {
            ip_val = Some(val);
            break;
        }
    }
    let ip_val = ip_val?;

    let mut src: Option<Ipv4Addr> = None;
    let mut dst: Option<Ipv4Addr> = None;
    for (_, nla_type, val) in iter_nlattrs(ip_val) {
        match nla_type {
            CTA_IP_V4_SRC if val.len() == 4 => {
                src = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            CTA_IP_V4_DST if val.len() == 4 => {
                dst = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            _ => {}
        }
    }

    Some((
        src?,
        dst?,
        MatchedEntry {
            tuple_orig_attr: tuple_raw.to_vec(),
            zone_attr: zone_raw.map(|z| z.to_vec()),
        },
    ))
}

fn parse_ack_error(buf: &[u8]) -> Option<i32> {
    if buf.len() < NLMSG_HDRLEN + 4 {
        return None;
    }
    let nlmsg_type = read_u16_ne(&buf[4..6]);
    if nlmsg_type != NLMSG_ERROR {
        return None;
    }
    Some(read_i32_ne(&buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]))
}

/// Iterates over netlink attributes, yielding `(raw_attr_bytes, masked_type, value_bytes)`.
fn iter_nlattrs(mut data: &[u8]) -> impl Iterator<Item = (&[u8], u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let nla_len = read_u16_ne(&data[0..2]) as usize;
        let nla_type = read_u16_ne(&data[2..4]) & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > data.len() {
            data = &[];
            return None;
        }
        let raw = &data[..nla_len];
        let val = &data[4..nla_len];
        let step = align4(nla_len);
        if step >= data.len() {
            data = &[];
        } else {
            data = &data[step..];
        }
        Some((raw, nla_type, val))
    })
}

#[inline]
const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[inline]
fn read_u16_ne(b: &[u8]) -> u16 {
    u16::from_ne_bytes([b[0], b[1]])
}

#[inline]
fn read_u32_ne(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn read_i32_ne(b: &[u8]) -> i32 {
    i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NLA_F_NESTED: u16 = 1 << 15;

    fn make_nlattr(nla_type: u16, val: &[u8]) -> Vec<u8> {
        let len = 4 + val.len();
        let mut out = vec![0u8; align4(len)];
        out[0..2].copy_from_slice(&(len as u16).to_ne_bytes());
        out[2..4].copy_from_slice(&nla_type.to_ne_bytes());
        out[4..4 + val.len()].copy_from_slice(val);
        out
    }

    fn build_synthetic_ct_payload(
        family: u8,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        zone: Option<u16>,
    ) -> Vec<u8> {
        let mut ip_attrs = Vec::new();
        ip_attrs.extend_from_slice(&make_nlattr(CTA_IP_V4_SRC, &src.octets()));
        ip_attrs.extend_from_slice(&make_nlattr(CTA_IP_V4_DST, &dst.octets()));

        let mut proto_attrs = Vec::new();
        proto_attrs.extend_from_slice(&make_nlattr(1, &[6u8])); // TCP
        proto_attrs.extend_from_slice(&make_nlattr(2, &54321u16.to_be_bytes()));
        proto_attrs.extend_from_slice(&make_nlattr(3, &443u16.to_be_bytes()));

        let mut tuple_inner = Vec::new();
        tuple_inner.extend_from_slice(&make_nlattr(CTA_TUPLE_IP | NLA_F_NESTED, &ip_attrs));
        tuple_inner.extend_from_slice(&make_nlattr(2 | NLA_F_NESTED, &proto_attrs));

        let mut payload = vec![family, NFNETLINK_V0, 0, 0];
        payload.extend_from_slice(&make_nlattr(CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple_inner));
        if let Some(z) = zone {
            payload.extend_from_slice(&make_nlattr(CTA_ZONE, &z.to_be_bytes()));
        }
        payload
    }

    #[test]
    fn subnet_matching_excludes_gateway_lan_and_other_subnets() {
        let sub = DownstreamSubnet::parse("10.184.142.0/24", "10.184.142.95").unwrap();
        assert!(sub.matches_flow(Ipv4Addr::new(10, 184, 142, 12), Ipv4Addr::new(1, 1, 1, 1)));
        assert!(sub.matches_flow(Ipv4Addr::new(10, 184, 142, 12), Ipv4Addr::new(198, 18, 0, 5)));
        // Phone gateway itself
        assert!(!sub.matches_flow(Ipv4Addr::new(10, 184, 142, 95), Ipv4Addr::new(1, 1, 1, 1)));
        // Client -> gateway / LAN
        assert!(!sub.matches_flow(Ipv4Addr::new(10, 184, 142, 12), Ipv4Addr::new(10, 184, 142, 95)));
        assert!(!sub.matches_flow(Ipv4Addr::new(10, 184, 142, 12), Ipv4Addr::new(10, 184, 142, 99)));
        // Broadcast / multicast
        assert!(!sub.matches_flow(Ipv4Addr::new(10, 184, 142, 12), Ipv4Addr::new(224, 0, 0, 251)));
        assert!(!sub.matches_flow(Ipv4Addr::new(10, 184, 142, 12), Ipv4Addr::BROADCAST));
        // Unrelated phone WAN subnet
        assert!(!sub.matches_flow(Ipv4Addr::new(192, 168, 1, 50), Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn dump_parse_and_delete_roundtrip() {
        let dump = build_dump_request(7);
        assert_eq!(read_u32_ne(&dump[0..4]), 20);
        assert_eq!(read_u16_ne(&dump[4..6]), MSG_CT_GET);
        assert_eq!(read_u16_ne(&dump[6..8]), NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(dump[16], libc::AF_INET as u8);

        let payload = build_synthetic_ct_payload(
            libc::AF_INET as u8,
            Ipv4Addr::new(10, 184, 142, 55),
            Ipv4Addr::new(93, 184, 216, 34),
            Some(3),
        );
        let (src, dst, entry) = parse_ct_entry(&payload).expect("parse ipv4 entry");
        assert_eq!(src, Ipv4Addr::new(10, 184, 142, 55));
        assert_eq!(dst, Ipv4Addr::new(93, 184, 216, 34));
        assert!(entry.zone_attr.is_some());

        let del = build_delete_request(8, &entry).expect("build delete");
        assert_eq!(read_u32_ne(&del[0..4]) as usize, del.len());
        assert_eq!(read_u16_ne(&del[4..6]), MSG_CT_DELETE);
        assert_eq!(read_u16_ne(&del[6..8]), NLM_F_REQUEST | NLM_F_ACK);
        // Re-parsing the delete payload should recover the exact same src/dst and zone
        let (src2, dst2, entry2) =
            parse_ct_entry(&del[NLMSG_HDRLEN..]).expect("re-parse delete payload");
        assert_eq!((src2, dst2), (src, dst));
        assert!(entry2.zone_attr.is_some());

        // IPv6 entry ignored by IPv4 parser
        let v6_payload = build_synthetic_ct_payload(
            libc::AF_INET6 as u8,
            Ipv4Addr::new(10, 184, 142, 55),
            Ipv4Addr::new(1, 1, 1, 1),
            None,
        );
        assert!(parse_ct_entry(&v6_payload).is_none());
    }

    #[test]
    fn delete_refuses_empty_or_invalid_tuple() {
        let empty = MatchedEntry {
            tuple_orig_attr: Vec::new(),
            zone_attr: None,
        };
        assert!(build_delete_request(1, &empty).is_none());

        let wrong_type = MatchedEntry {
            tuple_orig_attr: make_nlattr(CTA_ZONE, &1u16.to_be_bytes()),
            zone_attr: None,
        };
        assert!(build_delete_request(2, &wrong_type).is_none());
    }
}

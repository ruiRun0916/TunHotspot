use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::{StreamExt, TryStreamExt};
use regex_lite::Regex;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::address::{AddressAttribute, AddressMessage};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourState,
};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteType,
};
use rtnetlink::packet_route::rule::{
    RuleAction, RuleAttribute, RuleFlags, RuleMessage,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{IpVersion, MulticastGroup};
use serde::Serialize;

use crate::android::{
    self, RulePriorities, DAEMON_REPLY_MARK, FWMARK_NET_ID_MASK, INTERFACE_TABLE_BASE,
    LOCAL_NETWORK_TABLE_ID, LOCAL_NET_ID,
};
use crate::config::{self, Config};

#[derive(Clone, Debug)]
pub struct IpNet4 {
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
}

impl IpNet4 {
    pub fn network_cidr(&self) -> String {
        let mask = if self.prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - self.prefix_len)
        };
        let net = Ipv4Addr::from(u32::from(self.ip) & mask);
        format!("{net}/{}", self.prefix_len)
    }

    pub fn display_addr(&self) -> String {
        format!("{}/{}", self.ip, self.prefix_len)
    }
}

#[derive(Clone, Debug)]
pub struct IpNet6 {
    pub ip: Ipv6Addr,
    pub prefix_len: u8,
}

impl IpNet6 {
    pub fn display_addr(&self) -> String {
        format!("{}/{}", self.ip, self.prefix_len)
    }
}

#[derive(Clone, Debug)]
pub struct LinkInfo {
    pub index: u32,
    pub name: String,
    pub oper_up: bool,
    pub is_loopback: bool,
    pub is_point_to_point: bool,
    pub mtu: u32,
    pub ipv4_addrs: Vec<IpNet4>,
    pub ipv6_addrs: Vec<IpNet6>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn to_af(self) -> AddressFamily {
        match self {
            Self::V4 => AddressFamily::Inet,
            Self::V6 => AddressFamily::Inet6,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAction {
    ToTable,
    Unreachable,
    Other,
}

#[derive(Clone, Debug)]
pub struct RuleInfo {
    pub family: Family,
    pub priority: u32,
    pub table: u32,
    pub action: PolicyAction,
    pub mark: u32,
    pub mask: u32,
    pub has_mask: bool,
    pub iif_name: String,
    pub oif_name: String,
    #[allow(dead_code)]
    pub uid_start: u32,
    pub uid_end: u32,
    pub has_uid_range: bool,
    pub invert: bool,
}

#[derive(Clone, Debug)]
pub struct RouteInfo {
    pub table: u32,
    pub link_index: u32,
    pub dst_prefix_len: u8,
    pub is_unicast: bool,
}

#[derive(Clone, Debug)]
pub struct NeighInfo {
    #[allow(dead_code)]
    pub link_index: u32,
    pub link_name: String,
    pub ip: IpAddr,
    pub mac: String,
    pub state: NeighbourState,
}

#[derive(Clone, Debug, Default)]
pub struct RawSnapshot {
    pub links: Vec<LinkInfo>,
    pub rules_v4: Vec<RuleInfo>,
    pub rules_v6: Vec<RuleInfo>,
    pub routes_v4: Vec<RouteInfo>,
    pub routes_v6: Vec<RouteInfo>,
    pub neighbours: Vec<NeighInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UpstreamInfo {
    pub interface: String,
    pub ifindex: u32,
    pub table: u32,
    pub net_id: u32,
    pub has_ipv6: bool,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DownstreamInfo {
    pub interface: String,
    pub ifindex: u32,
    pub ipv4: String,
    pub subnet: String,
    pub local_net_id: u32,
    pub reply_mark: u32,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InterfaceSummary {
    pub name: String,
    pub ifindex: u32,
    pub up: bool,
    pub mtu: u32,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub role: String,
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub table: u32,
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub net_id: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Default)]
pub struct Topology {
    pub upstreams: Vec<UpstreamInfo>,
    pub fallback: Option<UpstreamInfo>,
    pub downstreams: Vec<DownstreamInfo>,
    pub interfaces: Vec<InterfaceSummary>,
    pub neighbours: Vec<NeighInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredRule {
    pub family: Family,
    pub priority: u32,
    pub iif_name: String,
    pub table: u32,
    pub action: PolicyAction,
    /// Optional fwmark match (0 with fwmask 0 = no mark match).
    pub fwmark: u32,
    pub fwmask: u32,
}

impl DesiredRule {
    pub fn new(family: Family, priority: u32, iif_name: &str, table: u32, action: PolicyAction) -> Self {
        Self {
            family,
            priority,
            iif_name: iif_name.to_string(),
            table,
            action,
            fwmark: 0,
            fwmask: 0,
        }
    }

    pub fn with_mark(mut self, mark: u32, mask: u32) -> Self {
        self.fwmark = mark;
        self.fwmask = mask;
        self
    }

    fn matches(&self, r: &RuleInfo) -> bool {
        if r.family != self.family || r.priority != self.priority || r.iif_name != self.iif_name {
            return false;
        }
        if !r.oif_name.is_empty() || r.has_uid_range || r.invert {
            return false;
        }
        if self.fwmask == 0 {
            if r.mark != 0 || r.has_mask {
                return false;
            }
        } else if r.mark != self.fwmark || !r.has_mask || r.mask != self.fwmask {
            return false;
        }
        if r.action != self.action {
            return false;
        }
        if self.action == PolicyAction::ToTable && r.table != self.table {
            return false;
        }
        true
    }

    fn to_rule_message(&self) -> RuleMessage {
        let mut msg = RuleMessage::default();
        msg.header.family = self.family.to_af();
        msg.header.action = match self.action {
            PolicyAction::ToTable => RuleAction::ToTable,
            PolicyAction::Unreachable => RuleAction::Unreachable,
            PolicyAction::Other => RuleAction::Unspec,
        };
        if self.action == PolicyAction::ToTable {
            msg.header.table = if self.table < 256 {
                self.table as u8
            } else {
                RouteHeader::RT_TABLE_UNSPEC
            };
        }
        msg.attributes.push(RuleAttribute::Priority(self.priority));
        if !self.iif_name.is_empty() {
            msg.attributes
                .push(RuleAttribute::Iifname(self.iif_name.clone()));
        }
        if self.fwmask != 0 {
            msg.attributes.push(RuleAttribute::FwMark(self.fwmark));
            msg.attributes.push(RuleAttribute::FwMask(self.fwmask));
        }
        if self.action == PolicyAction::ToTable {
            msg.attributes.push(RuleAttribute::Table(self.table));
        }
        msg
    }
}

pub struct NetlinkClient {
    handle: rtnetlink::Handle,
    task: tokio::task::JoinHandle<()>,
}

impl NetlinkClient {
    pub fn new() -> io::Result<Self> {
        let (conn, handle, _) = rtnetlink::new_connection()?;
        let keep = handle.clone();
        let task = tokio::spawn(async move {
            let _keep = keep;
            conn.await;
        });
        Ok(Self { handle, task })
    }

    pub async fn read_raw_snapshot(&self) -> Result<RawSnapshot, String> {
        let mut snap = RawSnapshot::default();

        // 1. Links
        let raw_links: Vec<_> = self
            .handle
            .link()
            .get()
            .execute()
            .try_collect()
            .await
            .map_err(|e| format!("netlink link dump: {e}"))?;

        let mut index_to_name = HashMap::with_capacity(raw_links.len());
        let mut link_map: HashMap<u32, LinkInfo> = HashMap::with_capacity(raw_links.len());
        for l in raw_links {
            let idx = l.header.index;
            let flags = l.header.flags;
            let mut name = String::new();
            let mut mtu = 0u32;
            for attr in l.attributes {
                match attr {
                    LinkAttribute::IfName(n) => name = n,
                    LinkAttribute::Mtu(m) => mtu = m,
                    _ => {}
                }
            }
            if name.is_empty() {
                continue;
            }
            index_to_name.insert(idx, name.clone());
            link_map.insert(
                idx,
                LinkInfo {
                    index: idx,
                    name,
                    oper_up: flags.contains(LinkFlags::Up),
                    is_loopback: flags.contains(LinkFlags::Loopback),
                    is_point_to_point: flags.contains(LinkFlags::Pointopoint),
                    mtu,
                    ipv4_addrs: Vec::new(),
                    ipv6_addrs: Vec::new(),
                },
            );
        }

        // 2. Addresses (all interfaces in one dump)
        let raw_addrs: Vec<AddressMessage> = self
            .handle
            .address()
            .get()
            .execute()
            .try_collect()
            .await
            .map_err(|e| format!("netlink addr dump: {e}"))?;
        for a in raw_addrs {
            let Some(link) = link_map.get_mut(&a.header.index) else {
                continue;
            };
            let prefix_len = a.header.prefix_len;
            let mut local_ip = None;
            let mut addr_ip = None;
            for attr in a.attributes {
                match attr {
                    AddressAttribute::Local(ip) => local_ip = Some(ip),
                    AddressAttribute::Address(ip) => addr_ip = Some(ip),
                    _ => {}
                }
            }
            match local_ip.or(addr_ip) {
                Some(IpAddr::V4(ip)) => link.ipv4_addrs.push(IpNet4 { ip, prefix_len }),
                Some(IpAddr::V6(ip)) => link.ipv6_addrs.push(IpNet6 { ip, prefix_len }),
                None => {}
            }
        }

        snap.links = link_map.into_values().collect();
        snap.links.sort_by(|a, b| a.index.cmp(&b.index));

        // 3. Rules (v4 required, v6 best-effort for IPv6-disabled kernels)
        snap.rules_v4 = self.list_rules(Family::V4).await?;
        snap.rules_v6 = self.list_rules(Family::V6).await.unwrap_or_default();

        // 4. Routes across all tables
        snap.routes_v4 = self.list_routes(Family::V4).await?;
        snap.routes_v6 = self.list_routes(Family::V6).await.unwrap_or_default();

        // 5. Neighbours
        snap.neighbours = self.read_neighbours(&index_to_name).await;

        Ok(snap)
    }

    pub async fn read_neighbours(&self, index_to_name: &HashMap<u32, String>) -> Vec<NeighInfo> {
        let Ok(raw) = self
            .handle
            .neighbours()
            .get()
            .execute()
            .try_collect::<Vec<_>>()
            .await
        else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for n in raw {
            let state = n.header.state;
            if state == NeighbourState::Failed || state == NeighbourState::Noarp {
                continue;
            }
            let Some(link_name) = index_to_name.get(&n.header.ifindex) else {
                continue;
            };
            let mut ip: Option<IpAddr> = None;
            let mut mac: Option<[u8; 6]> = None;
            for attr in n.attributes {
                match attr {
                    NeighbourAttribute::Destination(addr) => {
                        ip = match addr {
                            NeighbourAddress::Inet(v4) => Some(IpAddr::V4(v4)),
                            NeighbourAddress::Inet6(v6) => Some(IpAddr::V6(v6)),
                            _ => None,
                        };
                    }
                    NeighbourAttribute::LinkLayerAddress(bytes) if bytes.len() == 6 => {
                        let mut arr = [0u8; 6];
                        arr.copy_from_slice(&bytes);
                        mac = Some(arr);
                    }
                    _ => {}
                }
            }
            let (Some(ip), Some(hw)) = (ip, mac) else {
                continue;
            };
            // Skip multicast/broadcast/zero MACs
            if hw[0] & 1 != 0 || hw == [0u8; 6] {
                continue;
            }
            out.push(NeighInfo {
                link_index: n.header.ifindex,
                link_name: link_name.clone(),
                ip,
                mac: format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    hw[0], hw[1], hw[2], hw[3], hw[4], hw[5]
                ),
                state,
            });
        }
        out
    }

    pub async fn list_rules(&self, family: Family) -> Result<Vec<RuleInfo>, String> {
        let ver = match family {
            Family::V4 => IpVersion::V4,
            Family::V6 => IpVersion::V6,
        };
        let msgs: Vec<RuleMessage> = match self.handle.rule().get(ver).execute().try_collect().await
        {
            Ok(m) => m,
            Err(e) => {
                if family == Family::V6 && is_afnosupport(&e) {
                    return Ok(Vec::new());
                }
                return Err(format!("netlink rule dump {family:?}: {e}"));
            }
        };

        let mut out = Vec::with_capacity(msgs.len());
        for m in msgs {
            let mut table = u32::from(m.header.table);
            let mut priority = 0u32;
            let mut mark = 0u32;
            let mut mask = 0u32;
            let mut has_mask = false;
            let mut iif_name = String::new();
            let mut oif_name = String::new();
            let mut uid_start = 0u32;
            let mut uid_end = 0u32;
            let mut has_uid_range = false;

            for attr in m.attributes {
                match attr {
                    RuleAttribute::Table(t) => table = t,
                    RuleAttribute::Priority(p) => priority = p,
                    RuleAttribute::FwMark(v) => mark = v,
                    RuleAttribute::FwMask(v) => {
                        mask = v;
                        has_mask = true;
                    }
                    RuleAttribute::Iifname(s) => iif_name = s.trim_end_matches('\0').to_string(),
                    RuleAttribute::Oifname(s) => oif_name = s.trim_end_matches('\0').to_string(),
                    RuleAttribute::UidRange(u) => {
                        uid_start = u.start;
                        uid_end = u.end;
                        has_uid_range = true;
                    }
                    _ => {}
                }
            }

            let action = match m.header.action {
                RuleAction::ToTable => PolicyAction::ToTable,
                RuleAction::Unreachable => PolicyAction::Unreachable,
                _ => PolicyAction::Other,
            };

            out.push(RuleInfo {
                family,
                priority,
                table,
                action,
                mark,
                mask,
                has_mask,
                iif_name,
                oif_name,
                uid_start,
                uid_end,
                has_uid_range,
                invert: m.header.flags.contains(RuleFlags::Invert),
            });
        }
        Ok(out)
    }

    async fn list_routes(&self, family: Family) -> Result<Vec<RouteInfo>, String> {
        let mut msg = RouteMessage::default();
        msg.header.address_family = family.to_af();
        msg.header.table = RouteHeader::RT_TABLE_UNSPEC;

        let raw: Vec<RouteMessage> = match self
            .handle
            .route()
            .get(msg)
            .execute()
            .try_collect()
            .await
        {
            Ok(m) => m,
            Err(e) => {
                if family == Family::V6 && is_afnosupport(&e) {
                    return Ok(Vec::new());
                }
                return Err(format!("netlink route dump {family:?}: {e}"));
            }
        };

        let mut out = Vec::with_capacity(raw.len());
        for r in raw {
            let mut table = u32::from(r.header.table);
            let mut link_index = 0u32;
            let mut has_dst = false;
            for attr in &r.attributes {
                match attr {
                    RouteAttribute::Table(t) => table = *t,
                    RouteAttribute::Oif(idx) => link_index = *idx,
                    RouteAttribute::Destination(RouteAddress::Inet(_) | RouteAddress::Inet6(_)) => {
                        has_dst = true;
                    }
                    _ => {}
                }
            }
            let dst_prefix_len = if has_dst {
                r.header.destination_prefix_length
            } else {
                0
            };
            out.push(RouteInfo {
                table,
                link_index,
                dst_prefix_len,
                is_unicast: r.header.kind == RouteType::Unicast,
            });
        }
        Ok(out)
    }

    pub async fn reconcile_managed_rules(
        &self,
        family: Family,
        managed_priorities: &[u32],
        desired: &[DesiredRule],
    ) -> Result<(), String> {
        let existing = self.list_rules(family).await?;
        let want: Vec<&DesiredRule> = desired.iter().filter(|d| d.family == family).collect();
        let current_managed: Vec<&RuleInfo> = existing
            .iter()
            .filter(|r| managed_priorities.contains(&r.priority))
            .collect();

        let mut errs = Vec::new();

        // 1. Add missing desired rules first (zero blip during table transition)
        for d in &want {
            if current_managed.iter().any(|cur| d.matches(cur)) {
                continue;
            }
            let mut req = self.handle.rule().add();
            *req.message_mut() = d.to_rule_message();
            if let Err(e) = req.execute().await {
                if !is_errno(&e, libc::EEXIST) {
                    errs.push(format!(
                        "add rule prio={} iif={} tbl={}: {e}",
                        d.priority, d.iif_name, d.table
                    ));
                }
            }
        }

        // 2. Delete stale rules at managed priorities
        for cur in &current_managed {
            if want.iter().any(|d| d.matches(cur)) {
                continue;
            }
            if let Err(e) = self.delete_rule_info(cur).await {
                if !is_errno(&e, libc::ENOENT) {
                    errs.push(format!(
                        "del stale rule prio={} iif={} tbl={}: {e}",
                        cur.priority, cur.iif_name, cur.table
                    ));
                }
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn clean_managed_rules(&self, managed_priorities: &[u32]) -> Result<(), String> {
        let mut errs = Vec::new();
        for family in [Family::V4, Family::V6] {
            let rules = match self.list_rules(family).await {
                Ok(r) => r,
                Err(e) => {
                    errs.push(e);
                    continue;
                }
            };
            for r in rules {
                if !managed_priorities.contains(&r.priority) {
                    continue;
                }
                if let Err(e) = self.delete_rule_info(&r).await {
                    if !is_errno(&e, libc::ENOENT) {
                        errs.push(format!(
                            "clean rule {family:?} prio={} iif={}: {e}",
                            r.priority, r.iif_name
                        ));
                    }
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    async fn delete_rule_info(&self, r: &RuleInfo) -> Result<(), rtnetlink::Error> {
        let mut msg = RuleMessage::default();
        msg.header.family = r.family.to_af();
        msg.header.action = match r.action {
            PolicyAction::ToTable => RuleAction::ToTable,
            PolicyAction::Unreachable => RuleAction::Unreachable,
            PolicyAction::Other => RuleAction::Unspec,
        };
        if r.invert {
            msg.header.flags.insert(RuleFlags::Invert);
        }
        if r.action == PolicyAction::ToTable || r.table > 0 {
            msg.header.table = if r.table < 256 {
                r.table as u8
            } else {
                RouteHeader::RT_TABLE_UNSPEC
            };
            msg.attributes.push(RuleAttribute::Table(r.table));
        }
        msg.attributes.push(RuleAttribute::Priority(r.priority));
        if !r.iif_name.is_empty() {
            msg.attributes
                .push(RuleAttribute::Iifname(r.iif_name.clone()));
        }
        if !r.oif_name.is_empty() {
            msg.attributes
                .push(RuleAttribute::Oifname(r.oif_name.clone()));
        }
        if r.mark != 0 || r.has_mask {
            msg.attributes.push(RuleAttribute::FwMark(r.mark));
            if r.has_mask {
                msg.attributes.push(RuleAttribute::FwMask(r.mask));
            }
        }
        self.handle.rule().del(msg).execute().await
    }
}

impl Drop for NetlinkClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Async single-socket rtnetlink multicast monitor (zero idle wakeups via epoll).
pub struct EventMonitor {
    messages: futures_channel_rx::Rx,
    task: tokio::task::JoinHandle<()>,
}

mod futures_channel_rx {
    use rtnetlink::packet_core::NetlinkMessage;
    use rtnetlink::packet_route::RouteNetlinkMessage;
    use rtnetlink::sys::SocketAddr;
    // rtnetlink returns futures_channel::mpsc::UnboundedReceiver; keep boxed Stream to avoid extra direct dep
    pub type Rx = std::pin::Pin<
        Box<
            dyn futures_util::Stream<
                    Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr),
                > + Send,
        >,
    >;
}

const MONITOR_GROUPS: [MulticastGroup; 7] = [
    MulticastGroup::Link,
    MulticastGroup::Ipv4Ifaddr,
    MulticastGroup::Ipv6Ifaddr,
    MulticastGroup::Ipv4Route,
    MulticastGroup::Ipv6Route,
    MulticastGroup::Ipv4Rule,
    MulticastGroup::Ipv6Rule,
];

impl EventMonitor {
    pub fn new() -> io::Result<Self> {
        let (conn, _handle, messages) = rtnetlink::new_multicast_connection(&MONITOR_GROUPS)?;
        let task = tokio::spawn(conn);
        Ok(Self {
            messages: Box::pin(messages),
            task,
        })
    }

    pub async fn next_relevant(&mut self) -> io::Result<bool> {
        while let Some((msg, _)) = self.messages.next().await {
            match msg.payload {
                NetlinkPayload::Overrun(_) => return Ok(true),
                NetlinkPayload::InnerMessage(inner) => {
                    if matches!(
                        inner,
                        RouteNetlinkMessage::NewLink(_)
                            | RouteNetlinkMessage::DelLink(_)
                            | RouteNetlinkMessage::NewAddress(_)
                            | RouteNetlinkMessage::DelAddress(_)
                            | RouteNetlinkMessage::NewRoute(_)
                            | RouteNetlinkMessage::DelRoute(_)
                            | RouteNetlinkMessage::NewRule(_)
                            | RouteNetlinkMessage::DelRule(_)
                    ) {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "netlink multicast stream closed",
        ))
    }
}

impl Drop for EventMonitor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn is_errno(err: &rtnetlink::Error, errno: i32) -> bool {
    if let rtnetlink::Error::NetlinkError(nl_err) = err {
        if let Some(code) = nl_err.code {
            return code.get().unsigned_abs() as i32 == errno;
        }
    }
    false
}

fn is_afnosupport(err: &rtnetlink::Error) -> bool {
    is_errno(err, libc::EAFNOSUPPORT)
        || err.to_string().contains("Address family not supported")
}

// =========================================================================
// Pure Topology Classification (100% unit-testable, Android 10-17+ aware)
// =========================================================================

pub fn is_vpn_iface_name(name: &str) -> bool {
    // Kernel IPIP placeholder `tunl0` is not a VPN.
    if name.starts_with("tunl") {
        return false;
    }
    let prefixes = [
        "tun",
        "tap",
        "wg",
        "awg",
        "ppp",
        "ipsec",
        "xfrm",
        "tailscale",
        "utun",
        "zt",
        "warp",
        "proton",
        "mullvad",
        "nordlynx",
    ];
    prefixes.iter().any(|p| name.starts_with(p))
}

pub fn is_cellular_wan_name(name: &str) -> bool {
    let prefixes = ["rmnet", "ccmni", "clat", "wwan", "pdp", "seth_lte", "v4-"];
    prefixes.iter().any(|p| name.starts_with(p))
}

pub fn is_tether_iface_name(name: &str) -> bool {
    let prefixes = [
        "ap", "swlan", "softap", "sap", "uap", "wifi-ap", "rndis", "ncm", "bt-pan", "bnep",
        "p2p-",
    ];
    prefixes.iter().any(|p| name.starts_with(p))
}

pub fn is_ignored_iface_name(name: &str) -> bool {
    let prefixes = [
        "lo",
        "dummy",
        "ifb",
        "sit",
        "ip6tnl",
        "gre",
        "erspan",
        "ip6erspan",
        "ip_vti",
        "ip6_vti",
        "ip6gre",
        "tunl",
        "v4-",
        "r_rmnet",
        "rmnet_ipa",
        "bond",
    ];
    prefixes.iter().any(|p| name.starts_with(p))
}

pub fn is_physical_non_vpn_name(name: &str) -> bool {
    is_cellular_wan_name(name)
        || is_tether_iface_name(name)
        || name.starts_with("wlan")
        || name.starts_with("eth")
        || name.starts_with("usb")
}

/// Classifies raw kernel netlink state into active VPN upstreams, fallback WAN,
/// and active hotspot downstreams. `confirmed_vpns` comes from `dumpsys connectivity`
/// (`TRANSPORT_VPN`), preventing cellular 5G/IMS slices (e.g. `rmnet_data4`) from
/// ever being misclassified as VPNs.
pub fn classify(
    raw: &RawSnapshot,
    cfg: &Config,
    prio: RulePriorities,
    confirmed_vpns: &HashSet<String>,
) -> Topology {
    let mut topo = Topology {
        neighbours: raw.neighbours.clone(),
        ..Default::default()
    };

    let link_by_index: HashMap<u32, &LinkInfo> = raw.links.iter().map(|l| (l.index, l)).collect();

    let upstream_pats = compile_all(&cfg.upstream_interfaces);
    let fallback_pats = compile_all(&cfg.fallback_interfaces);
    let down_inc_pats = compile_all(&cfg.downstream_include);
    let down_exc_pats = compile_all(&cfg.downstream_exclude);

    let mut tether_rule_iifs: HashSet<&str> = HashSet::new();
    let mut tether_rule_targets: Vec<u32> = Vec::new();
    let mut vpn_rule_tables: HashSet<u32> = HashSet::new();
    let mut default_net_tables: Vec<u32> = Vec::new();

    let default_rule_prio = prio.tethering + 1000;

    for r in &raw.rules_v4 {
        if (r.priority == prio.tethering || r.priority == 21000 || r.priority == 18000)
            && !r.iif_name.is_empty()
            && r.iif_name != "lo"
            && r.action == PolicyAction::ToTable
        {
            tether_rule_iifs.insert(r.iif_name.as_str());
            if r.table > 0 && !tether_rule_targets.contains(&r.table) {
                tether_rule_targets.push(r.table);
            }
        }

        if (11000..=15999).contains(&r.priority)
            && r.has_uid_range
            && r.uid_end > 0
            && r.action == PolicyAction::ToTable
            && r.table > 0
            && r.table != LOCAL_NETWORK_TABLE_ID
            && r.table != 255
        {
            vpn_rule_tables.insert(r.table);
        }

        if (r.priority == default_rule_prio || r.priority == 22000 || r.priority == 19000)
            && r.action == PolicyAction::ToTable
            && r.table >= INTERFACE_TABLE_BASE
            && !default_net_tables.contains(&r.table)
        {
            default_net_tables.push(r.table);
        }
    }

    let mut local_network_links: HashSet<u32> = HashSet::new();
    for rt in &raw.routes_v4 {
        if rt.table == LOCAL_NETWORK_TABLE_ID && rt.link_index > 0 && rt.is_unicast {
            local_network_links.insert(rt.link_index);
        }
    }

    let resolve_upstream = |l: &LinkInfo, source: &str| -> Option<UpstreamInfo> {
        let mut table = find_table_for_link(&raw.routes_v4, l.index);
        if table == 0 {
            let android_tbl = INTERFACE_TABLE_BASE + l.index;
            if vpn_rule_tables.contains(&android_tbl) {
                table = android_tbl;
            }
        }
        if table == 0 {
            return None;
        }
        Some(UpstreamInfo {
            interface: l.name.clone(),
            ifindex: l.index,
            table,
            net_id: find_net_id_for_table(&raw.rules_v4, table),
            has_ipv6: has_ipv6_route_in_table(&raw.routes_v6, table, l.index),
            source: source.to_string(),
        })
    };

    // 1. Primary VPN Upstreams
    let mut seen_upstream: HashSet<String> = HashSet::new();
    if !upstream_pats.is_empty() {
        for pat in &upstream_pats {
            for l in &raw.links {
                if !l.oper_up
                    || l.is_loopback
                    || seen_upstream.contains(&l.name)
                    || !pat.is_match(&l.name)
                {
                    continue;
                }
                if let Some(up) = resolve_upstream(l, "custom") {
                    seen_upstream.insert(l.name.clone());
                    topo.upstreams.push(up);
                }
            }
        }
    } else {
        // Pass A: Interfaces explicitly confirmed as TRANSPORT_VPN by Android dumpsys connectivity
        let mut confirmed_list = Vec::new();
        for l in &raw.links {
            if !l.oper_up
                || l.is_loopback
                || is_ignored_iface_name(&l.name)
                || is_physical_non_vpn_name(&l.name)
                || seen_upstream.contains(&l.name)
                || !confirmed_vpns.contains(&l.name)
            {
                continue;
            }
            if matches_any(&l.name, &down_inc_pats) || tether_rule_iifs.contains(l.name.as_str()) {
                continue;
            }
            if let Some(up) = resolve_upstream(l, "android-vpn") {
                seen_upstream.insert(l.name.clone());
                confirmed_list.push(up);
            }
        }
        confirmed_list.sort_by(compare_upstreams);
        topo.upstreams.extend(confirmed_list);

        // Pass B: Android VPN UID rules (strictly excluding cellular/physical WANs like rmnet_data4!)
        let mut rule_list = Vec::new();
        for &tbl in &vpn_rule_tables {
            let idx = find_link_for_table(&raw.routes_v4, tbl, &link_by_index);
            let Some(&l) = link_by_index.get(&idx) else {
                continue;
            };
            if !l.oper_up
                || l.is_loopback
                || is_ignored_iface_name(&l.name)
                || is_physical_non_vpn_name(&l.name)
                || seen_upstream.contains(&l.name)
            {
                continue;
            }
            if !is_vpn_iface_name(&l.name) && !l.is_point_to_point {
                continue;
            }
            if matches_any(&l.name, &down_inc_pats) || tether_rule_iifs.contains(l.name.as_str()) {
                continue;
            }
            let up = UpstreamInfo {
                interface: l.name.clone(),
                ifindex: l.index,
                table: tbl,
                net_id: find_net_id_for_table(&raw.rules_v4, tbl),
                has_ipv6: has_ipv6_route_in_table(&raw.routes_v6, tbl, l.index),
                source: "android-vpn-rule".to_string(),
            };
            seen_upstream.insert(l.name.clone());
            rule_list.push(up);
        }
        rule_list.sort_by(compare_upstreams);
        topo.upstreams.extend(rule_list);

        // Pass C: UP VPN-named interfaces (catches root-mode Clash/sing-box TUN, wg-quick, Tailscale)
        let mut iface_list = Vec::new();
        for l in &raw.links {
            if !l.oper_up
                || l.is_loopback
                || seen_upstream.contains(&l.name)
                || !is_vpn_iface_name(&l.name)
            {
                continue;
            }
            if matches_any(&l.name, &down_inc_pats) || tether_rule_iifs.contains(l.name.as_str()) {
                continue;
            }
            if let Some(up) = resolve_upstream(l, "vpn-iface") {
                seen_upstream.insert(l.name.clone());
                iface_list.push(up);
            }
        }
        iface_list.sort_by(compare_upstreams);
        topo.upstreams.extend(iface_list);
    }

    // 2. Provisional WAN tables so we never misclassify WAN as downstream
    let mut wan_tables = default_net_tables.clone();
    for t in &tether_rule_targets {
        if !wan_tables.contains(t) {
            wan_tables.push(*t);
        }
    }
    let mut wan_link_indices: HashSet<u32> = HashSet::new();
    for &tbl in &wan_tables {
        let idx = find_link_for_table(&raw.routes_v4, tbl, &link_by_index);
        if idx > 0 {
            wan_link_indices.insert(idx);
        }
    }

    // 3. Active Hotspot / Tethering Downstreams
    let mut seen_downstream: HashSet<String> = HashSet::new();
    for l in &raw.links {
        if !l.oper_up
            || l.is_loopback
            || seen_upstream.contains(&l.name)
            || is_ignored_iface_name(&l.name)
            || is_cellular_wan_name(&l.name)
        {
            continue;
        }
        if matches_any(&l.name, &down_exc_pats) {
            continue;
        }
        let Some((ip4, subnet)) = pick_downstream_ipv4(&l.ipv4_addrs) else {
            continue;
        };

        let reason = if matches_any(&l.name, &down_inc_pats) {
            "custom"
        } else if tether_rule_iifs.contains(l.name.as_str()) {
            "tether-rule"
        } else if local_network_links.contains(&l.index) && !wan_link_indices.contains(&l.index) {
            "local-network"
        } else if is_tether_iface_name(&l.name)
            && is_private_ipv4(ip4)
            && !wan_link_indices.contains(&l.index)
        {
            "tether-iface"
        } else {
            ""
        };
        if reason.is_empty() {
            continue;
        }

        let mut local_net_id = 0u32;
        let mut reply_mark = DAEMON_REPLY_MARK;
        if !local_network_links.contains(&l.index) {
            let nid = find_net_id_for_table(&raw.rules_v4, INTERFACE_TABLE_BASE + l.index);
            if nid > 0 {
                local_net_id = nid;
                reply_mark = android::explicit_net_mark(nid);
            }
        }

        seen_downstream.insert(l.name.clone());
        topo.downstreams.push(DownstreamInfo {
            interface: l.name.clone(),
            ifindex: l.index,
            ipv4: ip4.to_string(),
            subnet,
            local_net_id,
            reply_mark,
            reason: reason.to_string(),
        });
    }
    topo.downstreams
        .sort_by(|a, b| a.interface.cmp(&b.interface));

    // 4. Fallback WAN Upstream
    if !fallback_pats.is_empty() {
        'outer: for pat in &fallback_pats {
            for l in &raw.links {
                if !l.oper_up
                    || l.is_loopback
                    || seen_upstream.contains(&l.name)
                    || seen_downstream.contains(&l.name)
                    || !pat.is_match(&l.name)
                {
                    continue;
                }
                if let Some(up) = resolve_upstream(l, "custom-fallback") {
                    topo.fallback = Some(up);
                    break 'outer;
                }
            }
        }
    } else {
        for &tbl in &wan_tables {
            let idx = find_link_for_table(&raw.routes_v4, tbl, &link_by_index);
            let Some(&l) = link_by_index.get(&idx) else {
                continue;
            };
            if !l.oper_up
                || l.is_loopback
                || seen_upstream.contains(&l.name)
                || seen_downstream.contains(&l.name)
                || is_ignored_iface_name(&l.name)
            {
                continue;
            }
            topo.fallback = Some(UpstreamInfo {
                interface: l.name.clone(),
                ifindex: l.index,
                table: tbl,
                net_id: find_net_id_for_table(&raw.rules_v4, tbl),
                has_ipv6: has_ipv6_route_in_table(&raw.routes_v6, tbl, l.index),
                source: "android-default".to_string(),
            });
            break;
        }
        if topo.fallback.is_none() {
            for l in &raw.links {
                if !l.oper_up
                    || l.is_loopback
                    || seen_upstream.contains(&l.name)
                    || seen_downstream.contains(&l.name)
                    || is_ignored_iface_name(&l.name)
                    || is_vpn_iface_name(&l.name)
                {
                    continue;
                }
                let tbl = find_default_route_table_for_link(&raw.routes_v4, l.index);
                if tbl > 0 {
                    topo.fallback = Some(UpstreamInfo {
                        interface: l.name.clone(),
                        ifindex: l.index,
                        table: tbl,
                        net_id: find_net_id_for_table(&raw.rules_v4, tbl),
                        has_ipv6: has_ipv6_route_in_table(&raw.routes_v6, tbl, l.index),
                        source: "default-route".to_string(),
                    });
                    break;
                }
            }
        }
    }

    // 5. Interface Summary for WebUI / CLI
    for l in &raw.links {
        if l.is_loopback || is_ignored_iface_name(&l.name) {
            continue;
        }
        let mut role = "other";
        let mut table = 0u32;
        let mut net_id = 0u32;
        if let Some(u) = topo.upstreams.iter().find(|u| u.interface == l.name) {
            role = "vpn";
            table = u.table;
            net_id = u.net_id;
        } else if topo
            .fallback
            .as_ref()
            .is_some_and(|f| f.interface == l.name)
        {
            role = "fallback";
            if let Some(f) = &topo.fallback {
                table = f.table;
                net_id = f.net_id;
            }
        } else if seen_downstream.contains(&l.name) {
            role = "downstream";
        }
        let ipv4 = l.ipv4_addrs.iter().map(IpNet4::display_addr).collect();
        let ipv6 = l
            .ipv6_addrs
            .iter()
            .filter(|a| (a.ip.segments()[0] & 0xffc0) != 0xfe80)
            .map(IpNet6::display_addr)
            .collect();
        topo.interfaces.push(InterfaceSummary {
            name: l.name.clone(),
            ifindex: l.index,
            up: l.oper_up,
            mtu: l.mtu,
            ipv4,
            ipv6,
            role: role.to_string(),
            table,
            net_id,
        });
    }
    topo.interfaces.sort_by(|a, b| a.name.cmp(&b.name));

    topo
}

fn find_table_for_link(routes: &[RouteInfo], ifindex: u32) -> u32 {
    let android_tbl = INTERFACE_TABLE_BASE + ifindex;
    let mut has_android_tbl = false;
    for rt in routes {
        if rt.link_index != ifindex || !rt.is_unicast {
            continue;
        }
        if rt.table == android_tbl {
            has_android_tbl = true;
            if rt.dst_prefix_len <= 1 {
                return android_tbl;
            }
        }
    }
    if has_android_tbl {
        return android_tbl;
    }
    let def_tbl = find_default_route_table_for_link(routes, ifindex);
    if def_tbl > 0 {
        return def_tbl;
    }
    for rt in routes {
        if rt.link_index == ifindex
            && rt.is_unicast
            && rt.table > 0
            && rt.table != 255
            && rt.table != LOCAL_NETWORK_TABLE_ID
        {
            return rt.table;
        }
    }
    0
}

fn find_default_route_table_for_link(routes: &[RouteInfo], ifindex: u32) -> u32 {
    for rt in routes {
        if rt.link_index != ifindex || !rt.is_unicast {
            continue;
        }
        if rt.table == 0 || rt.table == 255 || rt.table == LOCAL_NETWORK_TABLE_ID {
            continue;
        }
        if rt.dst_prefix_len <= 1 {
            return rt.table;
        }
    }
    0
}

fn find_link_for_table(
    routes: &[RouteInfo],
    table: u32,
    links: &HashMap<u32, &LinkInfo>,
) -> u32 {
    for rt in routes {
        if rt.table == table
            && rt.link_index > 0
            && rt.is_unicast
            && rt.dst_prefix_len <= 1
            && links.contains_key(&rt.link_index)
        {
            return rt.link_index;
        }
    }
    if table >= INTERFACE_TABLE_BASE {
        let idx = table - INTERFACE_TABLE_BASE;
        if links.contains_key(&idx) {
            return idx;
        }
    }
    for rt in routes {
        if rt.table == table
            && rt.link_index > 0
            && rt.is_unicast
            && links.contains_key(&rt.link_index)
        {
            return rt.link_index;
        }
    }
    0
}

fn find_net_id_for_table(rules: &[RuleInfo], table: u32) -> u32 {
    for r in rules {
        if r.table != table || r.action != PolicyAction::ToTable || !r.has_mask {
            continue;
        }
        if (r.mask & FWMARK_NET_ID_MASK) == FWMARK_NET_ID_MASK {
            let nid = r.mark & FWMARK_NET_ID_MASK;
            if nid > 0 && nid != LOCAL_NET_ID {
                return nid;
            }
        }
    }
    0
}

fn has_ipv6_route_in_table(routes6: &[RouteInfo], table: u32, ifindex: u32) -> bool {
    routes6.iter().any(|rt| {
        rt.table == table && rt.link_index == ifindex && rt.is_unicast && rt.dst_prefix_len <= 1
    })
}

fn pick_downstream_ipv4(addrs: &[IpNet4]) -> Option<(Ipv4Addr, String)> {
    for a in addrs {
        if a.ip.is_loopback() || a.ip.is_unspecified() || a.prefix_len == 0 || a.prefix_len >= 32 {
            continue;
        }
        return Some((a.ip, a.network_cidr()));
    }
    None
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn compare_upstreams(a: &UpstreamInfo, b: &UpstreamInfo) -> std::cmp::Ordering {
    fn rank(name: &str) -> u8 {
        if name.starts_with("tun") {
            0
        } else if name.starts_with("wg") {
            1
        } else if name.starts_with("ppp") {
            2
        } else if name.starts_with("xfrm") || name.starts_with("ipsec") {
            3
        } else {
            4
        }
    }
    rank(&a.interface)
        .cmp(&rank(&b.interface))
        .then_with(|| a.interface.cmp(&b.interface))
}

fn compile_all(patterns: &[String]) -> Vec<Regex> {
    patterns
        .iter()
        .filter_map(|p| config::compile_pattern(p).ok())
        .collect()
}

fn matches_any(s: &str, pats: &[Regex]) -> bool {
    pats.iter().any(|re| re.is_match(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net4(ip: &str, prefix_len: u8) -> IpNet4 {
        IpNet4 {
            ip: ip.parse().unwrap(),
            prefix_len,
        }
    }

    #[test]
    fn android17_ignores_cellular_slice_rmnet_data4_as_vpn() {
        // Exact reproduction of real Android 17 (SDK 37) Qualcomm 5G device from screenshot:
        // rmnet_data4 has a UID-range policy rule in 11000..=15999 (5G IMS/slice) and must NOT be a VPN.
        let raw = RawSnapshot {
            links: vec![
                LinkInfo {
                    index: 23,
                    name: "rmnet_data3".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: false,
                    mtu: 1500,
                    ipv4_addrs: vec![net4("10.1.2.3", 24)],
                    ipv6_addrs: vec![],
                },
                LinkInfo {
                    index: 49,
                    name: "rmnet_data4".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: false,
                    mtu: 1500,
                    ipv4_addrs: vec![net4("10.9.8.7", 24)],
                    ipv6_addrs: vec![],
                },
                LinkInfo {
                    index: 57,
                    name: "tun0".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: true,
                    mtu: 9000,
                    ipv4_addrs: vec![net4("172.19.0.1", 30)],
                    ipv6_addrs: vec![],
                },
                LinkInfo {
                    index: 60,
                    name: "wlan2".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: false,
                    mtu: 1500,
                    ipv4_addrs: vec![net4("10.145.54.226", 24)],
                    ipv6_addrs: vec![],
                },
            ],
            rules_v4: vec![
                // Cellular 5G slice/IMS UID rule on rmnet_data4 (table 1049, netId 100)
                RuleInfo {
                    family: Family::V4,
                    priority: 12500,
                    table: 1049,
                    action: PolicyAction::ToTable,
                    mark: 0,
                    mask: 0,
                    has_mask: false,
                    iif_name: String::new(),
                    oif_name: String::new(),
                    uid_start: 10000,
                    uid_end: 19999,
                    has_uid_range: true,
                    invert: false,
                },
                // Real VPN UID rule on tun0 (table 1057, netId 107)
                RuleInfo {
                    family: Family::V4,
                    priority: 12000,
                    table: 1057,
                    action: PolicyAction::ToTable,
                    mark: 0,
                    mask: 0,
                    has_mask: false,
                    iif_name: String::new(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 99999,
                    has_uid_range: true,
                    invert: false,
                },
                RuleInfo {
                    family: Family::V4,
                    priority: 13000,
                    table: 1057,
                    action: PolicyAction::ToTable,
                    mark: 0x1006b,
                    mask: 0x1ffff,
                    has_mask: true,
                    iif_name: String::new(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 0,
                    has_uid_range: false,
                    invert: false,
                },
                // Default cellular rmnet_data3 (table 1023)
                RuleInfo {
                    family: Family::V4,
                    priority: 22000,
                    table: 1023,
                    action: PolicyAction::ToTable,
                    mark: 0,
                    mask: 0,
                    has_mask: false,
                    iif_name: String::new(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 0,
                    has_uid_range: false,
                    invert: false,
                },
                // Android 17 PHYSICAL_LOCAL explicit rule for wlan2 (netId 103 = 0x67, table 1060)
                RuleInfo {
                    family: Family::V4,
                    priority: 13000,
                    table: 1060,
                    action: PolicyAction::ToTable,
                    mark: 0x10067,
                    mask: 0x1ffff,
                    has_mask: true,
                    iif_name: String::new(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 0,
                    has_uid_range: false,
                    invert: false,
                },
                // Tethering rule wlan2 -> rmnet_data3
                RuleInfo {
                    family: Family::V4,
                    priority: 21000,
                    table: 1023,
                    action: PolicyAction::ToTable,
                    mark: 0,
                    mask: 0,
                    has_mask: false,
                    iif_name: "wlan2".into(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 0,
                    has_uid_range: false,
                    invert: false,
                },
            ],
            rules_v6: vec![],
            routes_v4: vec![
                RouteInfo {
                    table: 1023,
                    link_index: 23,
                    dst_prefix_len: 0,
                    is_unicast: true,
                },
                RouteInfo {
                    table: 1049,
                    link_index: 49,
                    dst_prefix_len: 0,
                    is_unicast: true,
                },
                RouteInfo {
                    table: 1057,
                    link_index: 57,
                    dst_prefix_len: 0,
                    is_unicast: true,
                },
            ],
            routes_v6: vec![],
            neighbours: vec![],
        };

        let topo = classify(&raw, &Config::default(), RulePriorities::for_sdk(37), &HashSet::new());

        assert_eq!(topo.upstreams.len(), 1, "must ONLY detect tun0, not rmnet_data4: {:?}", topo.upstreams);
        assert_eq!(topo.upstreams[0].interface, "tun0");
        assert_eq!(topo.upstreams[0].table, 1057);
        assert_eq!(topo.upstreams[0].net_id, 107);

        assert_eq!(topo.fallback.as_ref().unwrap().interface, "rmnet_data3");
        assert_eq!(topo.downstreams.len(), 1);
        assert_eq!(topo.downstreams[0].interface, "wlan2");
        assert_eq!(topo.downstreams[0].subnet, "10.145.54.0/24");
        assert_eq!(topo.downstreams[0].reply_mark, android::explicit_net_mark(103));
    }

    #[test]
    fn root_mode_wireguard_and_custom_exclude() {
        let raw = RawSnapshot {
            links: vec![
                LinkInfo {
                    index: 30,
                    name: "wg0".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: true,
                    mtu: 1420,
                    ipv4_addrs: vec![net4("10.66.66.2", 32)],
                    ipv6_addrs: vec![],
                },
                LinkInfo {
                    index: 28,
                    name: "ap0".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: false,
                    mtu: 1500,
                    ipv4_addrs: vec![net4("192.168.43.1", 24)],
                    ipv6_addrs: vec![],
                },
                LinkInfo {
                    index: 29,
                    name: "rndis0".into(),
                    oper_up: true,
                    is_loopback: false,
                    is_point_to_point: false,
                    mtu: 1500,
                    ipv4_addrs: vec![net4("192.168.42.129", 24)],
                    ipv6_addrs: vec![],
                },
            ],
            rules_v4: vec![
                RuleInfo {
                    family: Family::V4,
                    priority: 21000,
                    table: 1010,
                    action: PolicyAction::ToTable,
                    mark: 0,
                    mask: 0,
                    has_mask: false,
                    iif_name: "ap0".into(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 0,
                    has_uid_range: false,
                    invert: false,
                },
                RuleInfo {
                    family: Family::V4,
                    priority: 21000,
                    table: 1010,
                    action: PolicyAction::ToTable,
                    mark: 0,
                    mask: 0,
                    has_mask: false,
                    iif_name: "rndis0".into(),
                    oif_name: String::new(),
                    uid_start: 0,
                    uid_end: 0,
                    has_uid_range: false,
                    invert: false,
                },
            ],
            rules_v6: vec![],
            routes_v4: vec![RouteInfo {
                table: 51820,
                link_index: 30,
                dst_prefix_len: 0,
                is_unicast: true,
            }],
            routes_v6: vec![],
            neighbours: vec![],
        };

        let mut cfg = Config::default();
        cfg.downstream_exclude = vec!["rndis*".into()];

        let topo = classify(&raw, &cfg, RulePriorities::for_sdk(35), &HashSet::new());
        assert_eq!(topo.upstreams.len(), 1);
        assert_eq!(topo.upstreams[0].interface, "wg0");
        assert_eq!(topo.upstreams[0].table, 51820);
        assert_eq!(topo.downstreams.len(), 1);
        assert_eq!(topo.downstreams[0].interface, "ap0");
    }

    #[test]
    fn marked_rule_matching_and_iface_prefixes() {
        let plain = DesiredRule::new(Family::V4, 20700, "wlan2", 1083, PolicyAction::ToTable);
        let marked = DesiredRule::new(Family::V4, 20650, "wlan2", 1024, PolicyAction::ToTable)
            .with_mark(android::BYPASS_MARK, android::BYPASS_MARK);

        let r_marked = RuleInfo {
            family: Family::V4,
            priority: 20650,
            table: 1024,
            action: PolicyAction::ToTable,
            mark: android::BYPASS_MARK,
            mask: android::BYPASS_MARK,
            has_mask: true,
            iif_name: "wlan2".into(),
            oif_name: String::new(),
            uid_start: 0,
            uid_end: 0,
            has_uid_range: false,
            invert: false,
        };
        let r_unmarked = RuleInfo {
            priority: 20700,
            table: 1083,
            mark: 0,
            mask: 0,
            has_mask: false,
            ..r_marked.clone()
        };
        assert!(marked.matches(&r_marked));
        assert!(!marked.matches(&r_unmarked));
        assert!(plain.matches(&r_unmarked));
        assert!(!plain.matches(&r_marked));

        assert!(is_vpn_iface_name("tun0"));
        assert!(is_vpn_iface_name("awg0"));
        assert!(is_vpn_iface_name("warp0"));
        assert!(is_vpn_iface_name("mullvad0"));
        assert!(is_vpn_iface_name("nordlynx"));
        assert!(!is_vpn_iface_name("tunl0"));
        assert!(is_ignored_iface_name("tunl0"));
        assert!(is_ignored_iface_name("ip_vti0"));
        assert!(is_ignored_iface_name("ip6gre0"));
    }
}

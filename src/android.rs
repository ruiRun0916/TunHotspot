use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use regex_lite::Regex;
use tokio::process::Command;
use tokio::time;

// AOSP Fwmark bits (system/netd/include/Fwmark.h)
pub const FWMARK_EXPLICITLY_SELECTED: u32 = 0x0001_0000;
pub const FWMARK_PROTECTED_FROM_VPN: u32 = 0x0002_0000;
pub const FWMARK_NET_ID_MASK: u32 = 0x0000_FFFF;

pub const LOCAL_NET_ID: u32 = 99;
pub const LOCAL_NETWORK_TABLE_ID: u32 = 97;
pub const INTERFACE_TABLE_BASE: u32 = 1000;

/// Selects Android local_network (netId 99) while bypassing VPN UID rules.
pub const DAEMON_REPLY_MARK: u32 =
    FWMARK_PROTECTED_FROM_VPN | FWMARK_EXPLICITLY_SELECTED | LOCAL_NET_ID;

pub fn explicit_net_mark(net_id: u32) -> u32 {
    FWMARK_PROTECTED_FROM_VPN | FWMARK_EXPLICITLY_SELECTED | (net_id & FWMARK_NET_ID_MASK)
}

/// fwmark bit set (mangle PREROUTING, by client MAC) on packets from hotspot clients that
/// should bypass the tunnel. Bit 26 is outside netd's Fwmark layout (bits 0-20).
pub const BYPASS_MARK: u32 = 0x0400_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RulePriorities {
    pub local_network: u32,
    pub bypass: u32,
    pub primary: u32,
    pub fallback: u32,
    pub disable_system: u32,
    pub tethering: u32,
}

impl RulePriorities {
    pub fn for_sdk(sdk: i32) -> Self {
        if sdk > 0 && sdk < 31 {
            Self {
                local_network: 17000,
                bypass: 17650,
                primary: 17700,
                fallback: 17800,
                disable_system: 17900,
                tethering: 18000,
            }
        } else {
            Self {
                local_network: 20000,
                bypass: 20650,
                primary: 20700,
                fallback: 20800,
                disable_system: 20900,
                tethering: 21000,
            }
        }
    }
}

pub const ALL_MANAGED_PRIORITIES: [u32; 8] =
    [17650, 17700, 17800, 17900, 20650, 20700, 20800, 20900];

/// Reads the kernel connection-tracking fill level (count, max), if available.
pub fn conntrack_usage() -> Option<(u64, u64)> {
    let read = |p: &str| -> Option<u64> { fs::read_to_string(p).ok()?.trim().parse().ok() };
    let count = read("/proc/sys/net/netfilter/nf_conntrack_count")?;
    let max = read("/proc/sys/net/netfilter/nf_conntrack_max")?;
    Some((count, max))
}

pub fn is_android() -> bool {
    Path::new("/system/bin/getprop").exists()
}

pub fn resolve_binary(preferred: &str, fallback: &str) -> String {
    if Path::new(preferred).exists() {
        return preferred.to_string();
    }
    fallback.to_string()
}

pub async fn run_cmd_capture(bin: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let fut = Command::new(bin).args(args).output();
    let out = time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("{bin} timed out"))?
        .map_err(|e| format!("{bin}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "{bin} exited with {}: {} {}",
            out.status,
            stdout.trim(),
            stderr.trim()
        ))
    }
}

pub async fn get_prop(key: &str) -> String {
    if !is_android() {
        return String::new();
    }
    let bin = resolve_binary("/system/bin/getprop", "getprop");
    run_cmd_capture(&bin, &[key], Duration::from_secs(3))
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn detect_sdk_level() -> i32 {
    let prop = get_prop("ro.build.version.sdk").await;
    if let Ok(v) = prop.parse::<i32>() {
        if v > 0 {
            return v;
        }
    }
    for path in ["/system/build.prop", "/vendor/build.prop"] {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                if let Some(val) = line.strip_prefix("ro.build.version.sdk=") {
                    if let Ok(v) = val.trim().parse::<i32>() {
                        if v > 0 {
                            return v;
                        }
                    }
                }
            }
        }
    }
    0
}

pub async fn wait_boot_completed() {
    if !is_android() {
        return;
    }
    for _ in 0..90 {
        if get_prop("sys.boot_completed").await == "1" {
            return;
        }
        time::sleep(Duration::from_secs(1)).await;
    }
}

pub fn protect_oom() -> std::io::Result<()> {
    fs::write("/proc/self/oom_score_adj", "-900\n")
}

/// Reads current process Resident Set Size (VmRSS) in KiB from /proc/self/status.
pub fn current_rss_kb() -> u64 {
    let Ok(content) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(kb) = tok.parse::<u64>() {
                    return kb;
                }
            }
        }
    }
    0
}

pub async fn get_tether_offload_disabled() -> Result<bool, String> {
    let bin = resolve_binary("/system/bin/settings", "settings");
    let out = run_cmd_capture(
        &bin,
        &["get", "global", "tether_offload_disabled"],
        Duration::from_secs(5),
    )
    .await?;
    Ok(out.trim() == "1")
}

pub async fn set_tether_offload_disabled(disabled: bool) -> Result<(), String> {
    let bin = resolve_binary("/system/bin/settings", "settings");
    let val = if disabled { "1" } else { "0" };
    run_cmd_capture(
        &bin,
        &["put", "global", "tether_offload_disabled", val],
        Duration::from_secs(5),
    )
    .await?;
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredDns {
    pub servers: Vec<String>,
    pub net_id: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ConnectivityInfo {
    pub vpn_interfaces: HashSet<String>,
    pub dns_by_iface: HashMap<String, DiscoveredDns>,
}

/// Queries `dumpsys connectivity` once to discover both TRANSPORT_VPN interfaces
/// (preventing false positives like cellular 5G slices `rmnet_data4`) and each
/// interface's configured DNS addresses (including Clash/sing-box Fake-IP DNS).
pub async fn query_connectivity() -> ConnectivityInfo {
    if !is_android() {
        return ConnectivityInfo::default();
    }
    let bin = resolve_binary("/system/bin/dumpsys", "dumpsys");
    match run_cmd_capture(&bin, &["connectivity"], Duration::from_secs(4)).await {
        Ok(out) => parse_dumpsys_connectivity(&out),
        Err(_) => ConnectivityInfo::default(),
    }
}

pub async fn discover_dns_resolver(net_id: u32) -> Vec<String> {
    if net_id == 0 || !is_android() {
        return Vec::new();
    }
    let bin = resolve_binary("/system/bin/dumpsys", "dumpsys");
    match run_cmd_capture(&bin, &["dnsresolver"], Duration::from_secs(4)).await {
        Ok(out) => parse_dumpsys_dnsresolver(&out, net_id),
        Err(_) => Vec::new(),
    }
}

pub fn parse_dumpsys_connectivity(output: &str) -> ConnectivityInfo {
    let re_iface = Regex::new(r"InterfaceName:\s*([A-Za-z0-9_.-]+)").unwrap();
    let re_dns = Regex::new(r"DnsAddresses:\s*\[([^\]]*)\]").unwrap();
    let re_netid =
        Regex::new(r"(?:network\{(\d+)\}|netId[=:\s]+(\d+)|Network\s*\[(\d+)\]|NetworkAgentInfo\{[^\n]*?\[(\d+)\])")
            .unwrap();

    let mut info = ConnectivityInfo::default();
    let lines: Vec<&str> = output.lines().collect();

    let mut current_net_id: u32 = 0;
    let mut current_is_vpn = false;

    for (i, line) in lines.iter().enumerate() {
        if line.contains("NetworkAgentInfo") {
            current_net_id = extract_net_id(&re_netid, line);
            current_is_vpn = line_indicates_vpn(line);
        } else {
            if line.contains("netId=") || line.contains("NetId:") {
                let nid = extract_net_id(&re_netid, line);
                if nid > 0 {
                    current_net_id = nid;
                }
            }
            if line.contains("NOT_VPN") {
                current_is_vpn = false;
            } else if line_indicates_vpn(line) {
                current_is_vpn = true;
            }
        }

        if !line.contains("InterfaceName:") {
            continue;
        }
        let Some(cap) = re_iface.captures(line) else {
            continue;
        };
        let iface = cap[1].to_string();

        // Collect LinkProperties chunk (single line or spanning next few lines)
        let mut chunk = (*line).to_string();
        if !chunk.contains("DnsAddresses:") {
            for next in lines.iter().skip(i + 1).take(6) {
                chunk.push(' ');
                chunk.push_str(next);
                if next.contains("DnsAddresses:") {
                    break;
                }
            }
        }

        let line_is_vpn = !line.contains("NOT_VPN")
            && (current_is_vpn || line_indicates_vpn(line) || line_indicates_vpn(&chunk));
        if line_is_vpn {
            info.vpn_interfaces.insert(iface.clone());
        }

        let line_nid = extract_net_id(&re_netid, line);
        let net_id = if line_nid > 0 {
            line_nid
        } else {
            current_net_id
        };

        let mut v4_servers = Vec::new();
        let mut v6_servers = Vec::new();
        if let Some(dm) = re_dns.captures(&chunk) {
            for tok in dm[1].split(',') {
                if let Some(ip) = parse_java_inet_addr(tok) {
                    if is_usable_dns_ip(ip) {
                        let addr = SocketAddr::new(ip, 53).to_string();
                        if ip.is_ipv4() {
                            if !v4_servers.contains(&addr) {
                                v4_servers.push(addr);
                            }
                        } else if !v6_servers.contains(&addr) {
                            v6_servers.push(addr);
                        }
                    }
                }
            }
        }

        let entry = info.dns_by_iface.entry(iface).or_default();
        if entry.net_id == 0 && net_id > 0 {
            entry.net_id = net_id;
        }
        for s in v4_servers.into_iter().chain(v6_servers) {
            if !entry.servers.contains(&s) {
                entry.servers.push(s);
            }
        }
    }

    info
}

pub fn parse_dumpsys_dnsresolver(output: &str, target_net_id: u32) -> Vec<String> {
    if target_net_id == 0 {
        return Vec::new();
    }
    let re_net = Regex::new(r"^\s*NetId:\s*(\d+)").unwrap();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut in_target = false;
    let mut in_servers = false;

    for line in output.lines() {
        if let Some(cap) = re_net.captures(line) {
            let id = cap[1].parse::<u32>().unwrap_or(0);
            in_target = id == target_net_id;
            in_servers = false;
            continue;
        }
        if !in_target {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("DNS servers:") {
            in_servers = true;
            continue;
        }
        if in_servers {
            if trimmed.is_empty()
                || (trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err() && !trimmed.starts_with('['))
            {
                in_servers = false;
                continue;
            }
            let ip = parse_java_inet_addr(trimmed)
                .or_else(|| trimmed.split_whitespace().next().and_then(parse_java_inet_addr));
            if let Some(ip) = ip {
                if is_usable_dns_ip(ip) {
                    let addr = SocketAddr::new(ip, 53).to_string();
                    if ip.is_ipv4() {
                        if !v4.contains(&addr) {
                            v4.push(addr);
                        }
                    } else if !v6.contains(&addr) {
                        v6.push(addr);
                    }
                }
            }
        }
    }

    v4.extend(v6);
    v4
}

fn line_indicates_vpn(s: &str) -> bool {
    if s.contains("NOT_VPN") {
        return false;
    }
    s.contains("TRANSPORT_VPN")
        || s.contains("Transports: VPN")
        || s.contains("Transports: CELLULAR|VPN")
        || s.contains("Transports: WIFI|VPN")
        || s.contains("ni{VPN[")
}

fn extract_net_id(re: &Regex, line: &str) -> u32 {
    if let Some(cap) = re.captures(line) {
        for idx in 1..cap.len() {
            if let Some(m) = cap.get(idx) {
                if let Ok(v) = m.as_str().parse::<u32>() {
                    if v > 0 && v <= 65535 {
                        return v;
                    }
                }
            }
        }
    }
    0
}

fn parse_java_inet_addr(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if let Some(idx) = s.rfind('/') {
        s = &s[idx + 1..];
    }
    if let Some(idx) = s.find('%') {
        s = &s[..idx];
    }
    s.trim().parse::<IpAddr>().ok()
}

fn is_usable_dns_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

pub fn read_dhcp_leases() -> HashMap<String, String> {
    let mut hosts = HashMap::new();
    for path in [
        "/data/misc/apexdata/com.android.tethering/misc/dhcp/dnsmasq.leases",
        "/data/misc/dhcp/dnsmasq.leases",
        "/data/misc/net/dnsmasq.leases",
    ] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 {
                let mac = fields[1].to_ascii_lowercase();
                let host = fields[3];
                if !host.is_empty() && host != "*" {
                    hosts.insert(mac, host.to_string());
                }
            }
        }
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_connectivity_detects_vpn_and_dns() {
        let fixture = r#"
Active default network: 121
Current Networks:
  NetworkAgentInfo{network{121}  handle{520093696000}  ni{WIFI[] - CONNECTED} nc{[ Transports: WIFI Capabilities: NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED ]} lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.50/24 ] DnsAddresses: [ /192.168.1.1 ]}}
  NetworkAgentInfo{network{103}  handle{442381635597}  ni{MOBILE[] - CONNECTED} nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED ]} lp{{InterfaceName: rmnet_data3 LinkAddresses: [ 10.1.2.3/24 ] DnsAddresses: [ /223.5.5.5 ] Domains: null MTU: 1500}}
  NetworkAgentInfo{network{100}  handle{429496729600}  ni{MOBILE_IMS[] - CONNECTED} nc{[ Transports: CELLULAR Capabilities: IMS&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} lp{{InterfaceName: rmnet_data4 LinkAddresses: [ 10.9.8.7/24 ] DnsAddresses: [ ]}}
  NetworkAgentInfo{network{107}  handle{463856472077}  ni{VPN[] - CONNECTED} nc{[ Transports: VPN Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED ]}
    netId=107
    LinkProperties: {InterfaceName: tun0 LinkAddresses: [ 172.19.0.1/30,fdfe:dcba:9876::1/126 ] DnsAddresses: [ /172.19.0.2, /fdfe:dcba:9876::2, /127.0.0.1 ] Domains: null MTU: 9000}
"#;
        let info = parse_dumpsys_connectivity(fixture);
        assert!(info.vpn_interfaces.contains("tun0"));
        assert!(!info.vpn_interfaces.contains("wlan0"));
        assert!(!info.vpn_interfaces.contains("rmnet_data4"));
        assert!(!info.vpn_interfaces.contains("rmnet_data3"));

        let tun_dns = info.dns_by_iface.get("tun0").expect("tun0 dns");
        assert_eq!(tun_dns.net_id, 107);
        assert_eq!(
            tun_dns.servers,
            vec!["172.19.0.2:53", "[fdfe:dcba:9876::2]:53"]
        );
    }

    #[test]
    fn parse_dnsresolver_fixture() {
        let fixture = r#"
NetId: 103
  DNS servers: size=1
    192.168.1.1

NetId: 107
  DNS servers: size=2
    198.18.0.2
    1.1.1.1
  Search domains: size=0
"#;
        assert_eq!(
            parse_dumpsys_dnsresolver(fixture, 107),
            vec!["198.18.0.2:53", "1.1.1.1:53"]
        );
    }
}

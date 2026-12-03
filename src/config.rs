use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

pub const DEFAULT_DATA_DIR: &str = "/data/adb/vpnhotspot";
pub const IPV6_MODE_BLOCK: &str = "block";
pub const IPV6_MODE_NAT66: &str = "nat66";
pub const IPV6_MODE_SYSTEM: &str = "system";

pub const DEFAULT_FAKE_IP_TTL: u32 = 10;
pub const DEFAULT_VPN_GRACE_SECONDS: u64 = 3;
pub const MAX_VPN_GRACE_SECONDS: u64 = 30;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub hijack_all: bool,
    pub upstream_servers: Vec<String>,
    pub fallback_servers: Vec<String>,
    pub timeout_ms: u64,
    /// Clamp TTL of Fake-IP answers (198.18.0.0/15, fc00::/18) returned to hotspot
    /// clients, so they re-resolve quickly after the proxy app restarts. 0 = off.
    pub fake_ip_ttl: u32,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hijack_all: false,
            upstream_servers: Vec::new(),
            fallback_servers: vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()],
            timeout_ms: 3000,
            fake_ip_ttl: DEFAULT_FAKE_IP_TTL,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    pub leak_protection: bool,
    pub disable_tether_offload: bool,
    pub ipv6_mode: String,
    pub clamp_mss: bool,
    pub upstream_interfaces: Vec<String>,
    pub fallback_interfaces: Vec<String>,
    pub downstream_include: Vec<String>,
    pub downstream_exclude: Vec<String>,
    pub blocked_macs: Vec<String>,
    /// Hotspot clients (MAC) that bypass the tunnel and go straight out via the fallback WAN.
    pub bypass_macs: Vec<String>,
    /// After the VPN disappears, keep hotspot traffic blocked for this many seconds before
    /// falling back to the plain network (avoids leaks/stuck flows on quick reconnects). 0 = off.
    pub vpn_grace_seconds: u64,
    /// Drop stale conntrack entries of hotspot clients whenever the egress path changes.
    pub flush_conntrack: bool,
    /// Rewrite outgoing TTL of hotspot client packets to this value (needs xt_TTL). 0 = off.
    pub ttl_fix: u8,
    /// Show live status in the KernelSU / Magisk module list (module.prop description).
    pub module_status: bool,
    pub dns: DnsConfig,
    pub log_level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            leak_protection: false,
            disable_tether_offload: true,
            ipv6_mode: IPV6_MODE_BLOCK.to_string(),
            clamp_mss: true,
            upstream_interfaces: Vec::new(),
            fallback_interfaces: Vec::new(),
            downstream_include: Vec::new(),
            downstream_exclude: Vec::new(),
            blocked_macs: Vec::new(),
            bypass_macs: Vec::new(),
            vpn_grace_seconds: DEFAULT_VPN_GRACE_SECONDS,
            flush_conntrack: true,
            ttl_fix: 0,
            module_status: true,
            dns: DnsConfig::default(),
            log_level: "info".to_string(),
        }
    }
}

impl Config {
    pub fn normalize_and_validate(&mut self) -> Result<(), String> {
        if self.ipv6_mode.trim().is_empty() {
            self.ipv6_mode = IPV6_MODE_BLOCK.to_string();
        } else {
            self.ipv6_mode = self.ipv6_mode.trim().to_ascii_lowercase();
        }
        match self.ipv6_mode.as_str() {
            IPV6_MODE_BLOCK | IPV6_MODE_NAT66 | IPV6_MODE_SYSTEM => {}
            other => {
                return Err(format!(
                    "invalid ipv6_mode {other:?} (expected block, nat66, or system)"
                ));
            }
        }

        if self.log_level.trim().is_empty() {
            self.log_level = "info".to_string();
        } else {
            self.log_level = self.log_level.trim().to_ascii_lowercase();
        }
        match self.log_level.as_str() {
            "debug" | "info" | "warn" | "error" => {}
            other => {
                return Err(format!(
                    "invalid log_level {other:?} (expected debug, info, warn, or error)"
                ));
            }
        }

        self.upstream_interfaces =
            clean_patterns("upstream_interfaces", &self.upstream_interfaces)?;
        self.fallback_interfaces =
            clean_patterns("fallback_interfaces", &self.fallback_interfaces)?;
        self.downstream_include = clean_patterns("downstream_include", &self.downstream_include)?;
        self.downstream_exclude = clean_patterns("downstream_exclude", &self.downstream_exclude)?;

        let mut macs = Vec::with_capacity(self.blocked_macs.len());
        for raw in &self.blocked_macs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_mac(trimmed)?;
            if !macs.contains(&norm) {
                macs.push(norm);
            }
        }
        macs.sort();
        self.blocked_macs = macs;

        let mut bypass = Vec::with_capacity(self.bypass_macs.len());
        for raw in &self.bypass_macs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_mac(trimmed)?;
            if !bypass.contains(&norm) {
                bypass.push(norm);
            }
        }
        bypass.sort();
        self.bypass_macs = bypass;

        if self.vpn_grace_seconds > MAX_VPN_GRACE_SECONDS {
            self.vpn_grace_seconds = MAX_VPN_GRACE_SECONDS;
        }
        if self.dns.fake_ip_ttl > 3600 {
            self.dns.fake_ip_ttl = 3600;
        }

        if self.dns.timeout_ms == 0 {
            self.dns.timeout_ms = 3000;
        } else if self.dns.timeout_ms < 500 {
            self.dns.timeout_ms = 500;
        } else if self.dns.timeout_ms > 30_000 {
            self.dns.timeout_ms = 30_000;
        }

        self.dns.upstream_servers =
            clean_dns_servers("dns.upstream_servers", &self.dns.upstream_servers)?;
        self.dns.fallback_servers =
            clean_dns_servers("dns.fallback_servers", &self.dns.fallback_servers)?;
        if self.dns.fallback_servers.is_empty() {
            self.dns.fallback_servers = vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()];
        }

        Ok(())
    }
}

pub fn normalize_mac(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let sep = if s.contains(':') {
        ':'
    } else if s.contains('-') {
        '-'
    } else {
        return Err(format!("invalid MAC address {raw:?}"));
    };
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address {raw:?}"));
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(format!("invalid MAC address {raw:?}"));
        }
        bytes[i] = u8::from_str_radix(part, 16)
            .map_err(|_| format!("invalid MAC address {raw:?}"))?;
    }
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

pub fn compile_pattern(pattern: &str) -> Result<Regex, String> {
    if let Some(re) = pattern.strip_prefix("re:") {
        return Regex::new(re).map_err(|e| e.to_string());
    }
    if pattern
        .chars()
        .any(|c| matches!(c, '^' | '$' | '[' | ']' | '(' | ')' | '+' | '?' | '{' | '}' | '|' | '\\'))
    {
        return Regex::new(pattern).map_err(|e| e.to_string());
    }
    let mut out = String::with_capacity(pattern.len() + 4);
    out.push('^');
    for ch in pattern.chars() {
        if ch == '*' {
            out.push_str(".*");
        } else {
            out.push_str(&regex_lite::escape(&ch.to_string()));
        }
    }
    out.push('$');
    Regex::new(&out).map_err(|e| e.to_string())
}

fn clean_patterns(field: &str, values: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        compile_pattern(trimmed).map_err(|e| format!("{field} pattern {trimmed:?}: {e}"))?;
        let owned = trimmed.to_string();
        if !out.contains(&owned) {
            out.push(owned);
        }
    }
    Ok(out)
}

pub fn normalize_dns_addr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53).to_string());
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(format!("invalid DNS port in {raw:?}"));
        }
        return Ok(sa.to_string());
    }
    Err(format!(
        "invalid DNS server {raw:?} (expected IP or IP:port)"
    ))
}

fn clean_dns_servers(field: &str, values: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_dns_addr(trimmed).map_err(|e| format!("{field}: {e}"))?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub fn load(path: &Path) -> Result<Config, String> {
    match fs::read_to_string(path) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Ok(Config::default());
            }
            let mut cfg: Config = serde_json::from_str(&text)
                .map_err(|e| format!("parse config {}: {e}", path.display()))?;
            cfg.normalize_and_validate()?;
            Ok(cfg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("read config {}: {e}", path.display())),
    }
}

pub fn save(path: &Path, cfg: &Config) -> Result<(), String> {
    let mut normalized = cfg.clone();
    normalized.normalize_and_validate()?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(&normalized)
        .map_err(|e| format!("serialize config: {e}"))?;
    json.push('\n');

    let tmp = path.with_extension("json.tmp");
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("open temp config {}: {e}", tmp.display()))?;
    if let Err(e) = f.write_all(json.as_bytes()).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp config {}: {e}", tmp.display()));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename config {}: {e}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("vpnhs_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.json");

        let mut cfg = load(&path).expect("missing file yields default");
        assert!(cfg.enabled);
        assert!(!cfg.leak_protection);
        assert_eq!(cfg.ipv6_mode, IPV6_MODE_BLOCK);

        cfg.blocked_macs = vec![
            "AA:BB:CC:DD:EE:FF".into(),
            "aa-bb-cc-dd-ee-ff".into(),
            "00:11:22:33:44:55".into(),
        ];
        cfg.dns.upstream_servers = vec!["172.19.0.2".into(), "1.1.1.1:5353".into()];
        cfg.ipv6_mode = "NAT66".into();
        save(&path, &cfg).expect("save");

        let loaded = load(&path).expect("load");
        assert_eq!(
            loaded.blocked_macs,
            vec!["00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff"]
        );
        assert_eq!(
            loaded.dns.upstream_servers,
            vec!["172.19.0.2:53", "1.1.1.1:5353"]
        );
        assert_eq!(loaded.ipv6_mode, IPV6_MODE_NAT66);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_rejects_bad_inputs() {
        let mut bad = Config::default();
        bad.ipv6_mode = "invalid".into();
        assert!(bad.normalize_and_validate().is_err());

        let mut bad2 = Config::default();
        bad2.blocked_macs = vec!["not-a-mac".into()];
        assert!(bad2.normalize_and_validate().is_err());

        let mut bad3 = Config::default();
        bad3.dns.upstream_servers = vec!["dns.google:53".into()];
        assert!(bad3.normalize_and_validate().is_err());

        let mut bad4 = Config::default();
        bad4.upstream_interfaces = vec!["re:[invalid".into()];
        assert!(bad4.normalize_and_validate().is_err());
    }

    #[test]
    fn legacy_config_without_new_fields_gets_defaults() {
        let legacy = r#"{"enabled":true,"leak_protection":false,"ipv6_mode":"block","dns":{"enabled":true,"timeout_ms":3000}}"#;
        let mut cfg: Config = serde_json::from_str(legacy).unwrap();
        cfg.normalize_and_validate().unwrap();
        assert_eq!(cfg.dns.fake_ip_ttl, DEFAULT_FAKE_IP_TTL);
        assert_eq!(cfg.vpn_grace_seconds, DEFAULT_VPN_GRACE_SECONDS);
        assert!(cfg.flush_conntrack);
        assert!(cfg.module_status);
        assert_eq!(cfg.ttl_fix, 0);
        assert!(cfg.bypass_macs.is_empty());

        let mut c2 = Config::default();
        c2.bypass_macs = vec!["AA-BB-CC-DD-EE-01".into(), "aa:bb:cc:dd:ee:01".into()];
        c2.vpn_grace_seconds = 999;
        c2.dns.fake_ip_ttl = 99_999;
        c2.normalize_and_validate().unwrap();
        assert_eq!(c2.bypass_macs, vec!["aa:bb:cc:dd:ee:01"]);
        assert_eq!(c2.vpn_grace_seconds, MAX_VPN_GRACE_SECONDS);
        assert_eq!(c2.dns.fake_ip_ttl, 3600);
    }

    #[test]
    fn pattern_matching_glob_and_regex() {
        let re = compile_pattern("p2p-*").unwrap();
        assert!(re.is_match("p2p-wlan0-0"));
        assert!(!re.is_match("wlan0"));

        let re2 = compile_pattern("^tun[0-9]+$").unwrap();
        assert!(re2.is_match("tun0"));
        assert!(!re2.is_match("tunabc"));
    }
}

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time;

use crate::android::resolve_binary;

pub const CHAIN_V4_FORWARD: &str = "vpnhs_fwd";
pub const CHAIN_V4_DNS_IN: &str = "vpnhs_dns_in";
pub const CHAIN_V4_NAT: &str = "vpnhs_nat";
pub const CHAIN_V4_DNS_NAT: &str = "vpnhs_dns_nat";
pub const CHAIN_V4_MANGLE: &str = "vpnhs_mangle";

pub const CHAIN_V6_FILTER: &str = "vpnhs_v6_flt";
pub const CHAIN_V6_NAT: &str = "vpnhs_v6_nat";

#[derive(Clone, Debug)]
pub struct DownstreamSpec {
    pub interface: String,
    pub ipv4: String,
    pub subnet: String,
    pub dns_udp: u16,
    pub dns_tcp: u16,
}

#[derive(Clone, Debug)]
pub struct UpstreamSpec {
    pub interface: String,
}

#[derive(Clone, Debug)]
pub struct DesiredState {
    pub downstreams: Vec<DownstreamSpec>,
    pub upstreams_v4: Vec<UpstreamSpec>,
    pub upstreams_v6: Vec<UpstreamSpec>,
    pub blocked_macs: Vec<String>,
    pub leak_protection: bool,
    pub dns_enabled: bool,
    pub dns_hijack_all: bool,
    pub clamp_mss: bool,
    pub ipv6_mode: String,
}

#[derive(Clone, Debug, Default)]
pub struct ApplyResult {
    pub effective_ipv6_mode: String,
    pub warnings: Vec<String>,
}

pub struct FirewallManager {
    ipt_bin: String,
    ipt_restore_bin: String,
    ip6_bin: String,
    ip6_restore_bin: String,
    ndc_bin: String,
    nat66_probed: Option<bool>,
    ipfwd_enabled: HashSet<String>,
}

impl FirewallManager {
    pub fn new() -> Self {
        Self {
            ipt_bin: resolve_binary("/system/bin/iptables", "iptables"),
            ipt_restore_bin: resolve_binary("/system/bin/iptables-restore", "iptables-restore"),
            ip6_bin: resolve_binary("/system/bin/ip6tables", "ip6tables"),
            ip6_restore_bin: resolve_binary("/system/bin/ip6tables-restore", "ip6tables-restore"),
            ndc_bin: resolve_binary("/system/bin/ndc", "ndc"),
            nat66_probed: None,
            ipfwd_enabled: HashSet::new(),
        }
    }

    pub async fn supports_ipv6_nat(&mut self) -> bool {
        if let Some(ok) = self.nat66_probed {
            return ok;
        }
        let ok = self
            .run_cmd(&self.ip6_bin, &["-w", "-t", "nat", "-L", "POSTROUTING", "-n"])
            .await
            .is_ok();
        self.nat66_probed = Some(ok);
        ok
    }

    pub async fn apply(&mut self, state: &DesiredState) -> Result<ApplyResult, String> {
        let mut res = ApplyResult {
            effective_ipv6_mode: state.ipv6_mode.clone(),
            warnings: Vec::new(),
        };
        if state.downstreams.is_empty() {
            self.clean().await?;
            return Ok(res);
        }

        let mut errs = Vec::new();

        // 1. Sync ndc ipfwd tokens
        self.sync_ip_forward(&state.downstreams, &mut res.warnings)
            .await;

        // 2. Atomic IPv4 filter + nat commit
        let v4_script = build_ipv4_restore(state);
        if let Err(e) = self.run_restore(&self.ipt_restore_bin, &v4_script).await {
            errs.push(format!("ipv4 iptables-restore: {e}"));
        } else {
            if let Err(e) = self
                .ensure_top_jump(&self.ipt_bin, "filter", "FORWARD", CHAIN_V4_FORWARD)
                .await
            {
                errs.push(e);
            }
            if let Err(e) = self
                .ensure_top_jump(&self.ipt_bin, "nat", "POSTROUTING", CHAIN_V4_NAT)
                .await
            {
                errs.push(e);
            }
            if has_active_dns(state) {
                if let Err(e) = self
                    .ensure_top_jump(&self.ipt_bin, "filter", "INPUT", CHAIN_V4_DNS_IN)
                    .await
                {
                    errs.push(e);
                }
                if let Err(e) = self
                    .ensure_top_jump(&self.ipt_bin, "nat", "PREROUTING", CHAIN_V4_DNS_NAT)
                    .await
                {
                    errs.push(e);
                }
            } else {
                self.delete_jump_repeated(&self.ipt_bin, "filter", "INPUT", CHAIN_V4_DNS_IN)
                    .await;
                self.delete_jump_repeated(&self.ipt_bin, "nat", "PREROUTING", CHAIN_V4_DNS_NAT)
                    .await;
            }
        }

        // 3. Best-effort TCPMSS clamp (mangle FORWARD)
        if state.clamp_mss && !state.upstreams_v4.is_empty() {
            let mangle = build_ipv4_mangle_restore(state);
            if let Err(e) = self.run_restore(&self.ipt_restore_bin, &mangle).await {
                res.warnings.push(format!("TCPMSS clamp skipped: {e}"));
            } else if let Err(e) = self
                .ensure_top_jump(&self.ipt_bin, "mangle", "FORWARD", CHAIN_V4_MANGLE)
                .await
            {
                res.warnings.push(format!("TCPMSS jump skipped: {e}"));
            }
        } else {
            self.delete_jump_repeated(&self.ipt_bin, "mangle", "FORWARD", CHAIN_V4_MANGLE)
                .await;
            let _ = self
                .run_restore(
                    &self.ipt_restore_bin,
                    &format!("*mangle\n:{CHAIN_V4_MANGLE} - [0:0]\n-X {CHAIN_V4_MANGLE}\nCOMMIT\n"),
                )
                .await;
        }

        // 4. IPv6 policy
        let mut effective_v6 = state.ipv6_mode.as_str();
        if effective_v6 == "nat66" {
            if state.upstreams_v6.is_empty() {
                effective_v6 = "block";
                res.warnings
                    .push("IPv6 NAT66: 当前上游无 IPv6 路由，自动回退为阻断模式".to_string());
            } else if !self.supports_ipv6_nat().await {
                effective_v6 = "block";
                res.warnings
                    .push("IPv6 NAT66: 内核不支持 ip6table_nat，自动回退为阻断模式".to_string());
            }
        }
        res.effective_ipv6_mode = effective_v6.to_string();

        match effective_v6 {
            "block" => {
                self.delete_jump_repeated(&self.ip6_bin, "nat", "POSTROUTING", CHAIN_V6_NAT)
                    .await;
                if self.supports_ipv6_nat().await {
                    let _ = self
                        .run_restore(
                            &self.ip6_restore_bin,
                            &format!("*nat\n:{CHAIN_V6_NAT} - [0:0]\n-X {CHAIN_V6_NAT}\nCOMMIT\n"),
                        )
                        .await;
                }
                let script = build_ipv6_block_restore(state);
                if let Err(e) = self.run_restore(&self.ip6_restore_bin, &script).await {
                    res.warnings.push(format!("ip6tables block failed: {e}"));
                } else {
                    for base in ["INPUT", "FORWARD", "OUTPUT"] {
                        if let Err(e) = self
                            .ensure_top_jump(&self.ip6_bin, "filter", base, CHAIN_V6_FILTER)
                            .await
                        {
                            res.warnings.push(e);
                        }
                    }
                }
            }
            "nat66" => {
                self.delete_jump_repeated(&self.ip6_bin, "filter", "INPUT", CHAIN_V6_FILTER)
                    .await;
                self.delete_jump_repeated(&self.ip6_bin, "filter", "OUTPUT", CHAIN_V6_FILTER)
                    .await;
                let script = build_ipv6_nat66_restore(state);
                if let Err(e) = self.run_restore(&self.ip6_restore_bin, &script).await {
                    res.warnings.push(format!("ip6tables nat66 failed: {e}"));
                } else {
                    if let Err(e) = self
                        .ensure_top_jump(&self.ip6_bin, "filter", "FORWARD", CHAIN_V6_FILTER)
                        .await
                    {
                        res.warnings.push(e);
                    }
                    if let Err(e) = self
                        .ensure_top_jump(&self.ip6_bin, "nat", "POSTROUTING", CHAIN_V6_NAT)
                        .await
                    {
                        res.warnings.push(e);
                    }
                }
            }
            _ => {
                self.clean_ipv6().await;
            }
        }

        if errs.is_empty() {
            Ok(res)
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn clean(&mut self) -> Result<(), String> {
        let to_disable: Vec<String> = self.ipfwd_enabled.drain().collect();
        for iface in to_disable {
            let token = format!("vpnhotspot_{iface}");
            let _ = self
                .run_cmd(&self.ndc_bin, &["ipfwd", "disable", &token])
                .await;
        }

        self.delete_jump_repeated(&self.ipt_bin, "filter", "FORWARD", CHAIN_V4_FORWARD)
            .await;
        self.delete_jump_repeated(&self.ipt_bin, "filter", "INPUT", CHAIN_V4_DNS_IN)
            .await;
        self.delete_jump_repeated(&self.ipt_bin, "nat", "POSTROUTING", CHAIN_V4_NAT)
            .await;
        self.delete_jump_repeated(&self.ipt_bin, "nat", "PREROUTING", CHAIN_V4_DNS_NAT)
            .await;
        self.delete_jump_repeated(&self.ipt_bin, "mangle", "FORWARD", CHAIN_V4_MANGLE)
            .await;

        let v4_clean = format!(
            "*filter\n\
             :{CHAIN_V4_FORWARD} - [0:0]\n\
             :{CHAIN_V4_DNS_IN} - [0:0]\n\
             -X {CHAIN_V4_FORWARD}\n\
             -X {CHAIN_V4_DNS_IN}\n\
             COMMIT\n\
             *nat\n\
             :{CHAIN_V4_NAT} - [0:0]\n\
             :{CHAIN_V4_DNS_NAT} - [0:0]\n\
             -X {CHAIN_V4_NAT}\n\
             -X {CHAIN_V4_DNS_NAT}\n\
             COMMIT\n"
        );
        let mut err = None;
        if let Err(e) = self.run_restore(&self.ipt_restore_bin, &v4_clean).await {
            err = Some(format!("clean ipv4 chains: {e}"));
        }
        let _ = self
            .run_restore(
                &self.ipt_restore_bin,
                &format!("*mangle\n:{CHAIN_V4_MANGLE} - [0:0]\n-X {CHAIN_V4_MANGLE}\nCOMMIT\n"),
            )
            .await;

        self.clean_ipv6().await;
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    async fn clean_ipv6(&mut self) {
        for base in ["INPUT", "FORWARD", "OUTPUT"] {
            self.delete_jump_repeated(&self.ip6_bin, "filter", base, CHAIN_V6_FILTER)
                .await;
        }
        self.delete_jump_repeated(&self.ip6_bin, "nat", "POSTROUTING", CHAIN_V6_NAT)
            .await;
        let _ = self
            .run_restore(
                &self.ip6_restore_bin,
                &format!("*filter\n:{CHAIN_V6_FILTER} - [0:0]\n-X {CHAIN_V6_FILTER}\nCOMMIT\n"),
            )
            .await;
        if self.supports_ipv6_nat().await {
            let _ = self
                .run_restore(
                    &self.ip6_restore_bin,
                    &format!("*nat\n:{CHAIN_V6_NAT} - [0:0]\n-X {CHAIN_V6_NAT}\nCOMMIT\n"),
                )
                .await;
        }
    }

    async fn sync_ip_forward(&mut self, downstreams: &[DownstreamSpec], warnings: &mut Vec<String>) {
        let want: HashSet<String> = downstreams.iter().map(|d| d.interface.clone()).collect();
        let to_remove: Vec<String> = self
            .ipfwd_enabled
            .iter()
            .filter(|i| !want.contains(*i))
            .cloned()
            .collect();
        let to_add: Vec<String> = want
            .iter()
            .filter(|i| !self.ipfwd_enabled.contains(*i))
            .cloned()
            .collect();

        for iface in to_remove {
            let token = format!("vpnhotspot_{iface}");
            let _ = self
                .run_cmd(&self.ndc_bin, &["ipfwd", "disable", &token])
                .await;
            self.ipfwd_enabled.remove(&iface);
        }

        for iface in to_add {
            let token = format!("vpnhotspot_{iface}");
            let ok = self
                .run_cmd(&self.ndc_bin, &["ipfwd", "enable", &token])
                .await
                .is_ok_and(|out| out.contains("200 "));
            if ok {
                self.ipfwd_enabled.insert(iface);
            } else if let Err(e) = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n") {
                warnings.push(format!("ip_forward fallback failed for {iface}: {e}"));
            }
        }
    }

    async fn ensure_top_jump(
        &self,
        bin: &str,
        table: &str,
        base_chain: &str,
        target_chain: &str,
    ) -> Result<(), String> {
        if let Ok(out) = self.run_cmd(bin, &["-w", "-t", table, "-S", base_chain]).await {
            let want = format!("-A {base_chain} -j {target_chain}");
            let prefix = format!("-A {base_chain} ");
            let mut rules = Vec::new();
            let mut count = 0usize;
            for line in out.lines().map(str::trim) {
                if line.starts_with(&prefix) {
                    if line == want {
                        count += 1;
                    }
                    rules.push(line);
                }
            }
            if count == 1 && rules.first() == Some(&want.as_str()) {
                return Ok(());
            }
            if count > 0 {
                self.delete_jump_repeated(bin, table, base_chain, target_chain)
                    .await;
            }
        }
        self.run_cmd(
            bin,
            &["-w", "-t", table, "-I", base_chain, "1", "-j", target_chain],
        )
        .await
        .map(|_| ())
        .map_err(|e| format!("{bin} -t {table} -I {base_chain} 1 -j {target_chain}: {e}"))
    }

    async fn delete_jump_repeated(
        &self,
        bin: &str,
        table: &str,
        base_chain: &str,
        target_chain: &str,
    ) {
        for _ in 0..16 {
            if self
                .run_cmd(
                    bin,
                    &["-w", "-t", table, "-D", base_chain, "-j", target_chain],
                )
                .await
                .is_err()
            {
                break;
            }
        }
    }

    async fn run_restore(&self, bin: &str, input: &str) -> Result<(), String> {
        let mut child = Command::new(bin)
            .args(["-w", "--noflush"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn {bin}: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input.as_bytes())
                .await
                .map_err(|e| format!("write {bin} stdin: {e}"))?;
        }
        let output = time::timeout(Duration::from_secs(8), child.wait_with_output())
            .await
            .map_err(|_| format!("{bin} timed out"))?
            .map_err(|e| format!("wait {bin}: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{bin} exited with {} ({})",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    async fn run_cmd(&self, bin: &str, args: &[&str]) -> Result<String, String> {
        let fut = Command::new(bin).args(args).output();
        let out = time::timeout(Duration::from_secs(5), fut)
            .await
            .map_err(|_| format!("{bin} timed out"))?
            .map_err(|e| format!("{bin}: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

pub fn build_ipv4_restore(state: &DesiredState) -> String {
    let mut b = String::with_capacity(1024);

    // *filter
    let _ = writeln!(b, "*filter");
    let _ = writeln!(b, ":{CHAIN_V4_FORWARD} - [0:0]");
    for d in &state.downstreams {
        if !safe_token(&d.interface) {
            continue;
        }
        for mac in &state.blocked_macs {
            if safe_token(mac) {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_FORWARD} -i {} -m mac --mac-source {mac} -j REJECT --reject-with icmp-admin-prohibited",
                    d.interface
                );
            }
        }
        for u in &state.upstreams_v4 {
            if !safe_token(&u.interface) {
                continue;
            }
            let _ = writeln!(
                b,
                "-A {CHAIN_V4_FORWARD} -i {} -o {} -j ACCEPT",
                d.interface, u.interface
            );
            let _ = writeln!(
                b,
                "-A {CHAIN_V4_FORWARD} -i {} -o {} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                u.interface, d.interface
            );
        }
        if state.leak_protection {
            let _ = writeln!(
                b,
                "-A {CHAIN_V4_FORWARD} -i {} ! -o {} -j REJECT --reject-with icmp-net-unreachable",
                d.interface, d.interface
            );
        }
    }

    let _ = writeln!(b, ":{CHAIN_V4_DNS_IN} - [0:0]");
    if state.dns_enabled {
        for d in &state.downstreams {
            if !safe_token(&d.interface) || !safe_token(&d.ipv4) {
                continue;
            }
            if d.dns_udp > 0 {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_IN} -i {} -d {} -p udp --dport {} -m conntrack --ctorigdstport 53 -j ACCEPT",
                    d.interface, d.ipv4, d.dns_udp
                );
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_IN} -p udp --dport {} -j REJECT --reject-with icmp-port-unreachable",
                    d.dns_udp
                );
            }
            if d.dns_tcp > 0 {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_IN} -i {} -d {} -p tcp --dport {} -m conntrack --ctorigdstport 53 -j ACCEPT",
                    d.interface, d.ipv4, d.dns_tcp
                );
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_IN} -p tcp --dport {} -j REJECT --reject-with tcp-reset",
                    d.dns_tcp
                );
            }
            if d.dns_udp > 0 || d.dns_tcp > 0 {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_IN} -i {} -d {} -p udp --dport 53 -j REJECT --reject-with icmp-port-unreachable",
                    d.interface, d.ipv4
                );
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_IN} -i {} -d {} -p tcp --dport 53 -j REJECT --reject-with tcp-reset",
                    d.interface, d.ipv4
                );
            }
        }
    }
    let _ = writeln!(b, "COMMIT");

    // *nat
    let _ = writeln!(b, "*nat");
    let _ = writeln!(b, ":{CHAIN_V4_NAT} - [0:0]");
    for d in &state.downstreams {
        if !safe_token(&d.subnet) {
            continue;
        }
        for u in &state.upstreams_v4 {
            if !safe_token(&u.interface) {
                continue;
            }
            let _ = writeln!(
                b,
                "-A {CHAIN_V4_NAT} -s {} -o {} -j MASQUERADE",
                d.subnet, u.interface
            );
        }
    }

    let _ = writeln!(b, ":{CHAIN_V4_DNS_NAT} - [0:0]");
    if state.dns_enabled {
        for d in &state.downstreams {
            if !safe_token(&d.interface)
                || !safe_token(&d.ipv4)
                || (d.dns_udp == 0 && d.dns_tcp == 0)
            {
                continue;
            }
            for mac in &state.blocked_macs {
                if safe_token(mac) {
                    let _ = writeln!(
                        b,
                        "-A {CHAIN_V4_DNS_NAT} -i {} -m mac --mac-source {mac} -p udp --dport 53 -j RETURN",
                        d.interface
                    );
                    let _ = writeln!(
                        b,
                        "-A {CHAIN_V4_DNS_NAT} -i {} -m mac --mac-source {mac} -p tcp --dport 53 -j RETURN",
                        d.interface
                    );
                }
            }
            let dst_filter = if state.dns_hijack_all {
                String::new()
            } else {
                format!("-d {} ", d.ipv4)
            };
            if d.dns_udp > 0 {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_NAT} -i {} {dst_filter}-p udp --dport 53 -j DNAT --to-destination {}:{}",
                    d.interface, d.ipv4, d.dns_udp
                );
            }
            if d.dns_tcp > 0 {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V4_DNS_NAT} -i {} {dst_filter}-p tcp --dport 53 -j DNAT --to-destination {}:{}",
                    d.interface, d.ipv4, d.dns_tcp
                );
            }
        }
    }
    let _ = writeln!(b, "COMMIT");

    b
}

pub fn build_ipv4_mangle_restore(state: &DesiredState) -> String {
    let mut b = String::new();
    let _ = writeln!(b, "*mangle");
    let _ = writeln!(b, ":{CHAIN_V4_MANGLE} - [0:0]");
    for d in &state.downstreams {
        if !safe_token(&d.interface) {
            continue;
        }
        for u in &state.upstreams_v4 {
            if !safe_token(&u.interface) {
                continue;
            }
            let _ = writeln!(
                b,
                "-A {CHAIN_V4_MANGLE} -i {} -o {} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
                d.interface, u.interface
            );
            let _ = writeln!(
                b,
                "-A {CHAIN_V4_MANGLE} -i {} -o {} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
                u.interface, d.interface
            );
        }
    }
    let _ = writeln!(b, "COMMIT");
    b
}

pub fn build_ipv6_block_restore(state: &DesiredState) -> String {
    let mut b = String::new();
    let _ = writeln!(b, "*filter");
    let _ = writeln!(b, ":{CHAIN_V6_FILTER} - [0:0]");
    for d in &state.downstreams {
        if !safe_token(&d.interface) {
            continue;
        }
        let _ = writeln!(b, "-A {CHAIN_V6_FILTER} -i {} -j REJECT", d.interface);
        let _ = writeln!(b, "-A {CHAIN_V6_FILTER} -o {} -j REJECT", d.interface);
    }
    let _ = writeln!(b, "COMMIT");
    b
}

pub fn build_ipv6_nat66_restore(state: &DesiredState) -> String {
    let mut b = String::new();
    let _ = writeln!(b, "*filter");
    let _ = writeln!(b, ":{CHAIN_V6_FILTER} - [0:0]");
    for d in &state.downstreams {
        if !safe_token(&d.interface) {
            continue;
        }
        for mac in &state.blocked_macs {
            if safe_token(mac) {
                let _ = writeln!(
                    b,
                    "-A {CHAIN_V6_FILTER} -i {} -m mac --mac-source {mac} -j REJECT",
                    d.interface
                );
            }
        }
        for u in &state.upstreams_v6 {
            if !safe_token(&u.interface) {
                continue;
            }
            let _ = writeln!(
                b,
                "-A {CHAIN_V6_FILTER} -i {} -o {} -j ACCEPT",
                d.interface, u.interface
            );
            let _ = writeln!(
                b,
                "-A {CHAIN_V6_FILTER} -i {} -o {} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                u.interface, d.interface
            );
        }
        if state.leak_protection {
            let _ = writeln!(
                b,
                "-A {CHAIN_V6_FILTER} -i {} ! -o {} -j REJECT",
                d.interface, d.interface
            );
        }
    }
    let _ = writeln!(b, "COMMIT");

    let _ = writeln!(b, "*nat");
    let _ = writeln!(b, ":{CHAIN_V6_NAT} - [0:0]");
    for u in &state.upstreams_v6 {
        if !safe_token(&u.interface) {
            continue;
        }
        let _ = writeln!(b, "-A {CHAIN_V6_NAT} -o {} -j MASQUERADE", u.interface);
    }
    let _ = writeln!(b, "COMMIT");
    b
}

fn has_active_dns(state: &DesiredState) -> bool {
    state.dns_enabled
        && state
            .downstreams
            .iter()
            .any(|d| d.dns_udp > 0 || d.dns_tcp > 0)
}

fn safe_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b > b' ' && b != 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_restore_rule_ordering_and_hijack() {
        let mut state = DesiredState {
            downstreams: vec![DownstreamSpec {
                interface: "wlan2".into(),
                ipv4: "10.145.54.226".into(),
                subnet: "10.145.54.0/24".into(),
                dns_udp: 54787,
                dns_tcp: 33233,
            }],
            upstreams_v4: vec![UpstreamSpec {
                interface: "tun0".into(),
            }],
            upstreams_v6: vec![],
            blocked_macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            leak_protection: true,
            dns_enabled: true,
            dns_hijack_all: false,
            clamp_mss: true,
            ipv6_mode: "block".into(),
        };

        let script = build_ipv4_restore(&state);
        assert!(script.contains(
            "-A vpnhs_fwd -i wlan2 -m mac --mac-source aa:bb:cc:dd:ee:ff -j REJECT --reject-with icmp-admin-prohibited"
        ));
        assert!(script.contains("-A vpnhs_fwd -i wlan2 -o tun0 -j ACCEPT"));
        assert!(script.contains("-A vpnhs_nat -s 10.145.54.0/24 -o tun0 -j MASQUERADE"));
        assert!(script.contains(
            "-A vpnhs_dns_nat -i wlan2 -d 10.145.54.226 -p udp --dport 53 -j DNAT --to-destination 10.145.54.226:54787"
        ));
        let idx_blk = script.find("--mac-source aa:bb:cc:dd:ee:ff").unwrap();
        let idx_acc = script.find("-i wlan2 -o tun0 -j ACCEPT").unwrap();
        assert!(idx_blk < idx_acc);

        state.dns_hijack_all = true;
        let hijack = build_ipv4_restore(&state);
        assert!(hijack.contains(
            "-A vpnhs_dns_nat -i wlan2 -p udp --dport 53 -j DNAT --to-destination 10.145.54.226:54787"
        ));
    }

    #[test]
    fn ipv6_block_and_nat66_scripts() {
        let state = DesiredState {
            downstreams: vec![DownstreamSpec {
                interface: "wlan2".into(),
                ipv4: "10.145.54.226".into(),
                subnet: "10.145.54.0/24".into(),
                dns_udp: 0,
                dns_tcp: 0,
            }],
            upstreams_v4: vec![],
            upstreams_v6: vec![UpstreamSpec {
                interface: "tun0".into(),
            }],
            blocked_macs: vec![],
            leak_protection: true,
            dns_enabled: false,
            dns_hijack_all: false,
            clamp_mss: false,
            ipv6_mode: "nat66".into(),
        };

        let blk = build_ipv6_block_restore(&state);
        assert!(blk.contains("-A vpnhs_v6_flt -i wlan2 -j REJECT"));
        assert!(blk.contains("-A vpnhs_v6_flt -o wlan2 -j REJECT"));

        let nat = build_ipv6_nat66_restore(&state);
        assert!(nat.contains("-A vpnhs_v6_flt -i wlan2 -o tun0 -j ACCEPT"));
        assert!(nat.contains("-A vpnhs_v6_nat -o tun0 -j MASQUERADE"));
    }
}

mod android;
mod config;
mod conntrack;
mod daemon;
mod dnsproxy;
mod firewall;
mod module_status;
mod netstate;

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;

use crate::android::{RulePriorities, ALL_MANAGED_PRIORITIES};
use crate::config::{Config, DEFAULT_DATA_DIR};
use crate::daemon::{
    build_clients, ipc_call, run_daemon, DaemonPaths, DownstreamStatus, IpcRequest, Status, VERSION,
};
use crate::firewall::FirewallManager;
use crate::netstate::NetlinkClient;

fn main() -> ExitCode {
    match dispatch(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(args: Vec<String>) -> Result<(), String> {
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut config_override: Option<PathBuf> = None;
    let mut socket_override: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--data-dir" => {
                idx += 1;
                let v = args.get(idx).ok_or("--data-dir requires a value")?;
                data_dir = PathBuf::from(v);
                idx += 1;
            }
            "--config" => {
                idx += 1;
                let v = args.get(idx).ok_or("--config requires a value")?;
                config_override = Some(PathBuf::from(v));
                idx += 1;
            }
            "--socket" => {
                idx += 1;
                let v = args.get(idx).ok_or("--socket requires a value")?;
                socket_override = Some(PathBuf::from(v));
                idx += 1;
            }
            _ => break,
        }
    }

    let paths = DaemonPaths::new(data_dir, config_override, socket_override);
    let rest = &args[idx..];
    if rest.is_empty() {
        print_usage();
        return Ok(());
    }

    let cmd = rest[0].as_str();
    let sub = &rest[1..];

    match cmd {
        "daemon" => {
            let fg = sub.iter().any(|a| a == "--foreground");
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("init tokio runtime: {e}"))?;
            rt.block_on(run_daemon(paths, fg))
        }
        "start" => cmd_start(&paths, has_flag(sub, "--json")),
        "stop" => cmd_stop(&paths),
        "restart" => {
            let _ = cmd_stop(&paths);
            cmd_start(&paths, has_flag(sub, "--json"))
        }
        "status" => cmd_status(&paths, has_flag(sub, "--json"), has_flag(sub, "--refresh")),
        "toggle" => cmd_toggle(&paths, "toggle", has_flag(sub, "--json")),
        "enable" => cmd_toggle(&paths, "enable", has_flag(sub, "--json")),
        "disable" => cmd_toggle(&paths, "disable", has_flag(sub, "--json")),
        "reload" => cmd_reload(&paths, has_flag(sub, "--json")),
        "clean" => cmd_clean(&paths, has_flag(sub, "--json")),
        "config" => cmd_config(&paths, sub),
        "block" => cmd_block(&paths, sub, true),
        "unblock" => cmd_block(&paths, sub, false),
        "bypass" => cmd_bypass(&paths, sub, true),
        "unbypass" => cmd_bypass(&paths, sub, false),
        "interfaces" => cmd_interfaces(&paths, has_flag(sub, "--json")),
        "logs" => cmd_logs(&paths, sub),
        "version" | "-v" | "--version" => {
            println!("vpnhotspotd {VERSION} (rust)");
            Ok(())
        }
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown command {other:?} (run 'vpnhotspotd help')")),
    }
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn print_usage() {
    println!(
        r#"vpnhotspotd {VERSION} (Rust) - TunHotspot KernelSU Daemon

Usage:
  vpnhotspotd [global flags] <command> [args]

Global flags:
  --data-dir <dir>   Runtime & config directory (default {DEFAULT_DATA_DIR})
  --config <path>    Override config.json path
  --socket <path>    Override daemon unix socket path

Commands:
  daemon [--foreground]        Run the persistent single-thread Netlink daemon
  start [--json]               Start daemon in background if not running
  stop                         Gracefully stop daemon and clean rules
  restart                      Restart daemon
  status [--json] [--refresh]  Show live tunnel/hotspot/DNS/client status
  toggle|enable|disable        Toggle or set hotspot sharing enabled state
  reload                       Reload config.json into running daemon
  clean [--json]               Deterministically remove all rules and chains
  config get                   Print current config.json
  config set [--base64 B64]    Update config.json (stdin JSON, --base64, or --file)
  config reset                 Reset config.json to defaults
  block <mac>                  Block a hotspot client MAC
  unblock <mac>                Unblock a hotspot client MAC
  bypass <mac>                 Route a hotspot client MAC directly via WAN (skip tunnel)
  unbypass <mac>               Restore a hotspot client MAC back to tunnel sharing
  interfaces [--json]          List network interfaces and detected roles
  logs [--lines N] [--json]    Show recent daemon logs
  version                      Print version"#
    );
}

fn cmd_start(paths: &DaemonPaths, as_json: bool) -> Result<(), String> {
    if let Ok(val) = ipc_call(&paths.socket_path, &IpcRequest::Status { refresh: false }) {
        return print_status_value(&val, as_json);
    }

    let exe = env::current_exe().map_err(|e| format!("locate executable: {e}"))?;
    fs::create_dir_all(&paths.data_dir)
        .map_err(|e| format!("mkdir {}: {e}", paths.data_dir.display()))?;

    let mut child_cmd = Command::new(exe);
    child_cmd
        .args([
            "--data-dir",
            &paths.data_dir.to_string_lossy(),
            "--config",
            &paths.config_path.to_string_lossy(),
            "--socket",
            &paths.socket_path.to_string_lossy(),
            "daemon",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        child_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    child_cmd
        .spawn()
        .map_err(|e| format!("spawn daemon: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(val) = ipc_call(&paths.socket_path, &IpcRequest::Status { refresh: false }) {
            return print_status_value(&val, as_json);
        }
        thread::sleep(Duration::from_millis(80));
    }
    Err(format!(
        "daemon spawned but did not become ready on {}",
        paths.socket_path.display()
    ))
}

fn cmd_stop(paths: &DaemonPaths) -> Result<(), String> {
    if ipc_call(&paths.socket_path, &IpcRequest::Stop).is_ok() {
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if !paths.pid_path.exists()
                && !paths.socket_path.exists()
                && ipc_call(&paths.socket_path, &IpcRequest::Status { refresh: false }).is_err()
            {
                println!("vpnhotspotd stopped");
                return Ok(());
            }
            thread::sleep(Duration::from_millis(80));
        }
    }
    if let Ok(raw) = fs::read_to_string(&paths.pid_path) {
        if let Ok(pid) = raw.trim().parse::<i32>() {
            if pid > 1 {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_secs(4);
                while Instant::now() < deadline && paths.pid_path.exists() {
                    thread::sleep(Duration::from_millis(80));
                }
            }
        }
    }
    println!("vpnhotspotd stopped");
    Ok(())
}

fn cmd_status(paths: &DaemonPaths, as_json: bool, refresh: bool) -> Result<(), String> {
    if let Ok(val) = ipc_call(&paths.socket_path, &IpcRequest::Status { refresh }) {
        return print_status_value(&val, as_json);
    }
    let st = build_offline_status(paths);
    let val = serde_json::to_value(&st).map_err(|e| e.to_string())?;
    print_status_value(&val, as_json)
}

fn cmd_toggle(paths: &DaemonPaths, action: &str, as_json: bool) -> Result<(), String> {
    let req = match action {
        "enable" => IpcRequest::Enable,
        "disable" => IpcRequest::Disable,
        _ => IpcRequest::Toggle,
    };
    if let Ok(val) = ipc_call(&paths.socket_path, &req) {
        return print_status_value(&val, as_json);
    }

    let mut cfg = config::load(&paths.config_path)?;
    match action {
        "enable" => cfg.enabled = true,
        "disable" => cfg.enabled = false,
        _ => cfg.enabled = !cfg.enabled,
    }
    config::save(&paths.config_path, &cfg)?;
    let st = build_offline_status(paths);
    let val = serde_json::to_value(&st).map_err(|e| e.to_string())?;
    print_status_value(&val, as_json)
}

fn cmd_reload(paths: &DaemonPaths, as_json: bool) -> Result<(), String> {
    let val = ipc_call(&paths.socket_path, &IpcRequest::Reload)
        .map_err(|e| format!("reload failed (is daemon running?): {e}"))?;
    print_status_value(&val, as_json)
}

fn cmd_clean(paths: &DaemonPaths, as_json: bool) -> Result<(), String> {
    if let Ok(val) = ipc_call(&paths.socket_path, &IpcRequest::Clean) {
        return print_status_value(&val, as_json);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let nl = NetlinkClient::new().map_err(|e| e.to_string())?;
        let e1 = nl.clean_managed_rules(&ALL_MANAGED_PRIORITIES).await.err();
        let mut fw = FirewallManager::new();
        let e2 = fw.clean().await.err();
        if e1.is_some() || e2.is_some() {
            return Err(format!("clean errors: rules={e1:?} firewall={e2:?}"));
        }
        Ok(())
    })?;

    if as_json {
        println!("{}", serde_json::json!({ "cleaned": true }));
    } else {
        println!("Cleaned all VPN Hotspot ip rules and iptables/ip6tables chains.");
    }
    Ok(())
}

fn cmd_config(paths: &DaemonPaths, sub: &[String]) -> Result<(), String> {
    let action = sub
        .first()
        .map(String::as_str)
        .ok_or("expected subcommand: get, set, or reset")?;
    match action {
        "get" => {
            if let Ok(val) = ipc_call(&paths.socket_path, &IpcRequest::GetConfig) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            let cfg = config::load(&paths.config_path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "set" => {
            let rest = &sub[1..];
            let raw_bytes = if let Some(b64) = flag_value(rest, "--base64") {
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|e| format!("decode base64: {e}"))?
            } else if let Some(file) = flag_value(rest, "--file") {
                fs::read(file).map_err(|e| format!("read {file}: {e}"))?
            } else {
                let mut buf = Vec::new();
                std::io::stdin()
                    .take(1 << 20)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read stdin: {e}"))?;
                buf
            };
            let mut cfg: Config = serde_json::from_slice(&raw_bytes)
                .map_err(|e| format!("parse config JSON: {e}"))?;
            cfg.normalize_and_validate()?;

            if let Ok(val) = ipc_call(
                &paths.socket_path,
                &IpcRequest::SetConfig {
                    config: Box::new(cfg.clone()),
                },
            ) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            config::save(&paths.config_path, &cfg)?;
            let st = build_offline_status(paths);
            println!(
                "{}",
                serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "reset" => {
            let cfg = Config::default();
            if let Ok(val) = ipc_call(
                &paths.socket_path,
                &IpcRequest::SetConfig {
                    config: Box::new(cfg.clone()),
                },
            ) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            config::save(&paths.config_path, &cfg)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!("unknown config subcommand {other:?}")),
    }
}

fn cmd_block(paths: &DaemonPaths, sub: &[String], block: bool) -> Result<(), String> {
    let raw_mac = sub
        .first()
        .ok_or("usage: vpnhotspotd block|unblock <mac>")?;
    let mac = config::normalize_mac(raw_mac)?;

    let req = if block {
        IpcRequest::Block { mac: mac.clone() }
    } else {
        IpcRequest::Unblock { mac: mac.clone() }
    };
    if let Ok(val) = ipc_call(&paths.socket_path, &req) {
        println!(
            "{}",
            serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mut cfg = config::load(&paths.config_path)?;
    if block {
        if !cfg.blocked_macs.contains(&mac) {
            cfg.blocked_macs.push(mac);
        }
    } else {
        cfg.blocked_macs.retain(|m| m != &mac);
    }
    config::save(&paths.config_path, &cfg)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_bypass(paths: &DaemonPaths, sub: &[String], bypass: bool) -> Result<(), String> {
    let raw_mac = sub
        .first()
        .ok_or("usage: vpnhotspotd bypass|unbypass <mac>")?;
    let mac = config::normalize_mac(raw_mac)?;

    let req = if bypass {
        IpcRequest::Bypass { mac: mac.clone() }
    } else {
        IpcRequest::Unbypass { mac: mac.clone() }
    };
    if let Ok(val) = ipc_call(&paths.socket_path, &req) {
        println!(
            "{}",
            serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mut cfg = config::load(&paths.config_path)?;
    if bypass {
        if !cfg.bypass_macs.contains(&mac) {
            cfg.bypass_macs.push(mac);
        }
    } else {
        cfg.bypass_macs.retain(|m| m != &mac);
    }
    config::save(&paths.config_path, &cfg)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_interfaces(paths: &DaemonPaths, as_json: bool) -> Result<(), String> {
    let cfg = config::load(&paths.config_path)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let ifaces = rt.block_on(async {
        let nl = NetlinkClient::new().map_err(|e| e.to_string())?;
        let raw = nl.read_raw_snapshot().await?;
        let sdk = android::detect_sdk_level().await;
        let conn = android::query_connectivity().await;
        let topo = netstate::classify(&raw, &cfg, RulePriorities::for_sdk(sdk), &conn.vpn_interfaces);
        Ok::<_, String>(topo.interfaces)
    })?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&ifaces).map_err(|e| e.to_string())?
        );
    } else {
        for iface in ifaces {
            let st = if iface.up { "UP" } else { "DOWN" };
            println!(
                "{:<14} {:<4} role={:<10} ipv4={:?}",
                iface.name, st, iface.role, iface.ipv4
            );
        }
    }
    Ok(())
}

fn cmd_logs(paths: &DaemonPaths, sub: &[String]) -> Result<(), String> {
    let lines = flag_value(sub, "--lines")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(150);
    let as_json = has_flag(sub, "--json");

    let log_lines: Vec<String> = match ipc_call(&paths.socket_path, &IpcRequest::Logs { lines }) {
        Ok(val) => val
            .get("lines")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        Err(_) => tail_file(&paths.log_path, lines),
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "lines": log_lines }))
                .map_err(|e| e.to_string())?
        );
    } else {
        for l in log_lines {
            println!("{l}");
        }
    }
    Ok(())
}

fn build_offline_status(paths: &DaemonPaths) -> Status {
    let cfg = config::load(&paths.config_path).unwrap_or_default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(rt) = rt else {
        return Status {
            running: false,
            version: VERSION.to_string(),
            runtime: "rust".to_string(),
            enabled: cfg.enabled,
            effective_mode: "stopped".to_string(),
            effective_ipv6_mode: cfg.ipv6_mode,
            ..Default::default()
        };
    };

    rt.block_on(async {
        let sdk = android::detect_sdk_level().await;
        let mut st = Status {
            running: false,
            version: VERSION.to_string(),
            runtime: "rust".to_string(),
            android_sdk: sdk,
            enabled: cfg.enabled,
            effective_mode: "stopped".to_string(),
            effective_ipv6_mode: cfg.ipv6_mode.clone(),
            ..Default::default()
        };
        if let Ok(nl) = NetlinkClient::new() {
            if let Ok(raw) = nl.read_raw_snapshot().await {
                let conn = if android::is_android() {
                    android::query_connectivity().await.vpn_interfaces
                } else {
                    HashSet::new()
                };
                let topo = netstate::classify(&raw, &cfg, RulePriorities::for_sdk(sdk), &conn);
                st.upstreams = topo.upstreams.clone();
                st.fallback = topo.fallback.clone();
                st.interfaces = topo.interfaces.clone();
                st.clients = build_clients(&topo, &cfg.blocked_macs, &cfg.bypass_macs);
                st.downstreams = topo
                    .downstreams
                    .into_iter()
                    .map(|info| DownstreamStatus {
                        info,
                        dns_udp_port: 0,
                        dns_tcp_port: 0,
                        dns_direct_udp_port: 0,
                        dns_direct_tcp_port: 0,
                    })
                    .collect();
            }
        }
        if android::is_android() {
            st.tether_offload_disabled = android::get_tether_offload_disabled().await.ok();
        }
        if let Some((c, m)) = android::conntrack_usage() {
            st.conntrack_count = Some(c);
            st.conntrack_max = Some(m);
        }
        st
    })
}

fn print_status_value(val: &serde_json::Value, as_json: bool) -> Result<(), String> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let running = val.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
    let pid = val.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
    let uptime = val
        .get("uptime_seconds")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let rss_kb = val.get("rss_kb").and_then(|v| v.as_u64()).unwrap_or(0);
    let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let mode = val
        .get("effective_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let ipv6 = val
        .get("effective_ipv6_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("block");

    if running {
        println!(
            "Daemon:     RUNNING (rust, pid={pid}, rss={:.1} MB, uptime={uptime}s)",
            rss_kb as f64 / 1024.0
        );
    } else {
        println!("Daemon:     STOPPED");
    }
    println!("Enabled:    {enabled} (mode={mode}, ipv6={ipv6})");

    let ups: Vec<String> = val
        .get("upstreams")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|u| {
                    format!(
                        "{} (table {}, netId {})",
                        u["interface"].as_str().unwrap_or("?"),
                        u["table"].as_u64().unwrap_or(0),
                        u["net_id"].as_u64().unwrap_or(0)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if ups.is_empty() {
        println!("Tunnel:     none");
    } else {
        println!("Tunnel:     {}", ups.join(", "));
    }

    if let Some(fb) = val.get("fallback").filter(|v| !v.is_null()) {
        println!(
            "Fallback:   {} (table {})",
            fb["interface"].as_str().unwrap_or("?"),
            fb["table"].as_u64().unwrap_or(0)
        );
    }

    let downs: Vec<String> = val
        .get("downstreams")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|d| {
                    format!(
                        "{} ({}, dns={}/{})",
                        d["interface"].as_str().unwrap_or("?"),
                        d["ipv4"].as_str().unwrap_or("?"),
                        d["dns_udp_port"].as_u64().unwrap_or(0),
                        d["dns_tcp_port"].as_u64().unwrap_or(0)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if downs.is_empty() {
        println!("Hotspot:    none active");
    } else {
        println!("Hotspot:    {}", downs.join(", "));
    }

    let dns_total = val["dns"]["total_queries"].as_u64().unwrap_or(0);
    let dns_fail = val["dns"]["failed_queries"].as_u64().unwrap_or(0);
    let dns_consec = val["dns"]["consecutive_failures"].as_u64().unwrap_or(0);
    println!("DNS Proxy:  queries={dns_total} failed={dns_fail} streak_fail={dns_consec}");
    if let (Some(ct_c), Some(ct_m)) = (
        val.get("conntrack_count").and_then(|v| v.as_u64()),
        val.get("conntrack_max").and_then(|v| v.as_u64()),
    ) {
        println!("Conntrack:  {ct_c} / {ct_m}");
    }
    let client_count = val
        .get("clients")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);
    println!("Clients:    {client_count}");
    if let Some(err) = val
        .get("last_error")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        println!("Last Error: {err}");
    }
    Ok(())
}

fn tail_file(path: &PathBuf, max_lines: usize) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<String> = content.lines().map(String::from).collect();
    if max_lines > 0 && all.len() > max_lines {
        all[all.len() - max_lines..].to_vec()
    } else {
        all
    }
}

# VPN Hotspot (Rust · KernelSU Module)

将手机上的 VPN / 代理（Clash Meta / FlClash / sing-box / v2rayNG / Nekobox / WireGuard / OpenVPN 等）通过系统热点、USB 共享、蓝牙共享或 Wi-Fi Direct 稳定共享给其他设备的 **KernelSU / APatch / Magisk 模块**。

守护进程使用 **Rust** 编写为**单线程零 GC 纯静态原生二进制**（`tokio` current-thread + `rtnetlink` + `musl` 静态链接），常驻内存仅约 **2–3 MB**，彻底告别 Android App 后台被杀导致热点断网或代理失效的问题。

---

## 核心特性

- **零 GC 极致轻量常驻**：单线程异步 Rust 守护进程，无 GC 周期唤醒、常驻内存仅约 2–3 MB、`oom_score_adj = -900`，由 `service.sh` 开机以 Root 权限常驻运行，异常自动恢复。
- **纯 Netlink 异步事件驱动**：通过 `rtnetlink` 组播 + Linux `epoll` 监听网卡、IP、路由和策略路由变更，待机零轮询、零唤醒；开启热点或切换 VPN 毫秒级自动接管。
- **精准 VPN 与热点识别（兼容 Android 10–17+）**：
  - 结合 Android `dumpsys connectivity`（`TRANSPORT_VPN`）与 Netlink 隧道规则精准识别 `tun*`/`wg*`/`ppp*`/`xfrm*`/`ipsec*` 及 Root 模式 TUN，自动屏蔽 5G IMS/切片蜂窝网卡（如 `rmnet_data4`）误判。
  - 自动适配 Android 10–11（`17700..17900`）与 Android 12–17+（`20700..20900` 及 Android 15+ `PHYSICAL_LOCAL` 本地网络机制）。
- **内置 Fake-IP DNS 代理（UDP + TCP）**：
  - 自动发现 VPN DNS（如 Clash / sing-box 的 `172.19.0.2` / `198.18.0.2`），通过 `SO_MARK` + `SO_BINDTODEVICE` 严格经由 VPN 转发，**完整支持 Fake-IP**。
  - 可选开启 **劫持全部 53 端口**，收拢客户端手动设置的 8.8.8.8 等外部 DNS。
- **灵活断网与防泄漏策略**：
  - 默认：VPN 断开平滑回退手机普通网络（Wi-Fi / 蜂窝数据），热点不断网。
  - 可选：一键开启 **防泄漏断网 (Kill-Switch)**，VPN 断开立即阻断热点上网。
  - IPv6 支持 `block`（默认，阻断下游 IPv6 与 RA 防泄漏）、`nat66`（内核支持 `ip6table_nat` 时共享 VPN IPv6，否则自动回退阻断）与 `system` 直通。
- **自动修复常见热点痛点**：
  - 自动禁用 `tether_offload_disabled=1`（防止高通 IPA / 联发科 eBPF 硬件加速绕过规则）。
  - 自动配置 `TCPMSS --clamp-mss-to-pmtu`，解决 WireGuard / TUN / OpenVPN 隧道 MTU 导致的网页卡顿。
  - 独立链 `vpnhs_*` 原子提交 + 确定性 `clean` 清理，停止或卸载零残留。
- **轻量 Material 3 KernelSU WebUI**：
  - 纯原生 HTML/CSS/JS + 内联 SVG 图标（零前端框架、零外部资源），浅色/深色自动适配。
  - 实时显示守护进程内存占用（RSS）、运行状态、VPN 与热点详情、在线设备与 MAC 拉黑、可视化配置与彩色运行日志。
  - 同时支持管理器 **Action (▶)** 一键开关与 Root 终端 `vpnhotspotctl` 命令控制。

---

## 安装与升级

1. 前往本仓库 **Releases**（或 **Actions**）下载 `vpnhotspot-ksu-v*.zip`（内置 `arm64-v8a` / `armeabi-v7a` / `x86_64` 纯静态 Rust 二进制，刷入时自动选择对应架构）。
2. 在 **KernelSU / KernelSU-Next / APatch / Magisk** 管理器中选择「从本地安装」刷入并重启。
3. 从 v1.x 升级到 v2.x 时，配置文件 `/data/adb/vpnhotspot/config.json` 会**自动完整保留**。

---

## 配置文件说明 (`/data/adb/vpnhotspot/config.json`)

```json
{
  "enabled": true,
  "leak_protection": false,
  "disable_tether_offload": true,
  "ipv6_mode": "block",
  "clamp_mss": true,
  "upstream_interfaces": [],
  "fallback_interfaces": [],
  "downstream_include": [],
  "downstream_exclude": [],
  "blocked_macs": [],
  "dns": {
    "enabled": true,
    "hijack_all": false,
    "upstream_servers": [],
    "fallback_servers": [
      "1.1.1.1:53",
      "8.8.8.8:53"
    ],
    "timeout_ms": 3000
  },
  "log_level": "info"
}
```

---

## 命令行管理 (`vpnhotspotctl`)

```sh
vpnhotspotctl status             # 查看实时状态（含 Rust 内存占用）
vpnhotspotctl status --json      # JSON 格式输出
vpnhotspotctl toggle             # 切换启用/暂停
vpnhotspotctl enable / disable   # 启用或暂停
vpnhotspotctl start / stop / restart
vpnhotspotctl reload             # 热重载 config.json
vpnhotspotctl interfaces         # 查看网卡及自动识别角色
vpnhotspotctl block <mac>        # 拉黑指定 MAC
vpnhotspotctl unblock <mac>      # 解除拉黑
vpnhotspotctl clean              # 清理全部 ip rule 与 iptables/ip6tables 链
vpnhotspotctl logs --lines 100   # 查看最近 100 行日志
```

---

## 本地构建

环境要求：Rust（`rustup`）+ 三个 musl 目标 + `zip` + `bash`（**无需安装 Android NDK 或交叉 gcc**，使用内置 `rust-lld` 自包含静态链接）：

```bash
rustup target add aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf x86_64-unknown-linux-musl
make test    # 运行全量单元测试
make build   # 交叉编译三架构静态二进制并打包 dist/vpnhotspot-ksu-v*.zip
```

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

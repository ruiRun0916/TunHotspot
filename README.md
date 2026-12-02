# VPN Hotspot (Go · KernelSU Module)

将手机上的 VPN / 代理（Clash Meta / FlClash / sing-box / v2rayNG / Nekobox / WireGuard / OpenVPN 等）通过系统热点、USB 共享、蓝牙共享或 Wi-Fi Direct 稳定共享给其他设备的 **KernelSU / APatch / Magisk 模块**，使用 **Go 语言**编写为纯静态单二进制 Root 常驻守护进程。

> 彻底解决 Android App 版 VPN Hotspot 在 MIUI / HyperOS / ColorOS / OriginOS / OneUI 等系统上被杀后台导致热点断网或代理失效的问题。

---

## 核心特性

- **真正后台保活**：由 `service.sh` 直接以 Root 权限常驻运行，脱离 Android App 进程与 LMKD 查杀策略，自动设置 `oom_score_adj = -900`，异常退出自动拉起。
- **纯 Netlink 事件驱动**：单 Socket 订阅 Linux `rtnetlink` 组播事件（网卡、IP、路由、策略路由 `ip rule`、邻居表），零轮询低功耗，开启/关闭热点或切换 VPN 毫秒级自动生效。
- **全代理兼容（支持 Fake-IP）**：
  - 自动识别 Android `VpnService`（`tun*`、`wg*`、`ppp*`、`xfrm*`、`ipsec*`）以及 Root 模式 TUN（如 Clash/sing-box 自定义路由表）。
  - 内置异步 UDP + TCP DNS 代理，自动发现 VPN 的 DNS 地址（如 Clash / sing-box 的 `172.19.0.2` / `198.18.0.2`），并通过 `SO_MARK` + `SO_BINDTODEVICE` 严格经由 VPN 转发，**完整支持 Fake-IP 模式与防 DNS 泄漏**。
  - 可选开启 **劫持全部 53 端口**（接管客户端手动填写的 8.8.8.8 等外部 DNS）。
- **灵活的断网策略**：
  - 默认：VPN 断开时自动回退手机普通网络（Wi-Fi / 流量），热点不断网。
  - 可选：在 WebUI 或配置中一键开启 **防泄漏断网 (Kill-Switch)**，VPN 断开立即阻断热点上网，防止直连泄漏。
- **IPv6 防泄漏与 NAT66**：
  - 默认 `block` 模式阻断下游 IPv6（含 RA 广播），防止运营商原生 IPv6 绕过代理泄漏。
  - 支持 `nat66`（内核支持 `ip6table_nat` 且 VPN 有 IPv6 路由时通过 VPN 转发 IPv6，否则自动回退阻断）及 `system` 直通模式。
- **自动修复常见 Android 热点坑点**：
  - 自动禁用 `tether_offload_disabled=1`（防止高通 IPA / 联发科 eBPF 硬件加速绕过 `ip rule` / `iptables`）。
  - 自动配置 `TCPMSS --clamp-mss-to-pmtu`，解决 WireGuard / TUN / OpenVPN 下部分 HTTPS 网页卡顿。
  - 兼容 Android 10–11（策略路由优先级 `17700..17900`）与 Android 12–16+（`20700..20900` 及 Android 15+ `PHYSICAL_LOCAL` 机制）。
  - 所有规则使用独立链 `vpnhs_*` 与固定优先级，支持幂等原子更新与无状态确定性 `clean` 清理，卸载或停止零残留。
- **完整交互方式**：
  - **KernelSU WebUI**：内置移动优先暗黑/浅色自适应控制面板（总览状态、在线设备与 MAC 拉黑、完整可视化配置、实时日志）。
  - **Action 按钮 (`action.sh`)**：在 KernelSU / Magisk 管理器中点击操作按钮即可一键切换开关并查看实时状态。
  - **命令行 (`vpnhotspotctl`)**：Root 终端下直接控制与排错。

---

## 安装与使用

### 1. 下载模块包
前往本仓库的 **Actions** 或 **Releases** 页面下载 `vpnhotspot-ksu-v*.zip`（已内置 `arm64-v8a` / `armeabi-v7a` / `x86_64` 三个架构的纯静态 Go 二进制，刷入时自动选择对应架构）。

### 2. 刷入模块
1. 打开 **KernelSU / KernelSU-Next / APatch / Magisk** 管理器。
2. 进入「模块」->「从本地安装」，选择 `vpnhotspot-ksu-v*.zip`。
3. 重启手机。

### 3. 日常使用
- 正常打开你的代理软件（Clash Meta / FlClash / sing-box / v2rayNG / WireGuard 等）和系统 Wi-Fi 热点 / USB 共享 / 蓝牙共享，**模块会自动接管并转发流量**。
- 在 KernelSU 管理器中点击本模块的 **WebUI** 按钮即可查看实时状态、已连接设备、切换防泄漏开关、配置 DNS/IPv6/接口过滤及查看日志。
- 点击模块卡片的 **Action (▶)** 按钮可快速切换启用/暂停。

---

## 配置文件说明

配置文件持久化保存在 `/data/adb/vpnhotspot/config.json`（模块升级时自动保留，不会被覆盖）：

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

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 是否启用 VPN 热点转发 |
| `leak_protection` | `false` | `false`：VPN 断开回退普通网络；`true`：VPN 断开阻断热点上网（防泄漏） |
| `disable_tether_offload` | `true` | 自动执行 `settings put global tether_offload_disabled 1` |
| `ipv6_mode` | `"block"` | `"block"` 阻断防泄漏 / `"nat66"` IPv6 NAT 共享 / `"system"` 不干预 |
| `clamp_mss` | `true` | 启用 `TCPMSS --clamp-mss-to-pmtu` 防止隧道 MTU 问题 |
| `upstream_interfaces` | `[]` | 自定义上游 VPN 网卡名/通配符/正则（如 `["tun0"]`），留空全自动 |
| `fallback_interfaces` | `[]` | 自定义回退 WAN 网卡，留空自动识别系统默认网络 |
| `downstream_include` | `[]` | 强制纳入管理的热点/P2P 网卡（如 `["p2p-*"]`） |
| `downstream_exclude` | `[]` | 排除不接管的共享网卡（如 `["rndis0"]`） |
| `blocked_macs` | `[]` | 拉黑的客户端 MAC 列表 |
| `dns.enabled` | `true` | 是否启用内置 UDP+TCP DNS 代理（兼容 Fake-IP） |
| `dns.hijack_all` | `false` | `true` 时劫持所有发往外部的 53 端口 DNS 请求 |
| `dns.upstream_servers` | `[]` | 强制指定上游 DNS（经由 VPN 发送），留空自动发现 VPN 的 DNS |
| `dns.fallback_servers` | `["1.1.1.1:53", "8.8.8.8:53"]` | 无法自动发现 VPN DNS 时的备用 DNS（仍经由 VPN 发送） |

修改配置文件后可通过 `vpnhotspotctl reload`（或向守护进程发送 `SIGHUP`）立即热重载。

---

## 命令行管理 (`vpnhotspotctl`)

模块会将 `vpnhotspotctl` 安装至 `/system/bin/vpnhotspotctl`，可在 Root Shell（ADB / Termux `su`）中直接使用：

```sh
vpnhotspotctl status             # 查看实时运行状态
vpnhotspotctl status --json      # JSON 格式输出
vpnhotspotctl toggle             # 切换启用/暂停
vpnhotspotctl enable / disable   # 启用或暂停
vpnhotspotctl start / stop / restart
vpnhotspotctl reload             # 热重载 config.json
vpnhotspotctl interfaces         # 查看所有网卡及自动识别角色
vpnhotspotctl block <mac>        # 拉黑指定 MAC
vpnhotspotctl unblock <mac>      # 解除拉黑
vpnhotspotctl clean              # 彻底清理全部 ip rule 与 iptables/ip6tables 链
vpnhotspotctl logs --lines 100   # 查看最近 100 行日志
```

---

## 本地构建

环境要求：Go 1.24+、`zip`、`bash`。

```bash
make test    # 运行全量单元测试 (带 -race)
make build   # 交叉编译 arm64/arm/x86_64 并打包 dist/vpnhotspot-ksu-v*.zip
```

---

## 常见排查

1. **首次安装后热点流量依然没走代理？**
   - 检查 WebUI 中的「硬件加速状态」：首次自动设置 `tether_offload_disabled=1` 后，请关闭并重新打开一次系统热点使其对当前共享会话生效。
2. **Clash / sing-box 开启了 Fake-IP，热点设备无法访问外网？**
   - 确认 WebUI 中「启用内置 DNS 代理」已打开，并在「DNS 上游服务器」确认已自动识别到 `172.19.0.2:53` 或 `198.18.0.2:53`；若客户端手动配置了固定 DNS，可同时打开「劫持全部 53 端口 DNS」。
   - 确认代理 App 没有在分应用代理中排除关键流量（通常只需正常开启 TUN 模式即可）。
3. **与其他网络模块冲突或想彻底还原系统网络规则？**
   - 在 WebUI 点击「清理规则」或执行 `vpnhotspotctl clean`，卸载模块时 `uninstall.sh` 也会自动执行全量清理。

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

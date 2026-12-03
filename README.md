<div align="center">

# TunHotspot (Rust · KernelSU Module)

**基于 Rust 单线程零 GC 的 Android Root 常驻隧道热点共享模块**

彻底解决手机端热点共享 App 后台被杀导致热点断网、代理共享失效的问题

[![Build](https://github.com/ruiRun0916/TunHotspot/actions/workflows/build.yml/badge.svg)](https://github.com/ruiRun0916/TunHotspot/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/ruiRun0916/TunHotspot?label=Release&color=2563eb)](https://github.com/ruiRun0916/TunHotspot/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-Static%20musl-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Android](https://img.shields.io/badge/Android-10--17-3DDC84?logo=android&logoColor=white)](https://github.com/ruiRun0916/TunHotspot/releases)
[![KernelSU](https://img.shields.io/badge/Root-KernelSU%20%7C%20APatch%20%7C%20Magisk-6750A4)](https://github.com/tiann/KernelSU)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[核心特性](#-核心特性) · [工作原理](#-架构与工作原理) · [前置要求](#-前置要求与兼容生态) · [安装指南](#-安装与升级) · [使用说明](#-使用说明) · [配置详解](#-配置文件详解) · [故障排查](#-常见问题与排查) · [致谢](#-参考项目与致谢)

</div>

---

## 📖 项目简介

在 Android 设备上使用传统的 VPN 热点 App 时，即使授予了 Root 权限和电池优化白名单，在 HyperOS / MIUI、ColorOS、OriginOS、OneUI 等系统中依然可能被 LMKD 或厂商后台策略查杀；App 一旦被杀，热点转发规则随之失效，连接热点的电脑、平板或游戏机就会立刻断网或绕过代理。

本项目（**TunHotspot**）将热点隧道共享的核心能力重构为独立的 **KernelSU / APatch / Magisk 模块**，采用 **Rust** 编写为**单线程、零 GC、纯静态链接**的原生 Root 守护进程 `vpnhotspotd`：

- **直接运行在 Root 层**：开机由 `service.sh` 拉起，自动设置 `oom_score_adj = -900`，彻底脱离 Android App 生命周期限制。
- **极致轻量**：`arm64-v8a` 单二进制约 **1.5 MB**，实测常驻内存仅 **~1.3–1.7 MB RSS**，待机基于内核 `rtnetlink + epoll` **零轮询、零唤醒**。
- **开箱即用**：打开任意代理或组网客户端（如 Clash、sing-box、v2rayNG、WireGuard、AmneziaWG、Tailscale）并开启系统热点 / USB 共享 / 蓝牙共享，模块毫秒级自动接管路由与 DNS，无需任何额外 App。

---

## ✨ 核心特性

- **零 GC 单线程常驻守护进程**
  - 使用 `tokio` 单线程运行时（`flavor = "current_thread"`）+ `musl` 静态编译，无 GC 停顿与额外后台线程。
  - `flock` 文件锁防止重复启动，配合 `service.sh` 轻量异常守护进程，崩溃自动恢复，主动停止或卸载干净退出。
- **纯内核 Netlink 异步事件驱动 & 热路径缓存**
  - 单 Socket 订阅 Linux `rtnetlink` 组播事件（网卡、IP 地址、路由表、策略路由规则），不轮询、不耗电。
  - 防火墙状态缓存（未变更时跳过 `iptables` fork）、硬件加速状态缓存与拓扑指纹触发 `dumpsys`，大幅降低切网时的 CPU 与进程开销。
  - 支持先开热点再开隧道、先开隧道再开热点、代理重连换表、Wi-Fi/5G 切换等场景无缝热切换。
- **纯 Rust ctnetlink 切网防假死 + Fake-IP DNS 强化**
  - **选择性清理连接跟踪 (`flush_conntrack`)**：通过原生 `NETLINK_NETFILTER` (ctnetlink) 仅清理热点子网的陈旧 NAT 会话，不干扰手机自身应用连接，避免切网或代理重启后客户端假死断网。
  - **Fake-IP TTL 上限钳制 (`dns.fake_ip_ttl`)**：自动缩短 `198.18.0.0/15` 与 `fc00::/18` DNS 应答的 TTL（默认 10 秒），代理重启后客户端迅速重新解析。
  - **隧道断线宽限保护 (`vpn_grace_seconds`)**：非 Kill-Switch 模式下代理闪断重连期间短暂阻断（默认 3 秒），防止瞬间回退直连泄漏。
  - **DNS 健康告警与 Conntrack 监控**：上游连续 5 次 DNS 查询失败时在 WebUI 提示代理 App 可能被冻结；实时显示内核连接跟踪表占用。
- **精准识别 Android 10–17+ 拓扑**
  - 自动适配 Android 10–11（策略路由优先级 `17650..17900`）与 Android 12–17+（`20650..20900` 及 Android 15+ `PHYSICAL_LOCAL` 本地网络架构）。
  - 结合 `dumpsys connectivity`（`TRANSPORT_VPN`）与隧道特征识别，自动屏蔽 5G IMS / 切片蜂窝网卡（如 `rmnet_data4`）及内核占位网卡（`tunl*`/`ip_vti*`/`ip6gre*`）误判。
  - 原生支持 `tun*`、`tap*`、`wg*`、`awg*`（AmneziaWG）、`ppp*`、`xfrm*`、`ipsec*`、`tailscale*`、`warp*`、`proton*`、`mullvad*`、`nordlynx*` 与 Root 模式自定义路由表。
- **按设备直连分流（Bypass）与出口 TTL 伪装**
  - 支持指定任意热点客户端 MAC **绕过隧道直连回退网络**（配备独立直连 DNS 监听器，支持 WebUI 一键切换“直连 / 走代理”），拉黑规则优先级高于直连。
  - 可选配置 **热点出口 TTL 伪装 (`ttl_fix`)**（如统一为 64），内核不支持 `xt_TTL` 时自动降级告警而不影响转发。
- **内置异步 UDP + TCP DNS 代理（完整兼容 Fake-IP）**
  - 自动发现隧道分配的 DNS 服务器（如 Clash / sing-box 的 `172.19.0.2`、`198.18.0.2`），通过 `SO_MARK` + `SO_BINDTODEVICE` 严格经由隧道转发。
  - 可选开启 **劫持全部 53 端口 (`dns.hijack_all`)**，连客户端手填的 `8.8.8.8` 等外部 DNS 也一并收拢。
- **灵活的断网策略、IPv6 防护与常见坑点规避**
  - **断网策略**：默认平滑回退手机普通网络（带 3 秒重连宽限）；可一键开启 **防泄漏断网 (Kill-Switch)**。
  - **IPv6 模式**：默认 `block`（阻断下游 IPv6 与 RA 广播防泄漏）；支持 `nat66` 与 `system`。
  - 自动设置 `tether_offload_disabled = 1` 与 `TCPMSS --clamp-mss-to-pmtu`，所有规则封装在 `vpnhs_*` 专属链内，停止/卸载零残留。
- **极轻量 Material Design 3 控制面板 & 管理器集成**
  - 纯原生 HTML + CSS + Vanilla JS + 内联 SVG（零第三方前端框架），浅色/深色主题自动适配。
  - 支持在 KernelSU / APatch / Magisk 模块列表实时展示当前共享状态（`module_status`），并支持管理器内 `updateJson` 一键在线更新。

---

## 🧩 架构与工作原理

> **关键设计**：热点设备的日常大流量（视频、下载、游戏）**100% 走 Linux 内核态转发**，不经过用户态守护进程，因此能跑满手机硬件与代理隧道本身的极限吞吐与最低延迟；Rust 守护进程仅负责低开销的控制面调谐与轻量 DNS 代理。

```text
热点设备 (PC / 平板 / 游戏机)
   │
   ├── 常规 TCP/UDP/ICMP 流量 (100% Linux 内核态高速转发，不经过用户态)
   │     ├─► [直连设备] mangle vpnhs_pre (fwmark) ─► ip rule [20650] ─► 回退 WAN (wlan0 / rmnet)
   │     └─► [默认设备] ip rule [20700 / 17700] lookup <隧道路由表>
   │           └─► iptables vpnhs_fwd (ACL/放行) + vpnhs_mangle (TCPMSS) + vpnhs_ttl (可选)
   │                 └─► iptables vpnhs_nat (MASQUERADE) ─► tun0 / wg0 ─► 代理节点
   │
   └── DNS 查询 (53 端口，兼容 Clash / sing-box Fake-IP + TTL 钳制)
         └─► iptables vpnhs_dns_nat (DNAT) ─► vpnhotspotd 内置 UDP/TCP DNS 代理
               ├─► [直连设备] SO_MARK + SO_BINDTODEVICE(fallback) ─► 普通 DNS
               └─► [默认设备] SO_MARK + SO_BINDTODEVICE(tun0) ─► 隧道 DNS (如 172.19.0.2:53)
```

---

## 🔗 前置要求与兼容生态

### 1. Root 框架（任选其一）
- **[KernelSU](https://github.com/tiann/KernelSU)**（推荐，原生支持 WebUI、Action 按钮与在线更新）
- **[KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next)**（原生支持 WebUI、Action 按钮与在线更新）
- **[APatch](https://github.com/bmax121/APatch)**（原生支持 WebUI、Action 按钮与在线更新）
- **[Magisk](https://github.com/topjohnwu/Magisk)** v20.4+（支持模块运行、Action 与在线更新；如需 WebUI，可搭配 **[WebUI-X](https://github.com/MMRLApp/WebUI-X-Portable)** 或 **[KsuWebUIStandalone](https://github.com/5ec1cff/KsuWebUIStandalone)**）

### 2. 系统与架构支持
- **Android 版本**：Android 10 – Android 17（API 29 – 37+）
- **CPU 架构**：`arm64-v8a`、`armeabi-v7a`、`x86_64`（同一 zip 包内置全部架构，刷入时自动筛选并清理其余架构文件）

### 3. 常见兼容的代理 / 隧道客户端
- **[Clash Meta / mihomo](https://github.com/MetaCubeX/mihomo)**（含 [ClashMetaForAndroid](https://github.com/MetaCubeX/ClashMetaForAndroid) / [FlClash](https://github.com/chen08209/FlClash)）
- **[sing-box](https://github.com/SagerNet/sing-box)**（Android 客户端 SFA / [NekoBoxForAndroid](https://github.com/MatsuriDayo/NekoBoxForAndroid)）
- **[v2rayNG](https://github.com/2dust/v2rayNG)**
- **[WireGuard](https://github.com/WireGuard/wireguard-android)** / AmneziaWG（App 模式与内核 `wg0`/`awg0` 模式均支持）
- **[Tailscale](https://github.com/tailscale/tailscale-android)**、OpenVPN、Cloudflare WARP 等标准 TUN / 隧道工具

---

## 📦 安装与升级

### 1. 下载模块包
- **正式版下载**：前往本仓库 [Releases 页面](https://github.com/ruiRun0916/TunHotspot/releases/latest) 下载最新的 `tunhotspot-ksu-v*.zip`。
- **最新构建包**：也可在 [GitHub Actions](https://github.com/ruiRun0916/TunHotspot/actions/workflows/build.yml) 的构建产物中下载。

### 2. 刷入步骤
1. 打开 **KernelSU / KernelSU-Next / APatch / Magisk** 管理器。
2. 进入「模块」→「从本地安装」，选择下载好的 `tunhotspot-ksu-v*.zip`。
3. 等待刷入完成并**重启手机**。
4. 重启后开启你的代理软件和手机热点即可自动生效。

> **升级与在线更新说明**：
> - 从旧版 `v2.0.x` 覆盖刷入 `v2.1.0+` 时，由于模块 ID (`vpnhotspot_ksu`) 与数据目录 (`/data/adb/vpnhotspot`) 保持不变，原有配置会自动保留并无缝升级。
> - 从 `v2.1.0` 起内置 `updateJson`，后续有新版本时可在 KernelSU / APatch / Magisk 模块列表直接点击「更新」一键完成。

---

## 🖥️ 使用说明

### 1. KernelSU WebUI 面板
在 KernelSU / KernelSU-Next / APatch 管理器中，点击模块卡片上的 **WebUI** 按钮即可打开控制面板：
- **总览**：一键总开关、查看守护进程 PID / 运行时长 / 实时内存占用（RSS）、当前隧道与回退网络、连接跟踪表占用、DNS 健康状态与服务器列表，以及启停 / 重启 / 清理规则快捷按钮。
- **设备**：查看已连接的热点客户端（设备名、IP、MAC、邻居状态），支持一键切换「直连 / 走代理」以及「拉黑 / 解封」。
- **配置**：可视化配置防泄漏断网、宽限秒数、连接跟踪清理、TTL 伪装、模块列表实时状态、IPv6 模式、DNS 代理与 Fake-IP TTL 上限、自定义接口规则（默认仅展示活跃网卡并支持展开全部），保存后热更新立即生效。
- **日志**：实时查看彩色分级运行日志并支持一键刷新和复制。

### 2. 管理器 Action (▶) 快捷开关
在 KernelSU / APatch / Magisk 模块列表中，直接点击本模块的 **操作 (▶)** 按钮，即可快速切换「启用 / 暂停」并回显当前运行状态。

### 3. Root 命令行 (`vpnhotspotctl`)
模块会自动安装 `/system/bin/vpnhotspotctl`，可在 ADB Shell 或 Termux（`su`）中直接使用：

| 命令 | 说明 |
| --- | --- |
| `vpnhotspotctl status` | 查看实时运行状态（含 Rust 内存占用、隧道、热点、DNS、Conntrack 与客户端数） |
| `vpnhotspotctl status --json` | 以 JSON 格式输出完整状态 |
| `vpnhotspotctl toggle` | 切换启用 / 暂停热点共享 |
| `vpnhotspotctl enable` / `disable` | 显式启用或暂停共享 |
| `vpnhotspotctl start` / `stop` / `restart` | 启动、优雅停止或重启守护进程 |
| `vpnhotspotctl reload` | 手动热重载 `/data/adb/vpnhotspot/config.json` |
| `vpnhotspotctl interfaces` | 列出所有网卡及自动识别角色（`vpn`/`fallback`/`downstream`） |
| `vpnhotspotctl bypass <mac>` | 将指定客户端 MAC 设为直连绕过隧道 |
| `vpnhotspotctl unbypass <mac>` | 恢复指定客户端 MAC 走隧道共享 |
| `vpnhotspotctl block <mac>` | 拉黑指定客户端 MAC 地址 |
| `vpnhotspotctl unblock <mac>` | 解除拉黑指定 MAC 地址 |
| `vpnhotspotctl clean` | 彻底清理本模块创建的全部 `ip rule` 与 `iptables`/`ip6tables` 链 |
| `vpnhotspotctl logs --lines 100` | 查看最近 100 行守护进程日志 |

---

## ⚙️ 配置文件详解

配置文件持久化保存在 `/data/adb/vpnhotspot/config.json`（权限 `0600`）：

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
  "bypass_macs": [],
  "vpn_grace_seconds": 3,
  "flush_conntrack": true,
  "ttl_fix": 0,
  "module_status": true,
  "dns": {
    "enabled": true,
    "hijack_all": false,
    "upstream_servers": [],
    "fallback_servers": [
      "1.1.1.1:53",
      "8.8.8.8:53"
    ],
    "timeout_ms": 3000,
    "fake_ip_ttl": 10
  },
  "log_level": "info"
}
```

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `enabled` | `bool` | `true` | 总开关：是否启用热点流量接管 |
| `leak_protection` | `bool` | `false` | `false`：隧道断开回退普通网络；`true`：隧道断开自动阻断热点防直连泄漏 |
| `disable_tether_offload` | `bool` | `true` | 开机自动设置 `tether_offload_disabled=1` 关闭硬件共享加速 |
| `ipv6_mode` | `string` | `"block"` | `"block"`（阻断防泄漏）/ `"nat66"`（内核 `ip6table_nat` 共享，不支持则自动回退阻断）/ `"system"`（不干预） |
| `clamp_mss` | `bool` | `true` | 开启 `TCPMSS --clamp-mss-to-pmtu` 防止低 MTU 隧道下网页卡顿 |
| `upstream_interfaces` | `string[]` | `[]` | 自定义上游隧道网卡列表（支持通配符如 `tun*` 或 `re:` 正则），留空全自动 |
| `fallback_interfaces` | `string[]` | `[]` | 自定义回退 WAN 网卡列表，留空自动识别系统默认网络 |
| `downstream_include` | `string[]` | `[]` | 强制纳入管理的热点/P2P 网卡（如 `["p2p-*", "wlan1"]`） |
| `downstream_exclude` | `string[]` | `[]` | 排除不接管的共享网卡（如 `["rndis0"]`） |
| `blocked_macs` | `string[]` | `[]` | 拉黑的客户端 MAC 地址列表（优先级高于 `bypass_macs`） |
| `bypass_macs` | `string[]` | `[]` | 绕过隧道直接走回退网络的客户端 MAC 列表（含独立直连 DNS） |
| `vpn_grace_seconds` | `number` | `3` | 非 Kill-Switch 模式下隧道闪断的宽限阻断秒数（`0`–`30`，`0` 为关闭） |
| `flush_conntrack` | `bool` | `true` | 上游/网络切换时通过 ctnetlink 定向清理热点子网旧连接跟踪记录 |
| `ttl_fix` | `number` | `0` | 热点出口 TTL/HL 改写值（`0` 关闭，常用 `64`；需内核支持 `xt_TTL`） |
| `module_status` | `bool` | `true` | 是否在 KernelSU / Magisk 模块列表描述前显示实时共享状态 |
| `dns.enabled` | `bool` | `true` | 是否启用内置 UDP + TCP DNS 代理（兼容 Fake-IP） |
| `dns.hijack_all` | `bool` | `false` | `true` 时同时劫持客户端发往外部（如 `8.8.8.8:53`）的 DNS 请求 |
| `dns.upstream_servers` | `string[]` | `[]` | 强制指定上游 DNS（仍经由隧道发送），留空自动探测隧道 DNS |
| `dns.fallback_servers` | `string[]` | `["1.1.1.1:53", "8.8.8.8:53"]` | 自动探测不到隧道 DNS 时的备用 DNS（经由隧道发送） |
| `dns.timeout_ms` | `number` | `3000` | 单次上游 DNS 查询超时时间（范围 `500`–`30000` ms） |
| `dns.fake_ip_ttl` | `number` | `10` | 对 Fake-IP（`198.18.0.0/15`、`fc00::/18`）应答设置的 TTL 上限秒数（`0` 不限制） |
| `log_level` | `string` | `"info"` | 日志级别：`debug` / `info` / `warn` / `error` |

---

## 🛠️ 常见问题与排查

1. **首次刷入后，连上热点发现还是走的运营商直连？**
   - 检查 WebUI 总览页中的「硬件加速」是否为 `已禁用 (正常)`。首次自动写入 `tether_offload_disabled=1` 后，请**关闭并重新开启一次手机热点**，让系统重新建立无硬件卸载的共享会话。
2. **手机 Wi-Fi/5G 切换或代理重连后，电脑连着热点却暂时没网？**
   - `v2.1.0` 已默认启用「切换时清理连接跟踪」与「Fake-IP TTL 钳制（10s）」。若仍偶发无网，检查 WebUI 顶部是否出现「DNS 上游连续失败」提示——这通常说明代理 App 自身被系统墓碑/省电策略冻结了，切回代理 App 或为其关闭电池优化即可恢复。
3. **Clash / sing-box 开启 Fake-IP 后，热点设备打不开外网？**
   - 确认 WebUI 配置中「启用内置 DNS 代理」已打开，并在总览页「DNS 上游服务器」看到已自动识别出隧道 DNS（例如 `172.19.0.2:53` 或 `198.18.0.2:53`）。
   - 如果连接热点的设备手动配置了固定 DNS（如 `8.8.8.8` 或 `114.114.114.114`），请同时打开「劫持全部 53 端口 DNS」。
4. **热点设备能访问部分网页，但个别 HTTPS 站点一直转圈加载不出来？**
   - 确认「TCP MSS 钳制」处于开启状态（默认开启），它会自动修正 WireGuard / TUN 隧道与 Wi-Fi 1500 MTU 之间的差异。
5. **如何完全还原系统网络规则或排查冲突？**
   - 在 WebUI 点击「清理规则」或执行 `vpnhotspotctl clean` 即可一键清除全部规则；在管理器中卸载模块并重启时，`uninstall.sh` 会自动停止服务、清理全部规则并移除 `/data/adb/vpnhotspot` 数据目录。

---

## 🧑‍💻 从源码自行构建

本项目使用 Rust 自包含 `musl` 静态链接与 `rust-lld`，**无需安装 Android NDK 或交叉编译版 GCC**。

### 依赖环境
- [Rust](https://www.rust-lang.org/tools/install)（通过 `rustup` 安装）
- `bash`、`zip`

### 构建命令
```bash
# 1. 安装三个 Android 架构对应的 musl 静态目标
rustup target add \
  aarch64-unknown-linux-musl \
  armv7-unknown-linux-musleabihf \
  x86_64-unknown-linux-musl

# 2. 运行全部单元测试与环回 DNS 集成测试
make test

# 3. 交叉编译并打包可刷入模块 -> dist/tunhotspot-ksu-v*.zip
make build
```

### 仓库目录结构
```text
.
├── .cargo/config.toml         # 三架构 musl + rust-lld 自包含静态链接配置
├── .github/workflows/build.yml# GitHub Actions 自动测试、三架构构建与 Release 发布
├── Cargo.toml / Cargo.lock    # Rust 项目与精简纯 Rust 依赖清单
├── update.json / CHANGELOG.md # KernelSU / Magisk 在线更新清单与更新日志
├── src/
│   ├── main.rs                # CLI 入口与后台守护进程启停控制
│   ├── daemon.rs              # 单线程 Netlink 调谐主循环、Unix Socket IPC、日志与设备汇总
│   ├── netstate.rs            # rtnetlink 拓扑快照、策略路由对账、Android 10-17+ 隧道/热点识别
│   ├── firewall.rs            # 原子 iptables-restore / ip6tables-restore 规则引擎与状态缓存
│   ├── dnsproxy.rs            # 异步双路由 UDP + TCP DNS 代理与 Fake-IP TTL 钳制
│   ├── conntrack.rs           # 纯 Rust NETLINK_NETFILTER 选择性连接跟踪清理
│   ├── module_status.rs       # module.prop 实时状态原子更新
│   ├── android.rs             # SDK 版本、规则优先级、VmRSS、dumpsys 探测、Conntrack 与 DHCP 租约
│   └── config.rs              # 配置文件原子读写与校验
├── module/                    # KernelSU / APatch / Magisk 模块模板
│   ├── module.prop            # 模块元信息与 updateJson
│   ├── customize.sh           # 刷入安装脚本（自动识别架构、保留用户配置）
│   ├── service.sh             # 开机后台自启与轻量异常守护
│   ├── action.sh              # 管理器快捷开关脚本
│   ├── uninstall.sh           # 卸载全量规则清理脚本
│   ├── system/bin/vpnhotspotctl
│   └── webroot/               # 极轻量原生 Material Design 3 WebUI
└── scripts/build.sh           # 一键交叉编译与 zip 打包脚本
```

---

## 🙏 参考项目与致谢

本项目的实现与设计参考或依赖了以下优秀开源项目（点击可跳转对应仓库）：

- **[Mygod/VPNHotspot](https://github.com/Mygod/VPNHotspot)** — 原版 Android VPN Hotspot 项目；本项目深度参考其 Android 10–17 策略路由优先级区间、`local_network` / `PHYSICAL_LOCAL` 机制、`iptables-restore --noflush` 原子清理以及硬件卸载处理等宝贵文档与实践经验。
- **[tiann/KernelSU](https://github.com/tiann/KernelSU)** / **[KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next)** — 提供内核级 Root 模块机制与 WebUI `ksu.exec` 桥接规范。
- **[bmax121/APatch](https://github.com/bmax121/APatch)** & **[topjohnwu/Magisk](https://github.com/topjohnwu/Magisk)** — Android Root 模块生态与通用刷入规范兼容。
- **核心 Rust 依赖库**：
  - [tokio-rs/tokio](https://github.com/tokio-rs/tokio) — 单线程异步事件驱动运行时
  - [rust-netlink/rtnetlink](https://github.com/rust-netlink/rtnetlink) — 纯 Rust Linux `rtnetlink` 客户端与组播事件流
  - [rust-lang/socket2](https://github.com/rust-lang/socket2) — 底层 `SO_MARK` / `SO_BINDTODEVICE` Socket 控制
  - [serde-rs/serde](https://github.com/serde-rs/serde) & [serde-rs/json](https://github.com/serde-rs/json) — 零拷贝风格配置与 IPC JSON 序列化
  - [rust-lang/regex](https://github.com/rust-lang/regex) (`regex-lite`) — 轻量无膨胀正则匹配

---

## 📄 开源协议

本项目基于 [GNU General Public License v3.0](LICENSE) 开源。

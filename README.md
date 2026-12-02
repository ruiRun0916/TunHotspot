<div align="center">

# VPN Hotspot (Rust · KernelSU Module)

**基于 Rust 单线程零 GC 的 Android Root 常驻 VPN 热点共享模块**

彻底解决手机端 VPN 热点 App 后台被杀导致热点断网、代理共享失效的问题

[![Build](https://github.com/ruiRun0916/VPNHotspot-/actions/workflows/build.yml/badge.svg)](https://github.com/ruiRun0916/VPNHotspot-/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/ruiRun0916/VPNHotspot-?label=Release&color=2563eb)](https://github.com/ruiRun0916/VPNHotspot-/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-Static%20musl-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Android](https://img.shields.io/badge/Android-10--17-3DDC84?logo=android&logoColor=white)](https://github.com/ruiRun0916/VPNHotspot-/releases)
[![KernelSU](https://img.shields.io/badge/Root-KernelSU%20%7C%20APatch%20%7C%20Magisk-6750A4)](https://github.com/tiann/KernelSU)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[核心特性](#-核心特性) · [工作原理](#-架构与工作原理) · [前置要求](#-前置要求与兼容生态) · [安装指南](#-安装与升级) · [使用说明](#-使用说明) · [配置详解](#-配置文件详解) · [故障排查](#-常见问题与排查) · [致谢](#-参考项目与致谢)

</div>

---

## 📖 项目简介

在 Android 设备上使用传统的 VPN 热点 App 时，即使授予了 Root 权限和电池优化白名单，在 HyperOS / MIUI、ColorOS、OriginOS、OneUI 等系统中依然可能被 LMKD 或厂商后台策略查杀；App 一旦被杀，热点转发规则随之失效，连接热点的电脑、平板或游戏机就会立刻断网或绕过代理。

本项目将 VPN 热点共享的核心能力重构为独立的 **KernelSU / APatch / Magisk 模块**，采用 **Rust** 编写为**单线程、零 GC、纯静态链接**的原生 Root 守护进程 `vpnhotspotd`：

- **直接运行在 Root 层**：开机由 `service.sh` 拉起，自动设置 `oom_score_adj = -900`，彻底脱离 Android App 生命周期限制。
- **极致轻量**：`arm64-v8a` 单二进制仅 **1.5 MB**，实测常驻内存仅 **~1.7 MB RSS**，待机基于内核 `rtnetlink + epoll` **零轮询、零唤醒**。
- **开箱即用**：打开任意代理客户端（如 Clash、sing-box、v2rayNG、WireGuard）并开启系统热点 / USB 共享 / 蓝牙共享，模块毫秒级自动接管路由与 DNS，无需任何额外 App。

---

## ✨ 核心特性

- **零 GC 单线程常驻守护进程**
  - 使用 `tokio` 单线程运行时（`flavor = "current_thread"`）+ `musl` 静态编译，无 GC 停顿与额外后台线程。
  - `flock` 文件锁防止重复启动，配合 `service.sh` 轻量异常守护进程，崩溃自动恢复，主动停止或卸载干净退出。
- **纯内核 Netlink 异步事件驱动**
  - 单 Socket 订阅 Linux `rtnetlink` 组播事件（网卡、IP 地址、路由表、策略路由规则），不轮询、不耗电。
  - 支持先开热点再开 VPN、先开 VPN 再开热点、VPN 重连换表、Wi-Fi/5G 切换等场景无缝热切换。
- **精准识别 Android 10–17+ 拓扑**
  - 自动适配 Android 10–11（策略路由优先级 `17700..17900`）与 Android 12–17+（`20700..20900` 及 Android 15+ `PHYSICAL_LOCAL` 本地网络架构）。
  - 结合 `dumpsys connectivity`（`TRANSPORT_VPN`）与隧道特征识别，自动屏蔽 5G IMS / 切片蜂窝网卡（如 `rmnet_data4`）误判。
  - 同时支持标准 Android `VpnService`（`tun*`/`wg*`/`ppp*`/`xfrm*`/`ipsec*`）与 Root 模式 TUN 代理（如 Clash/sing-box 自定义路由表）。
- **内置异步 UDP + TCP DNS 代理（完整兼容 Fake-IP）**
  - 自动发现 VPN 分配的 DNS 服务器（如 Clash / sing-box 的 `172.19.0.2`、`198.18.0.2`），通过 `SO_MARK` + `SO_BINDTODEVICE` 严格经由 VPN 转发，避免系统 `dnsmasq` 走运营商直连造成 DNS 污染或 Fake-IP 失效。
  - 可选开启 **劫持全部 53 端口 (`dns.hijack_all`)**，连客户端手填的 `8.8.8.8` 等外部 DNS 也一并收拢至代理。
- **灵活的断网策略与 IPv6 防护**
  - **VPN 断开策略**：默认平滑回退手机普通网络（Wi-Fi / 流量）；支持在 WebUI 或配置中一键开启 **防泄漏断网 (Kill-Switch)**，VPN 断开即刻阻断热点上网。
  - **IPv6 模式**：默认 `block`（阻断下游 IPv6 与 RA 广播，防止运营商原生 IPv6 绕过代理泄漏）；支持 `nat66`（内核支持 `ip6table_nat` 且 VPN 具备 IPv6 路由时通过 VPN 共享 IPv6，否则自动安全回退至 `block`）与 `system` 直通模式。
- **自动规避 Android 热点常见坑点**
  - 开机自动设置 `tether_offload_disabled = 1`，防止高通 IPA / 联发科 eBPF 硬件共享加速绕过 `ip rule` 与 `iptables`。
  - 自动配置 `TCPMSS --clamp-mss-to-pmtu`，解决 WireGuard / OpenVPN / TUN 隧道 MTU 较小引起的 HTTPS 网页加载卡顿。
  - 所有防火墙规则封装于模块专属链 `vpnhs_*`，通过 `iptables-restore -w --noflush` 原子更新，提供确定性 `clean` 清理，停止/卸载零残留。
- **极轻量 Material Design 3 控制面板**
  - 纯原生 HTML + CSS + Vanilla JS + 内联 SVG（零第三方前端框架、零外部字体，压缩后仅约 12 KB），浅色/深色主题自动适配。
  - 支持实时查看 Rust 内存占用（RSS）、VPN/热点状态、在线客户端管理与 MAC 拉黑、可视化配置热生效与彩色运行日志。

---

## 🧩 架构与工作原理

> **关键设计**：热点设备的日常大流量（视频、下载、游戏）**100% 走 Linux 内核态转发**，不经过用户态守护进程，因此能跑满手机硬件与代理隧道本身的极限吞吐与最低延迟；Rust 守护进程仅负责低开销的控制面调谐与轻量 DNS 代理。

```text
热点设备 (PC / 平板 / 游戏机)
   │
   ├── 常规 TCP/UDP/ICMP 流量 (100% Linux 内核态高速转发，不经过用户态)
   │     └─► 热点网卡 (wlan2 / ap0 / rndis0 / bt-pan)
   │           └─► ip rule [20700 / 17700] lookup <VPN 路由表>
   │                 └─► iptables vpnhs_fwd (ACL / 放行) + vpnhs_mangle (TCPMSS)
   │                       └─► iptables vpnhs_nat (MASQUERADE) ─► tun0 / wg0 ─► 代理节点
   │
   └── DNS 查询 (53 端口，兼容 Clash / sing-box Fake-IP)
         └─► iptables vpnhs_dns_nat (DNAT) ─► vpnhotspotd 内置 UDP/TCP DNS 代理
               └─► SO_MARK + SO_BINDTODEVICE(tun0) ─► VPN DNS (如 172.19.0.2:53)
```

---

## 🔗 前置要求与兼容生态

### 1. Root 框架（任选其一）
- **[KernelSU](https://github.com/tiann/KernelSU)**（推荐，原生支持 WebUI 与 Action 按钮）
- **[KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next)**（原生支持 WebUI 与 Action 按钮）
- **[APatch](https://github.com/bmax121/APatch)**（原生支持 WebUI 与 Action 按钮）
- **[Magisk](https://github.com/topjohnwu/Magisk)** v20.4+（支持模块运行与 Action 按钮；如需在 Magisk 下使用 WebUI，可搭配 **[WebUI-X](https://github.com/MMRLApp/WebUI-X-Portable)** 或 **[KsuWebUIStandalone](https://github.com/5ec1cff/KsuWebUIStandalone)**）

### 2. 系统与架构支持
- **Android 版本**：Android 10 – Android 17（API 29 – 37+）
- **CPU 架构**：`arm64-v8a`、`armeabi-v7a`、`x86_64`（同一 zip 包内置全部架构，刷入时自动筛选并清理其余架构文件）

### 3. 常见兼容的代理 / VPN 客户端
- **[Clash Meta / mihomo](https://github.com/MetaCubeX/mihomo)**（含 [ClashMetaForAndroid](https://github.com/MetaCubeX/ClashMetaForAndroid) / [FlClash](https://github.com/chen08209/FlClash)）
- **[sing-box](https://github.com/SagerNet/sing-box)**（Android 客户端 SFA / [NekoBoxForAndroid](https://github.com/MatsuriDayo/NekoBoxForAndroid)）
- **[v2rayNG](https://github.com/2dust/v2rayNG)**
- **[WireGuard](https://github.com/WireGuard/wireguard-android)**（App 模式与内核 `wg0` 模式均支持）
- **[Tailscale](https://github.com/tailscale/tailscale-android)**、OpenVPN 等标准 TUN / 隧道 VPN

---

## 📦 安装与升级

### 1. 下载模块包
- **正式版下载**：前往本仓库 [Releases 页面](https://github.com/ruiRun0916/VPNHotspot-/releases/latest) 下载最新的 `vpnhotspot-ksu-v*.zip`。
- **最新构建包**：也可在 [GitHub Actions](https://github.com/ruiRun0916/VPNHotspot-/actions/workflows/build.yml) 的构建产物中下载。

### 2. 刷入步骤
1. 打开 **KernelSU / KernelSU-Next / APatch / Magisk** 管理器。
2. 进入「模块」→「从本地安装」，选择下载好的 `vpnhotspot-ksu-v*.zip`。
3. 等待刷入完成并**重启手机**。
4. 重启后开启你的代理软件和手机热点即可自动生效。

> **升级说明**：覆盖刷入新版本时，`/data/adb/vpnhotspot/config.json` 中的个性化配置会**自动完整保留**，无需重新设置。

---

## 🖥️ 使用说明

### 1. KernelSU WebUI 面板
在 KernelSU / KernelSU-Next / APatch 管理器中，点击模块卡片上的 **WebUI** 按钮即可打开控制面板：
- **总览**：一键总开关、查看守护进程 PID / 运行时长 / 实时内存占用（RSS）、当前 VPN 与回退网络、活跃热点接口与 DNS 转发统计，以及启停 / 重启 / 清理规则快捷按钮。
- **设备**：查看已连接的热点客户端（设备名、IP、MAC、邻居状态），支持一键拉黑/解封指定 MAC。
- **配置**：可视化配置防泄漏断网、硬件加速禁用、TCP MSS 钳制、IPv6 三段式模式切换、DNS 代理与全 53 劫持、自定义上游/下游接口规则与日志级别，保存后热更新立即生效。
- **日志**：实时查看彩色分级运行日志并支持一键刷新和复制。

### 2. 管理器 Action (▶) 快捷开关
在 KernelSU / APatch / Magisk 模块列表中，直接点击本模块的 **操作 (▶)** 按钮，即可快速切换「启用 / 暂停」并回显当前运行状态。

### 3. Root 命令行 (`vpnhotspotctl`)
模块会自动安装 `/system/bin/vpnhotspotctl`，可在 ADB Shell 或 Termux（`su`）中直接使用：

| 命令 | 说明 |
| --- | --- |
| `vpnhotspotctl status` | 查看实时运行状态（含 Rust 内存占用、VPN、热点、DNS 与客户端数） |
| `vpnhotspotctl status --json` | 以 JSON 格式输出完整状态 |
| `vpnhotspotctl toggle` | 切换启用 / 暂停 VPN 热点共享 |
| `vpnhotspotctl enable` / `disable` | 显式启用或暂停共享 |
| `vpnhotspotctl start` / `stop` / `restart` | 启动、优雅停止或重启守护进程 |
| `vpnhotspotctl reload` | 手动热重载 `/data/adb/vpnhotspot/config.json` |
| `vpnhotspotctl interfaces` | 列出所有网卡及自动识别角色（`vpn`/`fallback`/`downstream`） |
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

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `enabled` | `bool` | `true` | 总开关：是否启用 VPN 热点流量接管 |
| `leak_protection` | `bool` | `false` | `false`：VPN 断开回退普通网络；`true`：VPN 断开自动阻断热点防直连泄漏 |
| `disable_tether_offload` | `bool` | `true` | 开机自动设置 `tether_offload_disabled=1` 关闭硬件共享加速 |
| `ipv6_mode` | `string` | `"block"` | `"block"`（阻断防泄漏）/ `"nat66"`（内核 `ip6table_nat` 共享，不支持则自动回退阻断）/ `"system"`（不干预） |
| `clamp_mss` | `bool` | `true` | 开启 `TCPMSS --clamp-mss-to-pmtu` 防止低 MTU 隧道下网页卡顿 |
| `upstream_interfaces` | `string[]` | `[]` | 自定义上游 VPN 网卡列表（支持通配符如 `tun*` 或 `re:` 正则），留空全自动 |
| `fallback_interfaces` | `string[]` | `[]` | 自定义回退 WAN 网卡列表，留空自动识别系统默认网络 |
| `downstream_include` | `string[]` | `[]` | 强制纳入管理的热点/P2P 网卡（如 `["p2p-*", "wlan1"]`） |
| `downstream_exclude` | `string[]` | `[]` | 排除不接管的共享网卡（如 `["rndis0"]`） |
| `blocked_macs` | `string[]` | `[]` | 拉黑的客户端 MAC 地址列表（自动转为小写标准格式） |
| `dns.enabled` | `bool` | `true` | 是否启用内置 UDP + TCP DNS 代理（兼容 Fake-IP） |
| `dns.hijack_all` | `bool` | `false` | `true` 时同时劫持客户端发往外部（如 `8.8.8.8:53`）的 DNS 请求 |
| `dns.upstream_servers` | `string[]` | `[]` | 强制指定上游 DNS（仍经由 VPN 发送），留空自动探测 VPN 的 DNS |
| `dns.fallback_servers` | `string[]` | `["1.1.1.1:53", "8.8.8.8:53"]` | 自动探测不到 VPN DNS 时的备用 DNS（经由 VPN 发送） |
| `dns.timeout_ms` | `number` | `3000` | 单次上游 DNS 查询超时时间（范围 `500`–`30000` ms） |
| `log_level` | `string` | `"info"` | 日志级别：`debug` / `info` / `warn` / `error` |

---

## 🛠️ 常见问题与排查

1. **首次刷入后，连上热点发现还是走的运营商直连？**
   - 检查 WebUI 总览页中的「硬件加速」是否为 `已禁用 (正常)`。首次自动写入 `tether_offload_disabled=1` 后，请**关闭并重新开启一次手机热点**，让系统重新建立无硬件卸载的共享会话。
2. **Clash / sing-box 开启 Fake-IP 后，热点设备打不开外网？**
   - 确认 WebUI 配置中「启用内置 DNS 代理」已打开，并在总览页「DNS 上游服务器」看到已自动识别出 VPN DNS（例如 `172.19.0.2:53` 或 `198.18.0.2:53`）。
   - 如果连接热点的设备手动配置了固定 DNS（如 `8.8.8.8` 或 `114.114.114.114`），请同时打开「劫持全部 53 端口 DNS」。
3. **热点设备能访问部分网页，但个别 HTTPS 站点一直转圈加载不出来？**
   - 确认「TCP MSS 钳制」处于开启状态（默认开启），它会自动修正 WireGuard / TUN 隧道与 Wi-Fi 1500 MTU 之间的差异。
4. **如何完全还原系统网络规则或排查冲突？**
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

# 3. 交叉编译并打包可刷入模块 -> dist/vpnhotspot-ksu-v*.zip
make build
```

### 仓库目录结构
```text
.
├── .cargo/config.toml         # 三架构 musl + rust-lld 自包含静态链接配置
├── .github/workflows/build.yml# GitHub Actions 自动测试、三架构构建与 Release 发布
├── Cargo.toml / Cargo.lock    # Rust 项目与精简纯 Rust 依赖清单
├── src/
│   ├── main.rs                # CLI 入口与后台守护进程启停控制
│   ├── daemon.rs              # 单线程 Netlink 调谐主循环、Unix Socket IPC、日志与设备汇总
│   ├── netstate.rs            # rtnetlink 拓扑快照、策略路由对账、Android 10-17+ VPN/热点识别
│   ├── firewall.rs            # 原子 iptables-restore / ip6tables-restore 规则引擎与 Clean
│   ├── dnsproxy.rs            # 异步 UDP + TCP DNS 代理（SO_MARK + SO_BINDTODEVICE）
│   ├── android.rs             # SDK 版本、规则优先级、VmRSS、dumpsys DNS/VPN 探测与 DHCP 租约
│   └── config.rs              # 配置文件原子读写与校验
├── module/                    # KernelSU / APatch / Magisk 模块模板
│   ├── module.prop            # 模块元信息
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

(() => {
  const BIN = '/data/adb/modules/vpnhotspot_ksu/bin/vpnhotspotd';
  const DATA_DIR = '/data/adb/vpnhotspot';

  let callbackSeq = 0;
  let currentStatus = null;
  let currentConfig = null;
  let activeTab = 'dashboard';
  let toastTimer = null;

  // Official KernelSU / KSU-Next / APatch / WebUI-X JS bridge
  function ksuExec(command, options = {}) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu === 'undefined' || typeof window.ksu.exec !== 'function') {
        reject(new Error('未检测到 KernelSU WebUI 接口 (window.ksu)，请在 KernelSU / APatch 管理器中打开。'));
        return;
      }
      const cb = `vpnhs_cb_${Date.now()}_${++callbackSeq}`;
      window[cb] = (errno, stdout, stderr) => {
        delete window[cb];
        resolve({
          errno: Number(errno) || 0,
          stdout: stdout || '',
          stderr: stderr || '',
        });
      };
      try {
        window.ksu.exec(command, JSON.stringify(options), cb);
      } catch (err) {
        delete window[cb];
        reject(err);
      }
    });
  }

  async function runDaemonCmd(subArgs) {
    const cmd = `${BIN} --data-dir ${DATA_DIR} ${subArgs}`;
    const res = await ksuExec(cmd);
    if (res.errno !== 0) {
      const msg = (res.stderr || res.stdout || `exit ${res.errno}`).trim();
      throw new Error(msg);
    }
    return res.stdout;
  }

  async function runDaemonJSON(subArgs) {
    const out = await runDaemonCmd(subArgs);
    return JSON.parse(out);
  }

  function encodeBase64UTF8(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }

  function showToast(msg) {
    if (typeof window.ksu !== 'undefined' && typeof window.ksu.toast === 'function') {
      try {
        window.ksu.toast(msg);
      } catch (_) {}
    }
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
  }

  function formatUptime(sec) {
    if (!sec || sec < 0) return '0s';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }

  function escapeHTML(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function splitCSV(str) {
    return String(str || '')
      .split(/[\s,，]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function modePresentation(st) {
    if (!st.running) {
      return { text: '守护进程未运行', dot: 'dot-red' };
    }
    switch (st.effective_mode) {
      case 'vpn':
        return { text: 'VPN 热点共享中', dot: 'dot-green' };
      case 'fallback':
        return { text: 'VPN 已断开 · 回退直连', dot: 'dot-amber' };
      case 'blocked':
        return { text: 'VPN 已断开 · 防泄漏阻断', dot: 'dot-red' };
      case 'idle':
        return { text: '待机中 · 等待开启热点', dot: 'dot-blue' };
      case 'disabled':
        return { text: '已暂停共享', dot: 'dot-gray' };
      default:
        return { text: st.effective_mode || '未知状态', dot: 'dot-gray' };
    }
  }

  function renderDashboard(st, cfg) {
    const versionBadge = document.getElementById('version-badge');
    versionBadge.textContent = `${st.version || 'Go'} · SDK ${st.android_sdk || '?'}`;

    const pres = modePresentation(st);
    const dot = document.getElementById('status-dot');
    dot.className = `dot ${pres.dot}`;
    document.getElementById('hero-mode').textContent = pres.text;

    const meta = st.running
      ? `PID ${st.pid} · 已运行 ${formatUptime(st.uptime_seconds)} · 常驻 Root 服务`
      : '点击下方“启动守护进程”即可恢复后台服务';
    document.getElementById('hero-meta').textContent = meta;

    document.getElementById('master-toggle').checked = Boolean(st.enabled);
    document.getElementById('btn-start-stop').textContent = st.running ? '停止进程' : '启动守护进程';

    // Alert banner
    const alertEl = document.getElementById('alert-banner');
    const warnings = [];
    if (st.last_error) warnings.push(`错误: ${st.last_error}`);
    if (st.tether_offload_disabled === false) {
      warnings.push('提示: 检测到系统“网络共享硬件加速”仍开启，建议在配置中开启禁用或重启热点生效。');
    }
    if (Array.isArray(st.warnings)) {
      warnings.push(...st.warnings);
    }
    if (warnings.length > 0) {
      alertEl.textContent = warnings.join(' | ');
      alertEl.classList.remove('hidden');
      alertEl.classList.toggle('alert-error', Boolean(st.last_error));
    } else {
      alertEl.classList.add('hidden');
    }

    // VPN stat
    const ups = Array.isArray(st.upstreams) ? st.upstreams : [];
    if (ups.length > 0) {
      document.getElementById('stat-vpn').textContent = ups.map((u) => u.interface).join(', ');
      document.getElementById('stat-vpn-sub').textContent =
        `路由表 ${ups[0].table}${ups[0].net_id ? ` · netId ${ups[0].net_id}` : ''}`;
    } else {
      document.getElementById('stat-vpn').textContent = '未检测到 VPN';
      document.getElementById('stat-vpn-sub').textContent = '打开 Clash/sing-box/v2rayNG 后自动接管';
    }

    // Hotspot stat
    const downs = Array.isArray(st.downstreams) ? st.downstreams : [];
    if (downs.length > 0) {
      document.getElementById('stat-hotspot').textContent = downs.map((d) => d.interface).join(', ');
      document.getElementById('stat-hotspot-sub').textContent =
        `${downs[0].ipv4} · ${st.clients ? st.clients.length : 0} 台设备`;
    } else {
      document.getElementById('stat-hotspot').textContent = '未开启';
      document.getElementById('stat-hotspot-sub').textContent = '支持 Wi-Fi / USB / 蓝牙共享';
    }

    // KV overview
    const ipv6Badge = document.getElementById('ipv6-badge');
    const v6 = st.effective_ipv6_mode || (cfg && cfg.ipv6_mode) || 'block';
    ipv6Badge.textContent = `IPv6: ${v6}`;
    ipv6Badge.className = `badge ${v6 === 'block' ? 'badge-blue' : v6 === 'nat66' ? 'badge-green' : 'badge-amber'}`;

    document.getElementById('kv-fallback').textContent = st.fallback
      ? `${st.fallback.interface} (table ${st.fallback.table})`
      : '无';
    document.getElementById('kv-leak').textContent =
      cfg && cfg.leak_protection ? '已开启 (断网防泄漏)' : '已关闭 (回退普通网络)';
    document.getElementById('kv-offload').textContent =
      st.tether_offload_disabled === true
        ? '已禁用 (正常)'
        : st.tether_offload_disabled === false
          ? '未禁用 (可能绕过 VPN)'
          : '未知';

    const dns = st.dns || {};
    document.getElementById('kv-dns-stats').textContent =
      `${dns.total_queries || 0} 次 (失败 ${dns.failed_queries || 0})`;
    document.getElementById('kv-dns-servers').textContent =
      Array.isArray(dns.servers) && dns.servers.length > 0
        ? dns.servers.join(', ')
        : '待上游就绪';

    // Downstreams list
    document.getElementById('downstreams-count').textContent = String(downs.length);
    const downEl = document.getElementById('downstreams-list');
    if (downs.length === 0) {
      downEl.className = 'list-empty';
      downEl.textContent = '当前没有开启的热点或共享接口';
    } else {
      downEl.className = '';
      downEl.innerHTML = downs
        .map(
          (d) => `
          <div class="item-row">
            <div class="item-main">
              <div class="item-title">
                <span class="mono">${escapeHTML(d.interface)}</span>
                <span class="badge badge-blue">${escapeHTML(d.reason)}</span>
              </div>
              <div class="item-sub mono">
                网关 ${escapeHTML(d.ipv4)} · 子网 ${escapeHTML(d.subnet)}
                ${d.dns_udp_port ? ` · DNS UDP:${d.dns_udp_port} TCP:${d.dns_tcp_port}` : ''}
              </div>
            </div>
          </div>`
        )
        .join('');
    }
  }

  function renderClients(st, cfg) {
    const clients = Array.isArray(st.clients) ? st.clients : [];
    document.getElementById('clients-count').textContent = String(clients.length);
    const listEl = document.getElementById('clients-list');
    if (clients.length === 0) {
      listEl.className = 'list-empty';
      listEl.textContent = '暂无热点客户端连接';
    } else {
      listEl.className = '';
      listEl.innerHTML = clients
        .map((c) => {
          const title = c.hostname ? `${escapeHTML(c.hostname)}` : escapeHTML((c.ipv4 && c.ipv4[0]) || c.mac);
          const ips = [...(c.ipv4 || []), ...(c.ipv6 || [])].join(', ') || '无 IP';
          const stateBadge =
            c.state === 'REACHABLE' ? 'badge-green' : c.state === 'STALE' ? 'badge-muted' : 'badge-amber';
          return `
            <div class="item-row">
              <div class="item-main">
                <div class="item-title">
                  <span>${title}</span>
                  <span class="badge ${stateBadge}">${escapeHTML(c.state)}</span>
                  ${c.blocked ? '<span class="badge badge-red">已拉黑</span>' : ''}
                </div>
                <div class="item-sub mono">${escapeHTML(c.mac)} · ${escapeHTML(ips)} · ${escapeHTML(c.interface)}</div>
              </div>
              <button class="btn btn-small ${c.blocked ? 'btn-secondary' : 'btn-danger-outline'}"
                data-mac="${escapeHTML(c.mac)}" data-action="${c.blocked ? 'unblock' : 'block'}">
                ${c.blocked ? '解封' : '拉黑'}
              </button>
            </div>`;
        })
        .join('');
    }

    const blocked = (cfg && Array.isArray(cfg.blocked_macs)) ? cfg.blocked_macs : [];
    document.getElementById('blocked-count').textContent = String(blocked.length);
    const blkEl = document.getElementById('blocked-list');
    if (blocked.length === 0) {
      blkEl.className = 'list-empty';
      blkEl.textContent = '黑名单为空';
    } else {
      blkEl.className = '';
      blkEl.innerHTML = blocked
        .map(
          (mac) => `
          <div class="item-row">
            <div class="item-main">
              <div class="item-title mono">${escapeHTML(mac)}</div>
            </div>
            <button class="btn btn-small btn-secondary" data-mac="${escapeHTML(mac)}" data-action="unblock">解除拉黑</button>
          </div>`
        )
        .join('');
    }
  }

  function renderSettings(st, cfg) {
    if (!cfg) return;
    document.getElementById('cfg-leak').checked = Boolean(cfg.leak_protection);
    document.getElementById('cfg-offload').checked = Boolean(cfg.disable_tether_offload);
    document.getElementById('cfg-mss').checked = Boolean(cfg.clamp_mss);
    document.getElementById('cfg-ipv6').value = cfg.ipv6_mode || 'block';

    const dns = cfg.dns || {};
    document.getElementById('cfg-dns-enabled').checked = Boolean(dns.enabled);
    document.getElementById('cfg-dns-hijack').checked = Boolean(dns.hijack_all);
    document.getElementById('cfg-dns-upstream').value = (dns.upstream_servers || []).join(', ');
    document.getElementById('cfg-dns-fallback').value = (dns.fallback_servers || []).join(', ');
    document.getElementById('cfg-dns-timeout').value = dns.timeout_ms || 3000;

    document.getElementById('cfg-upstreams').value = (cfg.upstream_interfaces || []).join(', ');
    document.getElementById('cfg-fallbacks').value = (cfg.fallback_interfaces || []).join(', ');
    document.getElementById('cfg-down-inc').value = (cfg.downstream_include || []).join(', ');
    document.getElementById('cfg-down-exc').value = (cfg.downstream_exclude || []).join(', ');
    document.getElementById('cfg-loglevel').value = cfg.log_level || 'info';

    const chipsEl = document.getElementById('iface-chips');
    const ifaces = (st && Array.isArray(st.interfaces)) ? st.interfaces : [];
    if (ifaces.length === 0) {
      chipsEl.innerHTML = '<span class="muted small">暂无接口数据</span>';
    } else {
      chipsEl.innerHTML = ifaces
        .map((iface) => {
          const cls =
            iface.role === 'vpn'
              ? 'chip chip-vpn'
              : iface.role === 'downstream'
                ? 'chip chip-downstream'
                : 'chip';
          const tag = iface.role !== 'other' ? ` (${iface.role})` : '';
          return `<button type="button" class="${cls}" data-iface="${escapeHTML(iface.name)}">${escapeHTML(iface.name)}${tag}</button>`;
        })
        .join('');
    }
  }

  async function refreshAll(forceRefresh = false) {
    try {
      const [st, cfg] = await Promise.all([
        runDaemonJSON(forceRefresh ? 'status --json --refresh' : 'status --json'),
        runDaemonJSON('config get'),
      ]);
      currentStatus = st;
      currentConfig = cfg;
      renderDashboard(st, cfg);
      renderClients(st, cfg);
      renderSettings(st, cfg);
    } catch (err) {
      const alertEl = document.getElementById('alert-banner');
      alertEl.textContent = err.message || String(err);
      alertEl.classList.remove('hidden');
      alertEl.classList.add('alert-error');
      document.getElementById('hero-mode').textContent = '连接失败';
    }
  }

  async function refreshLogs() {
    const box = document.getElementById('logs-box');
    try {
      const data = await runDaemonJSON('logs --lines 200 --json');
      const lines = Array.isArray(data.lines) ? data.lines : [];
      box.textContent = lines.length > 0 ? lines.join('\n') : '(暂无日志输出)';
      box.scrollTop = box.scrollHeight;
    } catch (err) {
      box.textContent = `加载日志失败: ${err.message}`;
    }
  }

  function bindEvents() {
    // Bottom tab switching
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeTab = btn.dataset.tab;
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
        document.querySelectorAll('.tab-panel').forEach((p) =>
          p.classList.toggle('active', p.id === `tab-${activeTab}`)
        );
        if (activeTab === 'logs') refreshLogs();
      });
    });

    document.getElementById('btn-refresh').addEventListener('click', async () => {
      await refreshAll(true);
      if (activeTab === 'logs') await refreshLogs();
      showToast('状态已刷新');
    });

    document.getElementById('master-toggle').addEventListener('change', async (e) => {
      const want = e.target.checked;
      try {
        await runDaemonJSON(want ? 'enable --json' : 'disable --json');
        await refreshAll(false);
        showToast(want ? '已启用 VPN 热点共享' : '已暂停 VPN 热点共享');
      } catch (err) {
        e.target.checked = !want;
        showToast(`操作失败: ${err.message}`);
      }
    });

    document.getElementById('btn-start-stop').addEventListener('click', async () => {
      try {
        if (currentStatus && currentStatus.running) {
          await runDaemonCmd('stop');
          showToast('守护进程已停止并清理规则');
        } else {
          await runDaemonJSON('start --json');
          showToast('守护进程已启动');
        }
        await refreshAll(false);
      } catch (err) {
        showToast(`操作失败: ${err.message}`);
      }
    });

    document.getElementById('btn-restart').addEventListener('click', async () => {
      try {
        await runDaemonCmd('restart');
        await refreshAll(false);
        showToast('守护进程已重启');
      } catch (err) {
        showToast(`重启失败: ${err.message}`);
      }
    });

    document.getElementById('btn-clean').addEventListener('click', async () => {
      try {
        await runDaemonJSON('clean --json');
        await refreshAll(false);
        showToast('已完成规则清理并重算');
      } catch (err) {
        showToast(`清理失败: ${err.message}`);
      }
    });

    // Block / Unblock client buttons (event delegation)
    document.getElementById('tab-clients').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-mac]');
      if (!btn) return;
      const mac = btn.dataset.mac;
      const action = btn.dataset.action;
      if (!/^[0-9a-f:]{17}$/i.test(mac)) return;
      try {
        await runDaemonJSON(`${action} ${mac}`);
        await refreshAll(false);
        showToast(action === 'block' ? `已拉黑 ${mac}` : `已解除拉黑 ${mac}`);
      } catch (err) {
        showToast(`操作失败: ${err.message}`);
      }
    });

    // Interface quick-pick chips
    document.getElementById('iface-chips').addEventListener('click', (e) => {
      const chip = e.target.closest('button[data-iface]');
      if (!chip) return;
      const name = chip.dataset.iface;
      const input = document.getElementById('cfg-upstreams');
      const list = splitCSV(input.value);
      const idx = list.indexOf(name);
      if (idx >= 0) {
        list.splice(idx, 1);
      } else {
        list.push(name);
      }
      input.value = list.join(', ');
    });

    // Save config
    document.getElementById('btn-save-cfg').addEventListener('click', async () => {
      const nextCfg = {
        enabled: currentConfig ? Boolean(currentConfig.enabled) : true,
        leak_protection: document.getElementById('cfg-leak').checked,
        disable_tether_offload: document.getElementById('cfg-offload').checked,
        ipv6_mode: document.getElementById('cfg-ipv6').value,
        clamp_mss: document.getElementById('cfg-mss').checked,
        upstream_interfaces: splitCSV(document.getElementById('cfg-upstreams').value),
        fallback_interfaces: splitCSV(document.getElementById('cfg-fallbacks').value),
        downstream_include: splitCSV(document.getElementById('cfg-down-inc').value),
        downstream_exclude: splitCSV(document.getElementById('cfg-down-exc').value),
        blocked_macs: (currentConfig && currentConfig.blocked_macs) || [],
        dns: {
          enabled: document.getElementById('cfg-dns-enabled').checked,
          hijack_all: document.getElementById('cfg-dns-hijack').checked,
          upstream_servers: splitCSV(document.getElementById('cfg-dns-upstream').value),
          fallback_servers: splitCSV(document.getElementById('cfg-dns-fallback').value),
          timeout_ms: parseInt(document.getElementById('cfg-dns-timeout').value, 10) || 3000,
        },
        log_level: document.getElementById('cfg-loglevel').value,
      };
      try {
        const b64 = encodeBase64UTF8(JSON.stringify(nextCfg));
        await runDaemonJSON(`config set --base64 ${b64}`);
        await refreshAll(false);
        showToast('配置已保存并立即生效');
      } catch (err) {
        showToast(`保存失败: ${err.message}`);
      }
    });

    document.getElementById('btn-reset-cfg').addEventListener('click', async () => {
      try {
        await runDaemonJSON('config reset');
        await refreshAll(false);
        showToast('已恢复默认配置');
      } catch (err) {
        showToast(`重置失败: ${err.message}`);
      }
    });

    document.getElementById('btn-reload-logs').addEventListener('click', refreshLogs);
    document.getElementById('btn-copy-logs').addEventListener('click', async () => {
      const text = document.getElementById('logs-box').textContent || '';
      try {
        await navigator.clipboard.writeText(text);
        showToast('日志已复制到剪贴板');
      } catch (_) {
        showToast('当前 WebView 不支持自动复制，请长按选择');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    refreshAll(false);
    // Gentle dashboard refresh while WebUI is visible (stopped when backgrounded)
    setInterval(() => {
      if (!document.hidden && (activeTab === 'dashboard' || activeTab === 'clients')) {
        refreshAll(false);
      }
    }, 5000);
  });
})();

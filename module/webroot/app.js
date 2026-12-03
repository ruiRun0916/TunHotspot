(() => {
  const BIN = '/data/adb/modules/vpnhotspot_ksu/bin/vpnhotspotd';
  const DATA_DIR = '/data/adb/vpnhotspot';

  const IPV6_HINTS = {
    block: '阻断下游 IPv6 与 RA 广播，防止运营商 IPv6 绕过代理泄漏（推荐）',
    nat66: '通过内核 ip6table_nat 共享 VPN 的 IPv6；内核不支持时自动回退阻断',
    system: '保持 Android 系统默认 IPv6 行为，不进行拦截或转发',
  };

  let cbSeq = 0;
  let currentStatus = null;
  let currentConfig = null;
  let selectedIPv6 = 'block';
  let activeTab = 'dashboard';
  let toastTimer = null;

  function ksuExec(command, options = {}) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu === 'undefined' || typeof window.ksu.exec !== 'function') {
        reject(new Error('未检测到 KernelSU WebUI 接口，请在 KernelSU / APatch 管理器中打开。'));
        return;
      }
      const cb = `vpnhs_cb_${Date.now()}_${++cbSeq}`;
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

  async function runCmd(subArgs) {
    const res = await ksuExec(`${BIN} --data-dir ${DATA_DIR} ${subArgs}`);
    if (res.errno !== 0) {
      throw new Error((res.stderr || res.stdout || `exit ${res.errno}`).trim());
    }
    return res.stdout;
  }

  async function runJSON(subArgs) {
    return JSON.parse(await runCmd(subArgs));
  }

  function encodeBase64UTF8(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function showToast(msg) {
    if (typeof window.ksu !== 'undefined' && typeof window.ksu.toast === 'function') {
      try { window.ksu.toast(msg); } catch (_) {}
    }
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2400);
  }

  function formatUptime(sec) {
    if (!sec || sec < 0) return '0s';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }

  function formatRSS(kb) {
    if (!kb || kb <= 0) return '';
    return kb >= 1024 ? `${(kb / 1024).toFixed(1)} MB` : `${kb} KB`;
  }

  function esc(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function splitCSV(str) {
    return String(str || '').split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean);
  }

  function modeInfo(st) {
    if (!st.running) return { text: '守护进程未运行', dot: 'dot-red', tone: 'tone-red' };
    switch (st.effective_mode) {
      case 'vpn':      return { text: 'VPN 热点共享中', dot: 'dot-green', tone: 'tone-green' };
      case 'fallback': return { text: 'VPN 已断开 · 回退直连', dot: 'dot-amber', tone: 'tone-amber' };
      case 'blocked':  return { text: 'VPN 已断开 · 防泄漏阻断', dot: 'dot-red', tone: 'tone-red' };
      case 'idle':     return { text: '待机中 · 等待开启热点', dot: 'dot-blue', tone: 'tone-blue' };
      case 'disabled': return { text: '已暂停共享', dot: 'dot-gray', tone: 'tone-neutral' };
      default:         return { text: st.effective_mode || '未知', dot: 'dot-gray', tone: 'tone-neutral' };
    }
  }

  function renderDashboard(st, cfg) {
    const rss = formatRSS(st.rss_kb);
    const rt = (st.runtime || 'rust').toUpperCase();
    document.getElementById('version-badge').textContent =
      `${st.version || 'v2.0.2'} · ${rt}${rss ? ` · ${rss}` : ''}${st.android_sdk ? ` · SDK ${st.android_sdk}` : ''}`;

    const mi = modeInfo(st);
    const heroCard = document.getElementById('hero-card');
    heroCard.className = `card hero-card ${mi.tone}`;
    document.getElementById('status-dot').className = `dot ${mi.dot}`;
    document.getElementById('hero-mode').textContent = mi.text;
    document.getElementById('hero-meta').textContent = st.running
      ? `PID ${st.pid} · 已运行 ${formatUptime(st.uptime_seconds)} · 零 GC 常驻服务`
      : '点击“启动进程”即可恢复后台 Root 服务';

    document.getElementById('master-toggle').checked = Boolean(st.enabled);
    document.getElementById('btn-start-stop').textContent = st.running ? '停止进程' : '启动进程';

    // Alerts
    const alertEl = document.getElementById('alert-banner');
    const msgs = [];
    if (st.last_error) msgs.push(`错误: ${st.last_error}`);
    if (st.tether_offload_disabled === false) {
      msgs.push('提示: 系统“网络共享硬件加速”仍开启，建议在配置中禁用后重新开关一次热点。');
    }
    if (Array.isArray(st.warnings)) msgs.push(...st.warnings);
    if (msgs.length > 0) {
      alertEl.textContent = msgs.join(' | ');
      alertEl.classList.remove('hidden');
      alertEl.classList.toggle('alert-error', Boolean(st.last_error));
    } else {
      alertEl.classList.add('hidden');
    }

    // VPN metric
    const ups = Array.isArray(st.upstreams) ? st.upstreams : [];
    const vpnPill = document.getElementById('vpn-state-pill');
    if (ups.length > 0) {
      vpnPill.textContent = '已接管';
      vpnPill.className = 'pill pill-green';
      document.getElementById('stat-vpn').textContent = ups.map((u) => u.interface).join(', ');
      document.getElementById('stat-vpn-sub').textContent =
        `表 ${ups[0].table}${ups[0].net_id ? ` · netId ${ups[0].net_id}` : ''}`;
    } else {
      vpnPill.textContent = '未连接';
      vpnPill.className = 'pill pill-muted';
      document.getElementById('stat-vpn').textContent = '无 VPN';
      document.getElementById('stat-vpn-sub').textContent = '打开代理 App 后自动识别';
    }

    // Hotspot metric
    const downs = Array.isArray(st.downstreams) ? st.downstreams : [];
    const hsPill = document.getElementById('hotspot-state-pill');
    if (downs.length > 0) {
      hsPill.textContent = `${st.clients ? st.clients.length : 0} 设备`;
      hsPill.className = 'pill pill-blue';
      document.getElementById('stat-hotspot').textContent = downs.map((d) => d.interface).join(', ');
      document.getElementById('stat-hotspot-sub').textContent = downs[0].ipv4;
    } else {
      hsPill.textContent = '未开启';
      hsPill.className = 'pill pill-muted';
      document.getElementById('stat-hotspot').textContent = '待机';
      document.getElementById('stat-hotspot-sub').textContent = 'Wi-Fi / USB / 蓝牙共享';
    }

    // Overview KV
    const v6 = st.effective_ipv6_mode || (cfg && cfg.ipv6_mode) || 'block';
    const ipv6Badge = document.getElementById('ipv6-badge');
    ipv6Badge.textContent = `IPv6 · ${v6}`;
    ipv6Badge.className = `pill ${v6 === 'block' ? 'pill-blue' : v6 === 'nat66' ? 'pill-green' : 'pill-amber'}`;

    document.getElementById('kv-fallback').textContent = st.fallback
      ? `${st.fallback.interface} (表 ${st.fallback.table})`
      : '无';
    document.getElementById('kv-leak').textContent =
      cfg && cfg.leak_protection ? '防泄漏断网' : '回退普通网络';
    document.getElementById('kv-offload').textContent =
      st.tether_offload_disabled === true
        ? '已禁用 (正常)'
        : st.tether_offload_disabled === false
          ? '未禁用'
          : '未知';

    const dns = st.dns || {};
    document.getElementById('kv-dns-stats').textContent =
      `${dns.total_queries || 0} 次 · 失败 ${dns.failed_queries || 0}`;

    const dnsEl = document.getElementById('kv-dns-servers');
    const servers = Array.isArray(dns.servers) ? dns.servers : [];
    dnsEl.innerHTML = servers.length > 0
      ? servers.map((s) => `<span class="tag">${esc(s)}</span>`).join('')
      : '<span class="tag tag-muted">待上游就绪</span>';

    // Downstreams list (tidy non-breaking tags)
    document.getElementById('downstreams-count').textContent = String(downs.length);
    const downEl = document.getElementById('downstreams-list');
    if (downs.length === 0) {
      downEl.className = 'empty-state';
      downEl.textContent = '当前未检测到开启的热点或共享接口';
    } else {
      downEl.className = '';
      downEl.innerHTML = downs.map((d) => {
        const tags = [
          `<span class="tag">网关 ${esc(d.ipv4)}</span>`,
          `<span class="tag">子网 ${esc(d.subnet)}</span>`,
        ];
        if (d.dns_udp_port) tags.push(`<span class="tag">UDP :${d.dns_udp_port}</span>`);
        if (d.dns_tcp_port) tags.push(`<span class="tag">TCP :${d.dns_tcp_port}</span>`);
        return `
          <div class="item-row">
            <div class="item-main">
              <div class="item-title">
                <span class="mono">${esc(d.interface)}</span>
                <span class="pill pill-blue">${esc(d.reason)}</span>
              </div>
              <div class="tag-wrap">${tags.join('')}</div>
            </div>
          </div>`;
      }).join('');
    }
  }

  function renderClients(st, cfg) {
    const clients = Array.isArray(st.clients) ? st.clients : [];
    document.getElementById('clients-count').textContent = String(clients.length);
    const listEl = document.getElementById('clients-list');
    if (clients.length === 0) {
      listEl.className = 'empty-state';
      listEl.textContent = '暂无热点客户端连接';
    } else {
      listEl.className = '';
      listEl.innerHTML = clients.map((c) => {
        const title = c.hostname ? esc(c.hostname) : esc((c.ipv4 && c.ipv4[0]) || c.mac);
        const statePill = c.state === 'REACHABLE' ? 'pill-green' : c.state === 'STALE' ? 'pill-muted' : 'pill-amber';
        const tags = [
          `<span class="tag">${esc(c.mac)}</span>`,
          `<span class="tag">${esc(c.interface)}</span>`,
        ];
        if (c.hostname && c.ipv4 && c.ipv4.length > 0) {
          tags.unshift(`<span class="tag">${esc(c.ipv4[0])}</span>`);
        }
        return `
          <div class="item-row">
            <div class="item-main">
              <div class="item-title">
                <span class="${c.hostname ? '' : 'mono'}">${title}</span>
                <span class="pill ${statePill}">${esc(c.state)}</span>
                ${c.blocked ? '<span class="pill pill-red">已拉黑</span>' : ''}
              </div>
              <div class="tag-wrap">${tags.join('')}</div>
            </div>
            <button class="btn btn-small ${c.blocked ? 'btn-tonal' : 'btn-danger-tonal'}"
              data-mac="${esc(c.mac)}" data-action="${c.blocked ? 'unblock' : 'block'}">
              ${c.blocked ? '解封' : '拉黑'}
            </button>
          </div>`;
      }).join('');
    }

    const blocked = (cfg && Array.isArray(cfg.blocked_macs)) ? cfg.blocked_macs : [];
    document.getElementById('blocked-count').textContent = String(blocked.length);
    const blkEl = document.getElementById('blocked-list');
    if (blocked.length === 0) {
      blkEl.className = 'empty-state';
      blkEl.textContent = '黑名单为空';
    } else {
      blkEl.className = '';
      blkEl.innerHTML = blocked.map((mac) => `
        <div class="item-row">
          <div class="item-main">
            <div class="item-title mono" style="margin:0">${esc(mac)}</div>
          </div>
          <button class="btn btn-small btn-tonal" data-mac="${esc(mac)}" data-action="unblock">解封</button>
        </div>`).join('');
    }
  }

  function setIPv6Segment(mode) {
    selectedIPv6 = IPV6_HINTS[mode] ? mode : 'block';
    document.querySelectorAll('#ipv6-segment .seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.value === selectedIPv6);
    });
    document.getElementById('ipv6-hint').textContent = IPV6_HINTS[selectedIPv6];
  }

  function renderSettings(st, cfg) {
    if (!cfg) return;
    document.getElementById('cfg-leak').checked = Boolean(cfg.leak_protection);
    document.getElementById('cfg-offload').checked = Boolean(cfg.disable_tether_offload);
    document.getElementById('cfg-mss').checked = Boolean(cfg.clamp_mss);
    setIPv6Segment(cfg.ipv6_mode || 'block');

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
    chipsEl.innerHTML = ifaces.length === 0
      ? '<span class="tag tag-muted">暂无网卡信息</span>'
      : ifaces.map((iface) => {
          const cls = iface.role === 'vpn'
            ? 'tag tag-btn tag-vpn'
            : iface.role === 'downstream'
              ? 'tag tag-btn tag-down'
              : 'tag tag-btn';
          const tag = iface.role !== 'other' ? ` · ${iface.role}` : '';
          return `<button type="button" class="${cls}" data-iface="${esc(iface.name)}">${esc(iface.name)}${tag}</button>`;
        }).join('');
  }

  async function refreshAll(force = false) {
    try {
      const [st, cfg] = await Promise.all([
        runJSON(force ? 'status --json --refresh' : 'status --json'),
        runJSON('config get'),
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
      const data = await runJSON('logs --lines 200 --json');
      const lines = Array.isArray(data.lines) ? data.lines : [];
      if (lines.length === 0) {
        box.textContent = '(暂无日志输出)';
        return;
      }
      box.innerHTML = lines.map((line) => {
        const cls = line.includes('[ERROR]')
          ? 'log-line log-error'
          : line.includes('[WARN]')
            ? 'log-line log-warn'
            : line.includes('[DEBUG]')
              ? 'log-line log-debug'
              : 'log-line';
        return `<div class="${cls}">${esc(line)}</div>`;
      }).join('');
      box.scrollTop = box.scrollHeight;
    } catch (err) {
      box.textContent = `加载日志失败: ${err.message}`;
    }
  }

  function bindEvents() {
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

    document.getElementById('ipv6-segment').addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (btn) setIPv6Segment(btn.dataset.value);
    });

    document.getElementById('btn-refresh').addEventListener('click', async () => {
      await refreshAll(true);
      if (activeTab === 'logs') await refreshLogs();
      showToast('已刷新');
    });

    document.getElementById('master-toggle').addEventListener('change', async (e) => {
      const want = e.target.checked;
      try {
        await runJSON(want ? 'enable --json' : 'disable --json');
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
          await runCmd('stop');
          showToast('守护进程已停止');
        } else {
          await runJSON('start --json');
          showToast('守护进程已启动');
        }
        await refreshAll(false);
      } catch (err) {
        showToast(`操作失败: ${err.message}`);
      }
    });

    document.getElementById('btn-restart').addEventListener('click', async () => {
      try {
        await runCmd('restart');
        await refreshAll(false);
        showToast('守护进程已重启');
      } catch (err) {
        showToast(`重启失败: ${err.message}`);
      }
    });

    document.getElementById('btn-clean').addEventListener('click', async () => {
      try {
        await runJSON('clean --json');
        await refreshAll(false);
        showToast('已清理规则并重新计算');
      } catch (err) {
        showToast(`清理失败: ${err.message}`);
      }
    });

    document.getElementById('tab-clients').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-mac]');
      if (!btn) return;
      const mac = btn.dataset.mac;
      const action = btn.dataset.action;
      if (!/^[0-9a-f:]{17}$/i.test(mac)) return;
      try {
        await runJSON(`${action} ${mac}`);
        await refreshAll(false);
        showToast(action === 'block' ? `已拉黑 ${mac}` : `已解除拉黑 ${mac}`);
      } catch (err) {
        showToast(`操作失败: ${err.message}`);
      }
    });

    document.getElementById('iface-chips').addEventListener('click', (e) => {
      const chip = e.target.closest('button[data-iface]');
      if (!chip) return;
      const name = chip.dataset.iface;
      const input = document.getElementById('cfg-upstreams');
      const list = splitCSV(input.value);
      const idx = list.indexOf(name);
      if (idx >= 0) list.splice(idx, 1);
      else list.push(name);
      input.value = list.join(', ');
    });

    document.getElementById('btn-save-cfg').addEventListener('click', async () => {
      const nextCfg = {
        enabled: currentConfig ? Boolean(currentConfig.enabled) : true,
        leak_protection: document.getElementById('cfg-leak').checked,
        disable_tether_offload: document.getElementById('cfg-offload').checked,
        ipv6_mode: selectedIPv6,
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
        await runJSON(`config set --base64 ${encodeBase64UTF8(JSON.stringify(nextCfg))}`);
        await refreshAll(false);
        showToast('配置已保存并立即生效');
      } catch (err) {
        showToast(`保存失败: ${err.message}`);
      }
    });

    document.getElementById('btn-reset-cfg').addEventListener('click', async () => {
      try {
        await runJSON('config reset');
        await refreshAll(false);
        showToast('已恢复默认配置');
      } catch (err) {
        showToast(`重置失败: ${err.message}`);
      }
    });

    document.getElementById('btn-reload-logs').addEventListener('click', refreshLogs);
    document.getElementById('btn-copy-logs').addEventListener('click', async () => {
      const text = document.getElementById('logs-box').innerText || '';
      try {
        await navigator.clipboard.writeText(text);
        showToast('日志已复制');
      } catch (_) {
        showToast('当前 WebView 不支持自动复制，请长按选择');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    refreshAll(false);
    setInterval(() => {
      if (!document.hidden && (activeTab === 'dashboard' || activeTab === 'clients')) {
        refreshAll(false);
      }
    }, 5000);
  });
})();

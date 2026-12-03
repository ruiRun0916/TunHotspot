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
  let showAllIfaces = false;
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

  function parseIntRange(id, fallback, min, max) {
    const raw = parseInt(document.getElementById(id).value, 10);
    if (Number.isNaN(raw)) return fallback;
    return Math.min(max, Math.max(min, raw));
  }

  function modeInfo(st) {
    if (!st.running) return { text: '守护进程未运行', dot: 'dot-red', tone: 'tone-red' };
    switch (st.effective_mode) {
      case 'vpn':      return { text: '隧道热点共享中', dot: 'dot-green', tone: 'tone-green' };
      case 'grace':    return { text: '代理重连宽限中 · 暂阻断', dot: 'dot-amber', tone: 'tone-amber' };
      case 'fallback': return { text: '代理已断开 · 回退直连', dot: 'dot-amber', tone: 'tone-amber' };
      case 'blocked':  return { text: '代理已断开 · 防泄漏阻断', dot: 'dot-red', tone: 'tone-red' };
      case 'idle':     return { text: '待机中 · 等待开启热点', dot: 'dot-blue', tone: 'tone-blue' };
      case 'disabled': return { text: '已暂停共享', dot: 'dot-gray', tone: 'tone-neutral' };
      default:         return { text: st.effective_mode || '未知', dot: 'dot-gray', tone: 'tone-neutral' };
    }
  }

  function renderDashboard(st, cfg) {
    const rss = formatRSS(st.rss_kb);
    const rt = (st.runtime || 'rust').toUpperCase();
    document.getElementById('version-badge').textContent =
      `${st.version || 'v2.1.0'} · ${rt}${rss ? ` · ${rss}` : ''}${st.android_sdk ? ` · SDK ${st.android_sdk}` : ''}`;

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

    // Tunnel metric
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
      document.getElementById('stat-vpn').textContent = '无隧道';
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
    const graceSec = cfg && typeof cfg.vpn_grace_seconds === 'number' ? cfg.vpn_grace_seconds : 3;
    document.getElementById('kv-leak').textContent =
      cfg && cfg.leak_protection
        ? '防泄漏断网'
        : graceSec > 0
          ? `回退普通网络 (${graceSec}s 宽限)`
          : '回退普通网络';
    document.getElementById('kv-offload').textContent =
      st.tether_offload_disabled === true
        ? '已禁用 (正常)'
        : st.tether_offload_disabled === false
          ? '未禁用'
          : '未知';

    const dns = st.dns || {};
    const consec = dns.consecutive_failures || 0;
    document.getElementById('kv-dns-stats').textContent =
      `${dns.total_queries || 0} 次 · 失败 ${dns.failed_queries || 0}${consec >= 3 ? ` (连续失败 ${consec})` : ''}`;

    const ctEl = document.getElementById('kv-conntrack');
    if (typeof st.conntrack_count === 'number' && typeof st.conntrack_max === 'number' && st.conntrack_max > 0) {
      const pct = Math.round((st.conntrack_count * 100) / st.conntrack_max);
      ctEl.textContent = `${st.conntrack_count} / ${st.conntrack_max} (${pct}%)`;
    } else {
      ctEl.textContent = '—';
    }

    const dnsEl = document.getElementById('kv-dns-servers');
    const servers = Array.isArray(dns.servers) ? dns.servers : [];
    const directServers = Array.isArray(dns.direct_servers) ? dns.direct_servers : [];
    const dnsTags = servers.map((s) => `<span class="tag">${esc(s)}</span>`);
    if (directServers.length > 0) {
      dnsTags.push(
        ...directServers.map((s) => `<span class="tag tag-down">直连 ${esc(s)}</span>`)
      );
    }
    dnsEl.innerHTML = dnsTags.length > 0
      ? dnsTags.join('')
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
        if (d.dns_direct_udp_port) tags.push(`<span class="tag tag-down">直连DNS :${d.dns_direct_udp_port}</span>`);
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
                ${c.bypass && !c.blocked ? '<span class="pill pill-amber">直连</span>' : ''}
                ${c.blocked ? '<span class="pill pill-red">已拉黑</span>' : ''}
              </div>
              <div class="tag-wrap">${tags.join('')}</div>
            </div>
            <div class="inline-actions">
              <button class="btn btn-small ${c.bypass ? 'btn-amber-tonal' : 'btn-tonal'}"
                data-mac="${esc(c.mac)}" data-action="${c.bypass ? 'unbypass' : 'bypass'}">
                ${c.bypass ? '走代理' : '直连'}
              </button>
              <button class="btn btn-small ${c.blocked ? 'btn-tonal' : 'btn-danger-tonal'}"
                data-mac="${esc(c.mac)}" data-action="${c.blocked ? 'unblock' : 'block'}">
                ${c.blocked ? '解封' : '拉黑'}
              </button>
            </div>
          </div>`;
      }).join('');
    }

    const bypass = (cfg && Array.isArray(cfg.bypass_macs)) ? cfg.bypass_macs : [];
    document.getElementById('bypass-count').textContent = String(bypass.length);
    const bypEl = document.getElementById('bypass-list');
    if (bypass.length === 0) {
      bypEl.className = 'empty-state';
      bypEl.textContent = '暂无直连绕过设备，默认全部走隧道';
    } else {
      bypEl.className = '';
      bypEl.innerHTML = bypass.map((mac) => `
        <div class="item-row">
          <div class="item-main">
            <div class="item-title mono" style="margin:0">${esc(mac)}</div>
          </div>
          <button class="btn btn-small btn-tonal" data-mac="${esc(mac)}" data-action="unbypass">走代理</button>
        </div>`).join('');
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

  function renderIfaceChips(st) {
    const chipsEl = document.getElementById('iface-chips');
    const toggleBtn = document.getElementById('btn-toggle-ifaces');
    const allIfaces = (st && Array.isArray(st.interfaces)) ? st.interfaces : [];
    const activeIfaces = allIfaces.filter((i) =>
      i.role !== 'other' || (i.up && ((i.ipv4 && i.ipv4.length > 0) || (i.ipv6 && i.ipv6.length > 0)))
    );
    const hiddenCount = Math.max(0, allIfaces.length - activeIfaces.length);
    if (toggleBtn) {
      toggleBtn.textContent = showAllIfaces
        ? '仅看活跃'
        : hiddenCount > 0
          ? `显示全部 (+${hiddenCount})`
          : '显示全部';
      toggleBtn.classList.toggle('hidden', hiddenCount === 0 && !showAllIfaces);
    }

    const shown = showAllIfaces || activeIfaces.length === 0 ? allIfaces : activeIfaces;
    chipsEl.innerHTML = shown.length === 0
      ? '<span class="tag tag-muted">暂无网卡信息</span>'
      : shown.map((iface) => {
          const cls = iface.role === 'vpn'
            ? 'tag tag-btn tag-vpn'
            : iface.role === 'downstream'
              ? 'tag tag-btn tag-down'
              : 'tag tag-btn';
          const tag = iface.role !== 'other' ? ` · ${iface.role}` : (!iface.up ? ' · down' : '');
          return `<button type="button" class="${cls}" data-iface="${esc(iface.name)}">${esc(iface.name)}${tag}</button>`;
        }).join('');
  }

  function renderSettings(st, cfg) {
    if (!cfg) return;
    document.getElementById('cfg-leak').checked = Boolean(cfg.leak_protection);
    document.getElementById('cfg-offload').checked = Boolean(cfg.disable_tether_offload);
    document.getElementById('cfg-mss').checked = Boolean(cfg.clamp_mss);
    document.getElementById('cfg-flush-ct').checked = cfg.flush_conntrack !== false;
    document.getElementById('cfg-module-status').checked = cfg.module_status !== false;
    document.getElementById('cfg-grace').value =
      typeof cfg.vpn_grace_seconds === 'number' ? cfg.vpn_grace_seconds : 3;
    document.getElementById('cfg-ttl-fix').value =
      typeof cfg.ttl_fix === 'number' ? cfg.ttl_fix : 0;
    setIPv6Segment(cfg.ipv6_mode || 'block');

    const dns = cfg.dns || {};
    document.getElementById('cfg-dns-enabled').checked = Boolean(dns.enabled);
    document.getElementById('cfg-dns-hijack').checked = Boolean(dns.hijack_all);
    document.getElementById('cfg-fake-ip-ttl').value =
      typeof dns.fake_ip_ttl === 'number' ? dns.fake_ip_ttl : 10;
    document.getElementById('cfg-dns-upstream').value = (dns.upstream_servers || []).join(', ');
    document.getElementById('cfg-dns-fallback').value = (dns.fallback_servers || []).join(', ');
    document.getElementById('cfg-dns-timeout').value = dns.timeout_ms || 3000;

    document.getElementById('cfg-upstreams').value = (cfg.upstream_interfaces || []).join(', ');
    document.getElementById('cfg-fallbacks').value = (cfg.fallback_interfaces || []).join(', ');
    document.getElementById('cfg-down-inc').value = (cfg.downstream_include || []).join(', ');
    document.getElementById('cfg-down-exc').value = (cfg.downstream_exclude || []).join(', ');
    document.getElementById('cfg-loglevel').value = cfg.log_level || 'info';

    renderIfaceChips(st);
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

    document.getElementById('btn-toggle-ifaces').addEventListener('click', () => {
      showAllIfaces = !showAllIfaces;
      renderIfaceChips(currentStatus);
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
        showToast(want ? '已启用热点共享' : '已暂停热点共享');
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
      if (!['block', 'unblock', 'bypass', 'unbypass'].includes(action)) return;
      try {
        await runJSON(`${action} ${mac}`);
        await refreshAll(false);
        const toastMap = {
          block: `已拉黑 ${mac}`,
          unblock: `已解除拉黑 ${mac}`,
          bypass: `已设为直连绕过 ${mac}`,
          unbypass: `已恢复走代理 ${mac}`,
        };
        showToast(toastMap[action]);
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
      const baseCfg = currentConfig || {};
      const nextCfg = {
        ...baseCfg,
        enabled: baseCfg.enabled !== undefined ? Boolean(baseCfg.enabled) : true,
        leak_protection: document.getElementById('cfg-leak').checked,
        disable_tether_offload: document.getElementById('cfg-offload').checked,
        ipv6_mode: selectedIPv6,
        clamp_mss: document.getElementById('cfg-mss').checked,
        flush_conntrack: document.getElementById('cfg-flush-ct').checked,
        module_status: document.getElementById('cfg-module-status').checked,
        vpn_grace_seconds: parseIntRange('cfg-grace', 3, 0, 30),
        ttl_fix: parseIntRange('cfg-ttl-fix', 0, 0, 255),
        upstream_interfaces: splitCSV(document.getElementById('cfg-upstreams').value),
        fallback_interfaces: splitCSV(document.getElementById('cfg-fallbacks').value),
        downstream_include: splitCSV(document.getElementById('cfg-down-inc').value),
        downstream_exclude: splitCSV(document.getElementById('cfg-down-exc').value),
        blocked_macs: Array.isArray(baseCfg.blocked_macs) ? baseCfg.blocked_macs : [],
        bypass_macs: Array.isArray(baseCfg.bypass_macs) ? baseCfg.bypass_macs : [],
        dns: {
          ...(baseCfg.dns || {}),
          enabled: document.getElementById('cfg-dns-enabled').checked,
          hijack_all: document.getElementById('cfg-dns-hijack').checked,
          fake_ip_ttl: parseIntRange('cfg-fake-ip-ttl', 10, 0, 3600),
          upstream_servers: splitCSV(document.getElementById('cfg-dns-upstream').value),
          fallback_servers: splitCSV(document.getElementById('cfg-dns-fallback').value),
          timeout_ms: parseIntRange('cfg-dns-timeout', 3000, 500, 30000),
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

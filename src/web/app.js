/* fnlogs 前端：原生 JS，无构建步骤，单文件 */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

const state = {
  view: 'overview',
  range: '24h',
  devices: [],
  cfg: null,
  livePaused: false,
  es: null,
  pollTimer: null,
  lastLiveId: 0,
  liveCount: 0,
  searchOffset: 0,
  searchQS: '',
  overviewTimer: null,
  ingTab: 'openwrt',
};

const SEV = ['紧急', '警报', '严重', '错误', '警告', '通知', '信息', '调试'];
const SEV_SHORT = ['emerg', 'alert', 'crit', 'err', 'warn', 'notice', 'info', 'debug'];
const FAC = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron',
  'authpriv', 'ftp', 'ntp', 'audit', 'alert', 'clock', 'local0', 'local1', 'local2', 'local3',
  'local4', 'local5', 'local6', 'local7'];

const TITLES = {
  overview: ['概览', '一眼看清谁在发日志、发了多少'],
  live: ['实时日志', '新日志通过事件流实时推送'],
  search: ['搜索', '全文索引 + 结构化筛选'],
  devices: ['设备', '自动发现的上报来源'],
  rules: ['告警规则', '命中条件后推送到 IM 或邮件'],
  settings: ['设置', '采集通道、保留策略与接入方式'],
};

/* ---------------- 基础工具 ---------------- */

async function api(path, body, method) {
  const opt = { headers: {} };
  if (body !== undefined) {
    opt.method = method || 'POST';
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  } else if (method) {
    opt.method = method;
  }
  const res = await fetch('api/' + path, opt);
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { error: text }; }
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

function toast(msg, bad) {
  const el = document.createElement('div');
  el.className = 'toast' + (bad ? ' bad' : '');
  el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; }, 2400);
  setTimeout(() => el.remove(), 2800);
}

const fmtInt = n => (n || 0).toLocaleString('zh-CN');
function fmtSize(mb) {
  if (!mb && mb !== 0) return '—';
  if (mb < 1) return (mb * 1024).toFixed(0) + ' KB';
  if (mb < 1024) return mb.toFixed(mb < 10 ? 1 : 0) + ' MB';
  return (mb / 1024).toFixed(2) + ' GB';
}
const pad = n => String(n).padStart(2, '0');
function fmtTime(ms, withDate) {
  const d = new Date(ms);
  const hms = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  if (!withDate) return hms;
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hms}`;
}
function fmtRel(ms) {
  if (!ms) return '—';
  const d = Date.now() - ms;
  if (d < 60000) return Math.max(1, Math.floor(d / 1000)) + ' 秒前';
  if (d < 3600000) return Math.floor(d / 60000) + ' 分钟前';
  if (d < 86400000) return Math.floor(d / 3600000) + ' 小时前';
  return Math.floor(d / 86400000) + ' 天前';
}
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function sevBadge(v) {
  const i = Math.max(0, Math.min(7, v | 0));
  return `<span class="sev s${i}" title="${SEV[i]}">${SEV_SHORT[i]}</span>`;
}

/* ---------------- 主题 ---------------- */

function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  $('#themeLabel').textContent = t === 'light' ? '浅色' : '深色';
  localStorage.setItem('fnlogs-theme', t);
}
function initTheme() {
  const saved = localStorage.getItem('fnlogs-theme');
  const sysDark = !window.matchMedia || !window.matchMedia('(prefers-color-scheme: light)').matches;
  applyTheme(saved || (sysDark ? 'dark' : 'light'));
}

/* ---------------- 视图切换 ---------------- */

function showView(v) {
  state.view = v;
  $$('#nav button').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  $$('.view').forEach(s => s.classList.toggle('active', s.id === 'view-' + v));
  const [t, sub] = TITLES[v] || ['', ''];
  $('#pageTitle').textContent = t;
  $('#pageSub').textContent = sub;

  clearInterval(state.overviewTimer);
  stopLive();

  if (v === 'overview') loadOverview(true);
  if (v === 'live') startLive();
  if (v === 'search' && !$('#searchList').children.length) doSearch(true);
  if (v === 'devices') loadDevices();
  if (v === 'rules') loadRules();
  if (v === 'settings') loadConfig();
  if (location.hash !== '#' + v) history.replaceState(null, '', '#' + v);
}

/* ---------------- 概览 ---------------- */

async function loadOverview(first) {
  clearInterval(state.overviewTimer);
  try {
    const o = await api('overview');
    $('#stToday').textContent = fmtInt(o.today);
    $('#stLast24').textContent = fmtInt(o.last24);
    $('#stHosts').textContent = fmtInt(o.hosts);
    $('#stSize').textContent = fmtSize(o.db_size_mb);
    $('#stRetention').textContent = `保留 ${o.retention_days} 天 / 上限 ${fmtSize(o.max_db_mb)}`;
    $('#stTodayTip').textContent = o.total ? `累计 ${fmtInt(o.total)} 条` : '还没有日志';
    $('#stRateTip').textContent = `当前 ${o.rate.toFixed(1)} 条/秒`;
    $('#sideRate').textContent = o.rate.toFixed(o.rate < 10 ? 1 : 0);

    const max = Math.max(1, ...o.buckets.map(b => b.n));
    const bt = o.buckets.map(b => new Date(b.t));
    if (bt.length) {
      const lab = i => `${pad(bt[i].getHours())}:00`;
      $('#chartX').innerHTML = [0, 6, 12, 18, bt.length - 1]
        .map(i => `<span>${i === bt.length - 1 ? '现在' : lab(i)}</span>`).join('');
    }
    $('#chart').innerHTML = o.buckets.map(b => {
      const h = Math.round((b.n / max) * 100);
      const t = new Date(b.t);
      return `<div class="bar" data-empty="${b.n ? 0 : 1}" style="height:${Math.max(2, h)}%"
        title="${pad(t.getHours())}:00 · ${fmtInt(b.n)} 条"></div>`;
    }).join('');

    const sevTotal = Object.values(o.severity).reduce((a, b) => a + b, 0) || 1;
    const sevRows = Object.keys(o.severity)
      .map(Number).sort((a, b) => a - b)
      .map(k => {
        const n = o.severity[k];
        const pct = Math.round(n / sevTotal * 100);
        return `<div class="row" style="grid-template-columns:58px minmax(0,1fr) 76px">
          <div>${sevBadge(k)}</div>
          <div class="bar-mini"><i style="width:${Math.max(2, pct)}%"></i></div>
          <div class="dim mono" style="text-align:right">${fmtInt(n)}</div>
        </div>`;
      }).join('');
    $('#sevBars').innerHTML = sevRows || `<div class="empty">近 24 小时没有日志</div>`;

    $('#topHosts').innerHTML = o.top_hosts.length ? o.top_hosts.map(h => `
      <div class="row" style="grid-template-columns:minmax(0,1fr) 96px">
        <div class="trunc"><b>${esc(h.host || h.ip)}</b> <span class="dim">${esc(h.ip || '')}</span></div>
        <div class="dim mono" style="text-align:right">${fmtInt(h.n)}</div>
      </div>`).join('') : `<div class="empty">还没有设备上报</div>`;

    $('#recent').innerHTML = o.recent && o.recent.length ? o.recent.map(e => `
      <div class="row" style="grid-template-columns:62px 96px minmax(0,1fr)">
        <div>${sevBadge(e.severity)}</div>
        <div class="trunc dim">${esc(e.host || e.ip)}</div>
        <div class="trunc" title="${esc(e.msg)}">${esc(e.msg)}</div>
      </div>`).join('') : `<div class="empty">没有异常记录</div>`;

    if (first) refreshDeviceOptions();
  } catch (e) {
    toast('加载概览失败：' + e.message, true);
  }
  state.overviewTimer = setInterval(() => { if (state.view === 'overview') loadOverview(false); }, 15000);
}

/* ---------------- 设备下拉 ---------------- */

async function refreshDeviceOptions() {
  try {
    const d = await api('devices');
    state.devices = d.devices || [];
  } catch (e) { return; }
  // 同名不同 IP 的设备会有多个 key，下拉里把 IP 也带上，避免看起来重复
  const hostCount = {};
  state.devices.forEach(x => { hostCount[x.host] = (hostCount[x.host] || 0) + 1; });
  const label = x => {
    const base = x.alias ? `${x.alias} (${x.host})` : x.host;
    if (hostCount[x.host] > 1 && x.ip) return `${base} · ${x.ip}`;
    return base;
  };
  const opts = ['<option value="">全部设备</option>'].concat(
    state.devices.map(x => `<option value="${esc(x.key || x.host)}">${esc(label(x))}</option>`)
  ).join('');
  const s1 = $('#liveHost'), s2 = $('#sHost'), v1 = s1.value, v2 = s2.value;
  s1.innerHTML = opts; s2.innerHTML = opts;
  s1.value = v1; s2.value = v2;
}

/* ---------------- 实时 ---------------- */

function liveQS() {
  const p = new URLSearchParams();
  const host = $('#liveHost').value;
  const sev = $('#liveSev').value;
  const q = $('#liveQ').value.trim();
  if (host) p.set('dev', host);
  if (sev) p.set('sev', sev === '6' ? '0,1,2,3,4,5,6' : sev === '4' ? '0,1,2,3,4' : '0,1,2,3');
  if (q) p.set('q', q);
  return p.toString();
}

async function startLive() {
  stopLive();
  const list = $('#liveList');
  list.innerHTML = '';
  state.liveCount = 0;
  const qs = liveQS();

  // 先铺一层最近的日志，避免白屏
  try {
    const r = await api('logs?range=1h&limit=80&' + qs);
    const rows = (r.logs || []).slice().reverse();
    rows.forEach(e => appendLive(e, true));
    list.scrollTop = list.scrollHeight;
  } catch (e) { /* 忽略 */ }

  connectSSE(qs);
}

function connectSSE(qs) {
  const es = new EventSource('api/tail?' + qs);
  state.es = es;
  let got = false;
  es.onmessage = ev => {
    got = true;
    try { appendLive(JSON.parse(ev.data)); } catch (e) { /* ignore */ }
  };
  es.onerror = () => {
    es.close();
    if (state.es === es) state.es = null;
    if (!got) startPolling(qs);
  };
}

function startPolling(qs) {
  stopPolling();
  state.pollTimer = setInterval(async () => {
    try {
      const r = await api('logs/since?id=' + state.lastLiveId + '&limit=200&' + qs);
      (r.logs || []).forEach(e => appendLive(e));
    } catch (e) { /* ignore */ }
  }, 2500);
}

function stopPolling() {
  clearInterval(state.pollTimer);
  state.pollTimer = null;
}

function stopLive() {
  if (state.es) { state.es.close(); state.es = null; }
  stopPolling();
}

function appendLive(e, silent) {
  if (!e || state.livePaused) return;
  if (e.id && e.id <= state.lastLiveId && !silent) return;
  if (e.id) state.lastLiveId = Math.max(state.lastLiveId, e.id);
  const list = $('#liveList');
  const div = document.createElement('div');
  const date = new Date(e.ts);
  const today = new Date().toDateString() === date.toDateString();
  div.className = `live-item s${e.severity}`;
  div.innerHTML = `<div class="t">${today ? fmtTime(e.ts) : fmtTime(e.ts, true)}</div>
    <div class="h" title="${esc(e.ip)}">${esc(e.host || e.ip)}</div>
    <div>${sevBadge(e.severity)}</div>
    <div class="m">${esc(e.msg)}</div>`;
  list.appendChild(div);
  state.liveCount++;
  while (list.children.length > 600) list.removeChild(list.firstChild);
  if ($('#followChk').checked) list.scrollTop = list.scrollHeight;
}

/* ---------------- 搜索 ---------------- */

function searchQS() {
  const p = new URLSearchParams();
  if (state.range && state.range !== 'all') p.set('range', state.range);
  const host = $('#sHost').value;
  const sev = $('#sSev').value;
  const q = $('#sQ').value.trim();
  if (host) p.set('dev', host);
  if (sev) p.set('sev', sev);
  if (q) p.set('q', q);
  if ($('#sRegex').checked) p.set('regex', '1');
  return p.toString();
}

function highlight(msg, q) {
  let out = esc(msg);
  if (!q) return out;
  const terms = q.split(/\s+/).filter(t => t && !/[|()[\].*+?^$]/.test(t)).slice(0, 6);
  terms.sort((a, b) => b.length - a.length);
  for (const t of terms) {
    const re = new RegExp('(' + esc(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'gi');
    out = out.replace(re, '<mark>$1</mark>');
  }
  return out;
}

async function doSearch(reset) {
  if (reset) {
    state.searchOffset = 0;
    state.searchQS = searchQS();
    $('#searchList').innerHTML = '<div class="empty">正在检索…</div>';
  }
  const qs = state.searchQS + '&limit=100&offset=' + state.searchOffset;
  try {
    const r = await api('logs?' + qs);
    const list = $('#searchList');
    if (reset) list.innerHTML = '';
    if (!r.logs || !r.logs.length) {
      if (reset) list.innerHTML = `<div class="empty"><b>没有匹配的日志</b>换个关键词或放宽时间范围试试</div>`;
      $('#sMore').style.display = 'none';
      return;
    }
    const q = $('#sQ').value.trim();
    const frag = document.createDocumentFragment();
    for (const e of r.logs) {
      const row = document.createElement('div');
      row.className = 'logline';
      row.innerHTML = `<div class="time">${fmtTime(e.ts, true)}</div>
        <div class="host" title="${esc(e.ip)}">${esc(e.host || e.ip)}</div>
        <div>${sevBadge(e.severity)}</div>
        <div class="msg">${highlight(e.msg, q)}</div>`;
      row.addEventListener('click', () => {
        const old = row.querySelector('.raw');
        if (old) { old.remove(); row.classList.remove('open'); return; }
        const raw = document.createElement('div');
        raw.className = 'raw';
        raw.textContent = `时间：${new Date(e.ts).toLocaleString('zh-CN')}\n主机：${e.host || '—'}    IP：${e.ip || '—'}\n程序：${e.app || '—'}\n级别：${SEV[e.severity] || e.severity}    设施：${FAC[e.facility] || e.facility}    通道：${e.proto || '—'}\n\n${e.msg}${e.raw ? '\n\n原始报文：\n' + e.raw : ''}`;
        row.appendChild(raw);
        row.classList.add('open');
      });
      frag.appendChild(row);
    }
    list.appendChild(frag);
    state.searchOffset += r.logs.length;
    $('#sMore').style.display = r.has_more ? '' : 'none';
  } catch (e) {
    toast('搜索失败：' + e.message, true);
    if (reset) $('#searchList').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
  }
}

/* ---------------- 设备 ---------------- */

async function loadDevices() {
  try {
    const d = await api('devices');
    state.devices = d.devices || [];
    const body = $('#devBody');
    if (!state.devices.length) {
      body.innerHTML = `<tr><td colspan="6"><div class="empty"><b>还没有设备</b>按「设置 → 设备接入」把设备指向这台 NAS 即可</div></td></tr>`;
      return;
    }
    body.innerHTML = state.devices.map(x => `
      <tr>
        <td><b>${esc(x.alias || x.host)}</b>${x.alias ? ` <span class="dim">${esc(x.host)}</span>` : ''}${x.muted ? ' <span class="dim">· 已静音</span>' : ''}</td>
        <td class="mono">${esc(x.ip || '—')}</td>
        <td class="mono">${fmtInt(x.n)}</td>
        <td class="mono">${x.first_ts ? fmtTime(x.first_ts, true) : '—'}</td>
        <td class="mono">${x.last_ts ? fmtRel(x.last_ts) : '—'}</td>
        <td style="white-space:nowrap">
          <button class="btn ghost sm" data-act="alias" data-key="${esc(x.key || x.host)}">别名</button>
          <button class="btn ghost sm" data-act="logs" data-key="${esc(x.key || x.host)}">查看</button>
          <button class="btn ghost sm" data-act="download" data-key="${esc(x.key || x.host)}">下载</button>
          <button class="btn ghost sm" data-act="mute" data-key="${esc(x.key || x.host)}" data-muted="${x.muted ? 1 : 0}">${x.muted ? '取消静音' : '静音'}</button>
          <button class="btn danger sm" data-act="del" data-key="${esc(x.key || x.host)}">删除</button>
        </td>
      </tr>`).join('');

    body.onclick = async ev => {
      const btn = ev.target.closest('button[data-act]');
      if (!btn) return;
      const key = btn.dataset.key;
      const dev = state.devices.find(d => (d.key || d.host) === key);
      if (!dev) return;
      if (btn.dataset.act === 'logs') {
        showView('search');
        $('#sHost').value = dev.key || dev.host;
        $('#sQ').value = '';
        $('#rangeSeg').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.range === '24h'));
        state.range = '24h';
        doSearch(true);
      } else if (btn.dataset.act === 'download') {
        openDownload({
          title: '下载日志',
          sub: (dev.alias || dev.host) + (dev.ip ? ' · ' + dev.ip : ''),
          devKey: dev.key || dev.host,
          splitDefault: false,
        });
      } else if (btn.dataset.act === 'alias') {
        const r = await uiDialog({
          title: '设备信息',
          sub: `${dev.host}${dev.ip ? ' · ' + dev.ip : ''}`,
          fields: [
            { id: 'alias', label: '别名（留空则显示主机名）', value: dev.alias || '', placeholder: '例如：主卧路由 / 车库摄像头' },
            { id: 'note', label: '备注', value: dev.note || '', placeholder: '可选' },
          ],
          okText: '保存',
        });
        if (!r) return;
        try {
          await api('devices', { key: dev.key, alias: r.alias.trim(), note: r.note.trim(), muted: dev.muted });
          toast('已保存');
          loadDevices();
          refreshDeviceOptions();
        } catch (e) { toast('保存失败：' + e.message, true); }
      } else if (btn.dataset.act === 'mute') {
        await api('devices', { key: dev.key, alias: dev.alias || '', note: dev.note || '', muted: !dev.muted });
        loadDevices();
        refreshDeviceOptions();
      } else if (btn.dataset.act === 'del') {
        const ok = await uiConfirm(`删除设备「${dev.alias || dev.host}」${dev.ip ? '（' + dev.ip + '）' : ''}及其 ${fmtInt(dev.n)} 条日志？\n此操作不可恢复。`, '删除');
        if (!ok) return;
        try {
          const r = await api('devices?key=' + encodeURIComponent(dev.key), undefined, 'DELETE');
          toast(`已删除「${dev.alias || dev.host}」，清理 ${fmtInt(r.deleted)} 条日志`);
          loadDevices();
          refreshDeviceOptions();
        } catch (e) { toast('删除失败：' + e.message, true); }
      }
    };
  } catch (e) { toast('加载设备失败：' + e.message, true); }
}

/* ---------------- 规则 ---------------- */

async function loadRules() {
  try {
    const r = await api('rules');
    const rules = r.rules || [];
    if (!rules.length) {
      $('#ruleList').innerHTML = `<div class="card"><div class="empty"><b>还没有告警规则</b>例如：关键词“auth failure”一出现就推送，60 秒内相同命中合并成一条</div></div>`;
    } else {
      $('#ruleList').innerHTML = rules.map(x => `
        <div class="card">
          <div class="card-h">
            <h3>${esc(x.name)}</h3>
            <span class="pill ${x.enabled ? '' : 'warn'}" style="margin-left:auto"><i class="dot"></i>${x.enabled ? '启用' : '停用'}</span>
          </div>
          <div class="hint-tip" style="margin-bottom:10px">
            设备 <code>${esc(x.host || '全部')}</code> · 级别 ≤ <code>${SEV[x.sev_max] || x.sev_max}</code>
            ${x.keyword ? ` · 关键词 <code>${esc(x.keyword)}</code>` : ''}
            ${x.exclude ? ` · 排除 <code>${esc(x.exclude)}</code>` : ''}<br>
            ${x.window_sec} 秒内相同命中合并为一条 · 冷却 ${Math.round(x.cooldown / 60)} 分钟 · 通道 ${esc(x.channel)}
            ${x.last_fire ? `<br>上次触发 ${fmtRel(x.last_fire)}（命中 ${x.last_count} 条）` : ''}
          </div>
          <div style="display:flex;gap:8px">
            <button class="btn ghost sm" data-act="edit" data-id="${x.id}">编辑</button>
            <button class="btn ghost sm" data-act="test" data-id="${x.id}">测试通知</button>
            <button class="btn danger sm" data-act="del" data-id="${x.id}" style="margin-left:auto">删除</button>
          </div>
        </div>`).join('');
    }
    $('#ruleList').onclick = async ev => {
      const btn = ev.target.closest('button[data-act]');
      if (!btn) return;
      const rule = rules.find(r => String(r.id) === btn.dataset.id);
      if (btn.dataset.act === 'del') {
        if (!(await uiConfirm('删除规则「' + rule.name + '」？', '删除'))) return;
        await api('rules?id=' + rule.id, undefined, 'DELETE');
        loadRules();
      } else if (btn.dataset.act === 'edit') {
        openRuleModal(rule);
      } else if (btn.dataset.act === 'test') {
        btn.disabled = true;
        try {
          const res = await api('rules/test', rule);
          toast(res.ok ? `已发送测试通知（命中 ${res.count} 条）` : '通知失败：' + res.error, !res.ok);
        } catch (e) { toast('测试失败：' + e.message, true); }
        btn.disabled = false;
      }
    };
  } catch (e) { toast('加载规则失败：' + e.message, true); }
}

function openRuleModal(rule) {
  const r = rule || { name: '', enabled: true, host: '', sev_max: 3, keyword: '', exclude: '', window_sec: 60, threshold: 1, cooldown: 300, channel: 'pushplus', target: '', last_id: 0 };
  const hostOpts = ['<option value="">全部设备</option>']
    .concat(state.devices.map(d => `<option value="${esc(d.host)}">${esc(d.alias || d.host)}</option>`)).join('');
  $('#modal').innerHTML = `
    <h3>${rule ? '编辑规则' : '新建告警规则'}</h3>
    <div class="sub">命中关键词即推送；相同命中在合并窗口内只发一条。填排除词可把某类日志剔除（如普通登录规则排除 <code>SSH</code>，即可与 SSH 登录告警区分开）。设备支持通配符 <code>router-*</code></div>
    <div class="form-rows">
      <label class="fld"><span>规则名称</span><input type="text" id="rmName" value="${esc(r.name)}" placeholder="例如：核心路由大量错误"></label>
      <div class="row2">
        <label class="fld"><span>设备（可留空）</span>
          <input type="text" id="rmHost" list="rmHostList" value="${esc(r.host)}" placeholder="全部设备或 router-*">
          <datalist id="rmHostList">${hostOpts}</datalist>
        </label>
        <label class="fld"><span>级别不高于</span>
          <select id="rmSev">${SEV.map((n, i) => `<option value="${i}" ${i === r.sev_max ? 'selected' : ''}>${n} 及更严重</option>`).join('')}</select>
        </label>
      </div>
      <label class="fld"><span>关键词（可留空，空格分隔="且"，一条日志需同时包含所有词）</span><input type="text" id="rmKw" value="${esc(r.keyword)}" placeholder="ssh 失败"></label>
      <label class="fld"><span>排除词（可留空，含任意一个词就不推送）</span><input type="text" id="rmEx" value="${esc(r.exclude || '')}" placeholder="例如：排除 SSH，普通登录规则填 SSH"></label>
      <div class="row2">
        <label class="fld"><span>合并窗口（秒）</span><input type="number" id="rmWin" value="${r.window_sec}" min="10" placeholder="60"></label>
        <label class="fld"><span>重复提醒冷却（分钟）</span><input type="number" id="rmCool" value="${Math.round(r.cooldown / 60)}" min="1"></label>
      </div>
      <div class="row2">
        <label class="fld"><span>通知通道</span>
          <select id="rmCh">
            ${[['pushplus', 'PushPlus'], ['bark', 'Bark'], ['wecom', '企业微信机器人'], ['dingtalk', '钉钉机器人'], ['feishu', '飞书机器人'], ['email', '邮件'], ['webhook', '通用 Webhook']]
      .map(([v, n]) => `<option value="${v}" ${v === r.channel ? 'selected' : ''}>${n}</option>`).join('')}
          </select>
        </label>
      </div>
      <label class="fld"><span id="rmTargetLabel">通知目标</span><input type="text" id="rmTarget" value="${esc(r.target)}" placeholder=""></label>
      <label class="check"><input type="checkbox" id="rmOn" ${r.enabled ? 'checked' : ''}>启用这条规则</label>
    </div>
    <div class="actions">
      <button class="btn ghost" id="rmCancel">取消</button>
      <button class="btn" id="rmSave">保存</button>
    </div>`;
  $('#mask').classList.add('show');
  $('#rmCancel').onclick = closeModal;
  const TARGET_HINT = {
    pushplus: ['PushPlus token', '填 token；也支持 {"token":"xxx","template":"html"}'],
    bark: ['Bark 地址', 'https://api.day.app/你的key'],
    wecom: ['企业微信机器人', 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...'],
    dingtalk: ['钉钉机器人', 'https://oapi.dingtalk.com/robot/send?access_token=...'],
    feishu: ['飞书机器人', 'https://open.feishu.cn/open-apis/bot/v2/hook/...'],
    email: ['收件邮箱', 'admin@example.com'],
    webhook: ['Webhook 地址', 'https://...（收到 title/text/fields JSON）'],
  };
  const syncTarget = () => {
    const h = TARGET_HINT[$('#rmCh').value] || TARGET_HINT.webhook;
    $('#rmTargetLabel').textContent = h[0];
    $('#rmTarget').placeholder = h[1];
  };
  syncTarget();
  $('#rmCh').onchange = syncTarget;
  $('#rmSave').onclick = async () => {
    const payload = {
      id: r.id || 0,
      name: $('#rmName').value.trim() || '未命名规则',
      enabled: $('#rmOn').checked,
      host: $('#rmHost').value.trim(),
      sev_max: Number($('#rmSev').value),
      keyword: $('#rmKw').value.trim(),
      exclude: $('#rmEx').value.trim(),
      window_sec: Number($('#rmWin').value) || 60,
      threshold: 1,
      cooldown: (Number($('#rmCool').value) || 5) * 60,
      channel: $('#rmCh').value,
      target: $('#rmTarget').value.trim(),
      last_id: r.last_id || 0,
    };
    try {
      await api('rules', payload);
      closeModal();
      loadRules();
      toast('规则已保存');
    } catch (e) { toast('保存失败：' + e.message, true); }
  };
}

function closeModal() { $('#mask').classList.remove('show'); }

async function loadAlerts() {
  const card = $('#alertCard');
  card.style.display = '';
  try {
    const r = await api('alerts?limit=80');
    const list = r.alerts || [];
    $('#alertList').innerHTML = list.length ? list.map(a => `
      <div class="row" style="grid-template-columns:132px 130px minmax(0,1fr)">
        <div class="mono dim">${fmtTime(a.ts, true)}</div>
        <div class="trunc"><b>${esc(a.name)}</b></div>
        <div class="trunc" title="${esc(a.message)}">${a.ok ? '' : '⚠️ '}${esc(a.message)}</div>
      </div>`).join('') : `<div class="empty">还没有触发过告警</div>`;
  } catch (e) { toast('加载告警失败：' + e.message, true); }
}

/* ---------------- 设置 ---------------- */

async function loadConfig() {
  try {
    const r = await api('config');
    const c = r.config;
    state.cfg = c;
    $('#cfPort').value = c.syslog_port;
    $('#cfExtra').value = (c.extra_ports || []).join(',');
    $('#cfUDP').checked = !!c.syslog_udp;
    $('#cfTCP').checked = !!c.syslog_tcp;
    $('#cfHTTP').checked = !!c.http_ingest;
    $('#cfAnon').checked = !!c.anon_ingest;
    $('#cfToken').value = c.ingest_token || '';
    $('#cfTail').value = (c.tail_paths || []).join('\n');
    $('#cfTailFmt').checked = !!c.tail_syslog_format;
    $('#cfFnosLocal').checked = !!c.fnos_local_log;
    $('#cfHumanize').checked = c.humanize !== false;
    $('#cfDNS').checked = !!c.reverse_dns;
    $('#cfRet').value = c.retention_days;
    $('#cfMax').value = c.max_db_mb;
    $('#cfPass').value = c.web_password || '';
    $('#cfSMTPHost').value = c.smtp_host || '';
    $('#cfSMTPPort').value = c.smtp_port || '';
    $('#cfSMTPUser').value = c.smtp_user || '';
    $('#cfSMTPPass').value = c.smtp_pass || '';
    $('#cfSMTPFrom').value = c.smtp_from || '';
    $('#cfNotifyGap').value = c.notify_min_interval ?? 5;

    const st = r.status || {};
    const running = Object.entries(st).filter(([, v]) => String(v).startsWith('监听中')).map(([k]) => k.replace('/', ' '));
    const bad = Object.entries(st).filter(([, v]) => !String(v).startsWith('监听中'));
    $('#ingStatus').innerHTML = bad.length
      ? `<span style="color:#ff8f9d">${bad.map(([k, v]) => esc(k + ' ' + v)).join('；')}</span>`
      : `运行中：${running.join('、') || '未监听'}`;
    renderIngestCode();
    loadDbInfo();
  } catch (e) { toast('读取设置失败：' + e.message, true); }
}

async function loadDbInfo() {
  try {
    const s = await api('status');
    const st = s.stats || {};
    $('#stDbInfo').textContent = `${fmtSize(st.db_size_mb)} · ${fmtInt(st.rows)} 条 · 丢弃 ${fmtInt(st.dropped)}`;
  } catch (e) { /* ignore */ }
}

function renderIngestCode() {
  const c = state.cfg || {};
  const host = location.hostname || '192.168.8.202';
  const port = c.syslog_port || 514;
  const webPort = location.port || 8622;
  const token = $('#cfToken').value || c.ingest_token || '';
  const code = {
    openwrt: `# OpenWrt：把系统日志转发到 fnlogs
uci set system.@system[0].log_ip='${host}'
uci set system.@system[0].log_port='${port}'
uci set system.@system[0].log_proto='udp'
uci commit system
/etc/init.d/log restart

# 想用 TCP（更可靠，支持大面积丢包重传）改成 log_proto='tcp'`,
    linux: `# Debian/Ubuntu：rsyslog 转发
echo '*.* @${host}:${port}' > /etc/rsyslog.d/90-fnlogs.conf
systemctl restart rsyslog

# 若用 syslog-ng：
# destination fn { udp("${host}" port(${port})); };
# log { source(s_src); destination(fn); };`,
    curl: `# 任何能发 HTTP 的设备（摄像头/脚本/网关）
curl -X POST "http://${host}:${webPort}/api/ingest?token=${token}" \\
  -H 'Content-Type: application/json' \\
  -d '{"host":"cam-01","severity":4,"msg":"门磁触发"}'

# 纯文本一行一条也行：
curl -X POST "http://${host}:${webPort}/api/ingest?token=${token}&host=cam-01" \\
  -d '22:10 门磁触发'`,
    docker: `# Docker 容器日志直接送到 syslog
docker run --log-driver=syslog \\
  --log-opt syslog-address=udp://${host}:${port} \\
  --log-opt tag="{{.Name}}" \\
  your-image

# compose：
# logging:
#   driver: syslog
#   options:
#     syslog-address: "udp://${host}:${port}"`,
  }[state.ingTab];
  const pre = $('#ingCode');
  pre.textContent = '';
  const cp = document.createElement('button');
  cp.className = 'cp';
  cp.textContent = '复制';
  cp.onclick = () => { navigator.clipboard.writeText(code).then(() => toast('已复制')); };
  const t = document.createElement('span');
  t.textContent = code;
  pre.appendChild(cp);
  pre.appendChild(t);
}

async function saveConfig() {
  const c = Object.assign({}, state.cfg, {
    syslog_port: Number($('#cfPort').value) || 514,
    extra_ports: $('#cfExtra').value.split(',').map(s => Number(s.trim())).filter(n => n > 0 && n < 65536),
    syslog_udp: $('#cfUDP').checked,
    syslog_tcp: $('#cfTCP').checked,
    http_ingest: $('#cfHTTP').checked,
    anon_ingest: $('#cfAnon').checked,
    ingest_token: $('#cfToken').value.trim(),
    tail_paths: $('#cfTail').value.split('\n').map(s => s.trim()).filter(Boolean),
    tail_syslog_format: $('#cfTailFmt').checked,
    fnos_local_log: $('#cfFnosLocal').checked,
    humanize: $('#cfHumanize').checked,
    reverse_dns: $('#cfDNS').checked,
    retention_days: Number($('#cfRet').value) || 30,
    max_db_mb: Number($('#cfMax').value) || 8192,
    web_password: $('#cfPass').value,
    smtp_host: $('#cfSMTPHost').value.trim(),
    smtp_port: Number($('#cfSMTPPort').value) || 0,
    smtp_user: $('#cfSMTPUser').value.trim(),
    smtp_pass: $('#cfSMTPPass').value,
    smtp_from: $('#cfSMTPFrom').value.trim(),
    notify_min_interval: Number($('#cfNotifyGap').value) || 5,
  });
  try {
    const r = await api('config', c);
    state.cfg = c;
    const bad = Object.entries(r.status || {}).filter(([, v]) => !String(v).startsWith('监听中'));
    toast(bad.length ? '已保存，但部分通道未启动：' + bad.map(([k, v]) => k + ' ' + v).join('；') : '设置已保存并生效');
    loadConfig();
  } catch (e) { toast('保存失败：' + e.message, true); }
}

/* ---------------- 页面内弹窗 ----------------
 * 飞牛桌面/App 用 iframe 承载应用，沙箱下 window.prompt/confirm 会被直接拦掉
 * （返回 null/false，界面上毫无反应），所以这里用自绘弹窗，不依赖浏览器原生对话框。
 */
function uiDialog(opt) {
  return new Promise(resolve => {
    const wrap = document.createElement('div');
    wrap.className = 'mask show';
    const fields = opt.fields || [];
    const inputs = fields.map(f => {
      if (f.options) {
        const opts = f.options.map(o =>
          `<option value="${esc(o.value)}"${String(o.value) === String(f.value) ? ' selected' : ''}>${esc(o.label)}</option>`).join('');
        return `<label class="fld"><span>${esc(f.label)}</span>
          <select data-fid="${esc(f.id)}">${opts}</select></label>`;
      }
      return `<label class="fld"><span>${esc(f.label)}</span>
        <input type="text" data-fid="${esc(f.id)}" value="${esc(f.value || '')}"
               placeholder="${esc(f.placeholder || '')}"></label>`;
    }).join('');
    wrap.innerHTML = `
      <div class="modal">
        <h3>${esc(opt.title || '')}</h3>
        ${opt.sub ? `<div class="sub">${esc(opt.sub)}</div>` : ''}
        ${opt.body ? `<div class="sub" style="white-space:pre-wrap">${esc(opt.body)}</div>` : ''}
        <div class="form-rows">${inputs}</div>
        <div class="actions">
          <button class="btn ghost" data-act="cancel">取消</button>
          <button class="btn ${opt.danger ? 'danger' : ''}" data-act="ok">${esc(opt.okText || '确定')}</button>
        </div>
      </div>`;
    document.body.appendChild(wrap);

    const close = v => { wrap.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = e => {
      if (e.key === 'Escape') close(null);
      if (e.key === 'Enter' && fields.length) {
        e.preventDefault();
        close(collect());
      }
    };
    const collect = () => {
      const out = { ok: true };
      fields.forEach(f => { out[f.id] = (wrap.querySelector(`[data-fid="${f.id}"]`) || {}).value || ''; });
      return out;
    };

    wrap.addEventListener('click', e => {
      if (e.target === wrap) close(null);
      const act = e.target.closest('button[data-act]');
      if (!act) return;
      close(act.dataset.act === 'ok' ? collect() : null);
    });
    document.addEventListener('keydown', onKey);
    const first = wrap.querySelector('input, select');
    if (first) {
      first.focus();
      // <select> 没有 select() 方法，之前直接调用会抛异常，
      // 把 openDownload 里的 await 打断 → 表现就是"点了没反应"
      if (typeof first.select === 'function') first.select();
    }
    else wrap.querySelector('button[data-act="ok"]').focus();
  });
}

// 确认框：返回 true / false
async function uiConfirm(body, okText = '确定', danger = true) {
  const r = await uiDialog({ title: '请确认', body, okText, danger });
  return !!r;
}

/* ---------------- 语义转写对照表 ----------------
 * 内置规则只读展示；自定义规则可增删改，自定义优先于内置。
 * 支持实时测试一条报文会被转成什么，避免正则写错却看不出来。
 */
async function openHumanTable() {
  let data;
  try { data = await api('humanize'); }
  catch (e) { toast('读取对照表失败：' + e.message, true); return; }

  const builtin = data.builtin || [];
  // 自定义规则以 state.cfg 为准（设置页保存时一并提交），拷贝一份避免直接改状态
  let rules = JSON.parse(JSON.stringify(state.cfg?.human_rules || []));
  if (!Array.isArray(rules)) rules = [];

  const wrap = document.createElement('div');
  wrap.className = 'mask show';
  const groups = [];
  builtin.forEach(x => { if (!groups.includes(x.group)) groups.push(x.group); });
  const builtinHtml = groups.map(g => `
    <div style="margin:10px 0 5px" class="hm-group">${esc(g)}</div>
    <table class="hm-table"><thead><tr><th style="width:48%">原文特征（示例）</th><th>显示为</th></tr></thead>
    <tbody>${builtin.filter(x => x.group === g).map(x =>
      `<tr><td class="mono">${esc(x.pattern)}</td><td>${esc(x.output)}</td></tr>`).join('')}</tbody></table>
  `).join('');

  wrap.innerHTML = `
    <div class="modal wide">
      <h3>语义转写对照表</h3>
      <div class="sub">内置规则把常见英文日志显示成中文短句（下方只读）；自定义规则优先，命中的第一条生效。原文始终保留在「展开 → 原始报文」里。</div>
      <div class="tabs" id="hmTabs">
        <button data-tab="custom" class="on">自定义规则</button>
        <button data-tab="builtin">内置对照表（${builtin.length}）</button>
      </div>
      <div data-pane="custom">
        <div class="hint-tip" style="margin-bottom:8px">
          简单模式（推荐）：<b>包含词</b>填日志里必须同时出现的几个词（空格分隔），<b>显示为</b>填要显示的中文，不用写正则。<br>
          想提取变量？直接在包含词里用占位符，显示为里同样引用即可：<b>&lt;MAC&gt;</b> MAC 地址、<b>&lt;IP&gt;</b> IP 地址、<b>&lt;数字&gt;</b>、<b>&lt;用户&gt;</b>、<b>&lt;词&gt;</b>、<b>&lt;任意&gt;</b>。<br>
          例：包含词 <code>DHCPDISCOVER(br-lan) &lt;MAC&gt;</code>，显示为 <code>发现设备 &lt;MAC&gt;</code> → 自动把 MAC 填进去。<br>
          更复杂的再切<b>正则模式</b>（支持 <b>$1</b> 捕获组）。适用程序留空表示所有程序。
        </div>
        <div class="hm-scroll" style="max-height:34vh">
          <div id="hmRules"></div>
        </div>
        <button class="btn ghost sm" id="hmAdd" style="margin-top:8px">+ 添加规则</button>
        <div class="hm-test">
          <label class="fld"><span>适用程序（测试）</span><input type="text" id="hmTestApp" placeholder="留空=所有"></label>
          <label class="fld"><span>原文（测试）</span><input type="text" id="hmTestMsg" placeholder="贴一条原始日志正文"></label>
          <button class="btn ghost" id="hmTestBtn" style="align-self:end">测试</button>
        </div>
        <div class="hm-out" id="hmOut">点「测试」查看转写效果与命中来源。</div>
      </div>
      <div data-pane="builtin" style="display:none"><div class="hm-scroll">${builtinHtml || '<div class="empty">暂无内置规则</div>'}</div></div>
      <div class="actions">
        <button class="btn ghost" data-act="cancel">取消</button>
        <button class="btn" data-act="save">保存规则</button>
      </div>
    </div>`;
  document.body.appendChild(wrap);

  const ruleRow = (r, i) => {
    const mode = r.mode === 'regex' ? 'regex' : 'contains';
    const regex = mode === 'regex';
    return `
    <div class="hm-rule" data-i="${i}">
      <input type="checkbox" data-k="enabled" title="启用" ${r.enabled ? 'checked' : ''}>
      <select data-k="mode" title="匹配方式">
        <option value="contains" ${!regex ? 'selected' : ''}>包含文字</option>
        <option value="regex" ${regex ? 'selected' : ''}>正则</option>
      </select>
      <input type="text" data-k="app" value="${esc(r.app || '')}" placeholder="程序(可空)">
      <input type="text" data-k="pattern" value="${esc(r.pattern || '')}" placeholder="${regex ? '匹配正则' : '包含词，可用 <MAC> <IP> 等占位符'}">
      <input type="text" data-k="replace" value="${esc(r.replace || '')}" placeholder="显示为">
      <button class="btn ghost sm" data-del="${i}" title="删除">×</button>
    </div>`;
  };
  const renderRules = () => {
    $('#hmRules', wrap).innerHTML = rules.length
      ? rules.map(ruleRow).join('')
      : '<div class="empty" style="padding:14px">还没有自定义规则，点「添加规则」新建一条。</div>';
  };
  const collectRules = () => {
    const out = [];
    $$('.hm-rule', wrap).forEach(row => {
      const i = Number(row.dataset.i);
      const v = k => (row.querySelector(`[data-k="${k}"]`) || {}).value || '';
      out.push({
        id: rules[i]?.id || '',
        enabled: row.querySelector('[data-k="enabled"]').checked,
        app: v('app').trim(), mode: v('mode') || 'contains', pattern: v('pattern'), replace: v('replace'),
      });
    });
    return out;
  };
  renderRules();

  const close = () => { wrap.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = e => { if (e.key === 'Escape') close(); };

  // Tab 切换
  $('#hmTabs', wrap).onclick = e => {
    const b = e.target.closest('button[data-tab]'); if (!b) return;
    $$('#hmTabs button', wrap).forEach(x => x.classList.toggle('on', x === b));
    $$('[data-pane]', wrap).forEach(p => p.style.display = p.dataset.pane === b.dataset.tab ? '' : 'none');
  };
  // 增删规则
  $('#hmAdd', wrap).onclick = () => {
    rules = collectRules();
    rules.push({ id: 'r' + Date.now(), enabled: true, app: '', mode: 'contains', pattern: '', replace: '' });
    renderRules();
  };
  $('#hmRules', wrap).onclick = e => {
    const del = e.target.closest('button[data-del]'); if (!del) return;
    rules = collectRules();
    rules.splice(Number(del.dataset.del), 1);
    renderRules();
  };
  // 切换匹配方式时更新 pattern 占位提示
  $('#hmRules', wrap).onchange = e => {
    const sel = e.target.closest('select[data-k="mode"]'); if (!sel) return;
    const regex = sel.value === 'regex';
    const pat = sel.closest('.hm-rule').querySelector('[data-k="pattern"]');
    if (pat) pat.placeholder = regex ? '匹配正则' : '包含词，可用 <MAC> <IP> 等占位符';
  };
  // 实时测试
  $('#hmTestBtn', wrap).onclick = async () => {
    const body = {
      app: ($('#hmTestApp', wrap).value || '').trim(),
      msg: $('#hmTestMsg', wrap).value || '',
      use_builtin: $('#cfHumanize')?.checked !== false,
      rules: collectRules(),
    };
    try {
      const r = await api('humanize/test', body);
      $('#hmOut', wrap).innerHTML = `<b>${esc(r.source)}</b><br>${esc(r.out)}`;
    } catch (e) { $('#hmOut', wrap).textContent = '测试失败：' + e.message; }
  };
  // 关闭 / 保存
  wrap.addEventListener('click', async e => {
    if (e.target === wrap) close();
    const act = e.target.closest('button[data-act]'); if (!act) return;
    if (act.dataset.act === 'cancel') { close(); return; }
    rules = collectRules();
    // 丢弃完全空白的规则
    rules = rules.filter(r => r.pattern.trim() || r.replace.trim());
    state.cfg.human_rules = rules;
    close();
    try {
      const r = await api('config', state.cfg);
      state.cfg = r.config || state.cfg;
      toast('转写规则已保存并生效');
    } catch (err) { toast('保存失败：' + err.message, true); }
  });
  document.addEventListener('keydown', onKey);
}

/* ---------------- 下载 ---------------- */

// 触发下载：飞牛桌面/App 用 iframe 承载应用，iframe 内 location.href 到
// attachment 响应会被沙箱拦掉（无 allow-downloads），表现就是"点了没反应"。
// 用 window.open 在新窗口打开，下载发生在顶层窗口，不受 iframe 沙箱限制。
function startDownload(url) {
  const w = window.open(url, '_blank');
  if (!w) {
    // 弹窗被拦（极少见）：退回当前窗口
    window.location.href = url;
  }
}

// 下载：opt.splitDefault 决定默认是否按设备拆包
//   opt.base     额外的筛选参数（搜索页带过来的 host/sev/q 等）
//   opt.devKey   只下这一台
async function openDownload(opt) {
  opt = opt || {};
  const r = await uiDialog({
    title: opt.title || '下载日志',
    sub: opt.sub || '',
    fields: [
      {
        id: 'range', label: '时间范围', value: opt.range || '7d',
        options: [
          { value: '24h', label: '最近 24 小时' },
          { value: '7d', label: '最近 7 天' },
          { value: '30d', label: '最近 30 天' },
          { value: '', label: '全部时间' },
        ],
      },
      {
        id: 'format', label: '文件格式', value: 'csv',
        options: [
          { value: 'csv', label: 'CSV（Excel 打开，建议 ≤ 100 万行）' },
          { value: 'txt', label: 'TXT（纯文本，超大日志用这个）' },
          { value: 'json', label: 'JSON' },
        ],
      },
      {
        id: 'pack', label: '打包方式', value: opt.splitDefault ? '1' : '0',
        options: [
          { value: '0', label: '单个文件（所选设备合在一起）' },
          { value: '1', label: '按设备拆分，打包成 ZIP（内含 _清单.csv）' },
        ],
      },
    ],
    okText: '下载',
    danger: false,
  });
  if (!r) return;
  const p = new URLSearchParams(opt.base || '');
  if (r.range) { p.set('range', r.range); } else { p.delete('range'); }
  p.set('format', r.format);
  // 显式传 0/1：不传的话服务端对「全部设备」会默认拆包
  p.set('split', r.pack === '1' ? '1' : '0');
  if (opt.devKey) p.set('dev', opt.devKey);
  startDownload('api/logs/export?' + p.toString());
}

/* ---------------- 事件绑定 ---------------- */

function bindEvents() {
  $('#nav').onclick = ev => {
    const b = ev.target.closest('button[data-view]');
    if (b) showView(b.dataset.view);
  };
  $('#themeBtn').onclick = () =>
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  $('#refreshBtn').onclick = () => showView(state.view);

  $('#rangeSeg').onclick = ev => {
    const b = ev.target.closest('button[data-range]');
    if (!b) return;
    $$('#rangeSeg button').forEach(x => x.classList.toggle('on', x === b));
    state.range = b.dataset.range;
    doSearch(true);
  };
  $('#sGo').onclick = () => doSearch(true);
  $('#sQ').addEventListener('keydown', e => { if (e.key === 'Enter') doSearch(true); });
  $('#sHost').onchange = () => doSearch(true);
  $('#sSev').onchange = () => doSearch(true);
  $('#sRegex').onchange = () => doSearch(true);
  $('#sMore').onclick = () => doSearch(false);
  $('#sExport').onclick = () => {
    const p = new URLSearchParams(searchQS());
    p.delete('range'); // 范围在弹窗里选
    openDownload({
      title: '下载当前筛选结果',
      sub: '按现在的设备/级别/关键词筛选导出',
      base: p.toString(),
      splitDefault: false,
      range: state.range,
    });
  };

  $('#liveApply').onclick = startLive;
  $('#liveQ').addEventListener('keydown', e => { if (e.key === 'Enter') startLive(); });
  $('#liveHost').onchange = startLive;
  $('#liveSev').onchange = startLive;
  $('#livePause').onclick = e => {
    state.livePaused = !state.livePaused;
    e.currentTarget.textContent = state.livePaused ? '继续' : '暂停';
    e.currentTarget.classList.toggle('danger', state.livePaused);
  };
  $('#liveClear').onclick = () => { $('#liveList').innerHTML = ''; state.liveCount = 0; };

  $('#devDownloadAll').onclick = () => openDownload({
    title: '下载全部日志',
    sub: '默认按设备拆分，打包成一个 ZIP；每台设备一个文件，文件名是「设备名_起_止」',
    splitDefault: true,
    range: '',
  });
  $('#devClearAll').onclick = async () => {
    if (!(await uiConfirm('清空全部日志与设备记录？该操作不可恢复。', '清空'))) return;
    maintenance('clear');
  };

  $('#ruleNew').onclick = () => openRuleModal(null);
  $('#alertsBtn').onclick = loadAlerts;
  $('#alertsClear').onclick = async () => {
    await api('alerts', undefined, 'DELETE');
    loadAlerts();
  };

  $('#cfSave').onclick = saveConfig;
  $('#cfReload').onclick = loadConfig;
  $('#cfHumanTable').onclick = openHumanTable;
  $('#cfTokenCopy').onclick = () => navigator.clipboard.writeText($('#cfToken').value).then(() => toast('Token 已复制'));
  $('#cfTokenNew').onclick = () => {
    const arr = new Uint8Array(12);
    crypto.getRandomValues(arr);
    $('#cfToken').value = Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
    renderIngestCode();
  };
  $('#cfToken').addEventListener('input', renderIngestCode);
  $('#ingTabs').onclick = ev => {
    const b = ev.target.closest('button[data-tab]');
    if (!b) return;
    state.ingTab = b.dataset.tab;
    $$('#ingTabs button').forEach(x => x.classList.toggle('on', x === b));
    renderIngestCode();
  };

  $('#mntPrune').onclick = () => maintenance('prune');
  $('#mntVacuum').onclick = () => maintenance('vacuum');
  $('#mntClear').onclick = async () => {
    if (!(await uiConfirm('确定清空全部日志与设备记录？该操作不可恢复。', '清空'))) return;
    maintenance('clear');
  };

  $('#mask').addEventListener('click', e => { if (e.target.id === 'mask') closeModal(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
}

async function maintenance(action) {
  try {
    const r = await api('maintenance', { action });
    toast(r.message || '完成');
    showView(state.view);
    loadDbInfo();
  } catch (e) { toast('操作失败：' + e.message, true); }
}

(async function init() {
  initTheme();
  bindEvents();
  const hash = (location.hash || '').replace('#', '');
  if (TITLES[hash]) state.view = hash;
  try {
    const st = await api('status');
    const p = $('#healthPill');
    const bad = Object.entries(st.status || {}).filter(([, v]) => !String(v).startsWith('监听中'));
    if (bad.length) {
      p.classList.add('warn');
      p.querySelector('span').textContent = '部分通道未启动';
      p.title = bad.map(([k, v]) => k + ' ' + v).join('；');
    } else {
      p.querySelector('span').textContent = `运行中 · v${st.version}`;
    }
    $('#sideRate').textContent = (st.stats && st.stats.rate ? st.stats.rate.toFixed(1) : '0');
  } catch (e) {
    $('#healthPill').classList.add('bad');
    $('#healthPill span').textContent = '无法连接服务';
  }
  showView(state.view || 'overview');
  refreshDeviceOptions();
  setInterval(async () => {
    if (document.hidden) return;
    try {
      const st = await api('status');
      $('#sideRate').textContent = (st.stats && st.stats.rate ? st.stats.rate.toFixed(1) : '0');
    } catch (e) { /* ignore */ }
  }, 8000);
})();

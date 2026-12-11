/* 森 · 授权后台（Bento 单页版） */
(function () {
  'use strict';
  var TOKEN_KEY = 'sen_admin_token';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  var token = localStorage.getItem(TOKEN_KEY) || '';
  var qs = new URLSearchParams(location.search);
  if (qs.get('token')) {
    token = qs.get('token');
    localStorage.setItem(TOKEN_KEY, token);
    qs.delete('token');
    history.replaceState({}, '', location.pathname + (qs.toString() ? '?' + qs : ''));
  }

  var data = null, settings = null, lastIssued = '', lastAuthTs = 0;
  var revealedUids = {}, logExpanded = false, logFilter = 'all';
  var fetchedAt = 0, lastError = '', inflight = 0;
  var ticker = null, autoTimer = null, settingsLoading = false;
  var sheetOpen = false, lastFocus = null, initialized = null, minLen = 6, lastRoute = '';

  var ICONS = {
    gear: 'ic-tabler-settings-outline', copy: 'ic-tabler-copy-outline', check: 'ic-tabler-check-outline',
    eye: 'ic-tabler-eye-outline', eyeOff: 'ic-tabler-eye-off-outline', x: 'ic-tabler-x-outline',
    alert: 'ic-tabler-alert-triangle-outline', plus: 'ic-tabler-plus-outline',
    chev: 'ic-tabler-chevron-right-outline', edit: 'ic-tabler-pencil-outline', refresh: 'ic-tabler-refresh-outline', key: 'ic-tabler-key-outline',
    back: 'ic-tabler-arrow-left-outline', home: 'ic-tabler-home-outline', download: 'ic-tabler-download-outline', trash: 'ic-tabler-trash-outline'
  };
  function pwToggle() {
    return '<button type="button" class="pw-toggle" data-pw aria-label="显示口令">' + icon('eye') + '</button>';
  }
  function icon(name, cls) {
    return '<svg class="icon ' + (cls || '') + '" aria-hidden="true"><use href="#' + ICONS[name] + '"></use></svg>';
  }

  /* ---------------------------------------------------------- 工具 */
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function pad(n) { return String(n).padStart(2, '0'); }
  function fmtClock(ts) { var d = new Date(ts * 1000); return pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function fmtIso(ts) { var d = new Date(ts * 1000); return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function fmtIp(ip) { var s = String(ip || '—'); return s.length > 22 ? s.slice(0, 12) + '…' + s.slice(-4) : s; }
  function mask(v) { return v.length > 16 ? v.slice(0, 10) + '…' + v.slice(-4) : v; }
  function extractUid(raw) {
    var m = String(raw || '').match(/(\d{15,20})/);
    return m ? m[1] : '';
  }
  function maskUid(uid) {
    var d = String(uid);
    if (d.length <= 8) return '•••• ' + d.slice(-2);
    return d.slice(0, 4) + ' •••• •••• ' + d.slice(-4);
  }
  function ago(ts) { if (!ts) return '还没有'; var s = Math.max(0, Math.floor(Date.now() / 1000 - ts)); if (s < 60) return s + ' 秒前'; if (s < 3600) return Math.floor(s / 60) + ' 分钟前'; if (s < 86400) return Math.floor(s / 3600) + ' 小时前'; return Math.floor(s / 86400) + ' 天前'; }
  function uptime(sec) { var d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60); if (d) return d + 'd ' + pad(h) + 'h'; if (h) return h + 'h ' + pad(m) + 'm'; return Math.max(1, m) + 'm'; }
  function toast(msg, kind) { var t = $('#toast'); t.textContent = msg; t.className = 'toast show' + (kind ? ' ' + kind : ''); clearTimeout(toast._t); toast._t = setTimeout(function () { t.className = 'toast'; }, 2400); }
  function copy(text) {
    function done() { toast('已复制', 'ok'); }
    function fb() { var ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); done(); } catch (e) { toast('复制失败', 'err'); } document.body.removeChild(ta); }
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fb); else fb();
  }

  /* ---------------------------------------------------------- 请求 */
  function api(act, body) {
    inflight++;
    return fetch('/admin/api/' + act, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token }, body: JSON.stringify(body || {}) })
      .then(function (r) { if (r.status === 401) throw new Error('口令无效'); return r.json().then(function (j) { if (!j || j.code !== 200) throw new Error((j && j.msg) || '请求失败'); return j; }); })
      .catch(function (e) { if (e instanceof TypeError) lastError = '网络不通，检查服务是否在线'; throw e; })
      .finally(function () { inflight--; var b = $('#refreshBtn'); if (b) b.classList.toggle('spin', inflight > 0); });
  }
  function loadState(soft) {
    return api('state', {}).then(function (j) {
      data = j; fetchedAt = Date.now(); lastError = '';
      if (soft && route() === 'overview' && !sheetOpen && $('#statReq')) patchOverview(); else render();
      return j;
    })
      .catch(function (e) {
        if (e.message === '口令无效') { token = ''; localStorage.removeItem(TOKEN_KEY); data = null; render(); }
        else { lastError = e.message || '加载失败'; render(); }
      });
  }
  function loadSettings() {
    if (settingsLoading) return Promise.resolve(settings);
    settingsLoading = true;
    return api('settings', {}).then(function (j) { settings = j.settings; return j; })
      .finally(function () { settingsLoading = false; });
  }

  /* ---------------------------------------------------------- 路由 */
  var ROUTES = { '/admin': 'overview', '/admin/settings': 'settings' };
  function route() {
    var p = location.pathname.replace(/\/+$/, '') || '/admin';
    if (p === '/admin/account' || p === '/admin/logs') { history.replaceState({}, '', '/admin'); p = '/admin'; }
    return ROUTES[p] || 'overview';
  }
  function go(path) { if (path === location.pathname) return; history.pushState({}, '', path); closeSheet(true); render(); }

  /* ---------------------------------------------------------- 弹层 */
  function ensureRoot() { var r = $('#sheet-root'); if (!r) { r = document.createElement('div'); r.id = 'sheet-root'; document.body.appendChild(r); } return r; }
  function closeSheet(immediate, fromHistory) {
    var root = $('#sheet-root'); if (!root || !root.firstChild) return;
    var ov = root.firstChild; ov.dataset.open = '0'; sheetOpen = false;
    document.body.classList.remove('sheet-open');
    var rm = function () { root.innerHTML = ''; };
    if (immediate) rm(); else setTimeout(rm, 260);
    if (lastFocus) { try { lastFocus.focus(); } catch (e) {} lastFocus = null; }
    if (!fromHistory && history.state && history.state.sheet) history.back();
  }
  function openSheet(opts) {
    lastFocus = document.activeElement;
    var root = ensureRoot();
    root.innerHTML = '<div class="sheet-overlay" data-open="0" role="dialog" aria-modal="true" aria-label="' + esc(opts.title) + '">' +
      '<div class="sheet"><div class="sheet-grab"></div><h2>' + esc(opts.title) + '</h2>' +
      (opts.desc ? '<p>' + esc(opts.desc) + '</p>' : '') + (opts.fields || '') +
      '<div class="err" id="sheetErr"></div><div class="sheet-actions">' +
      '<button class="btn btn--ghost" data-sheet="cancel">' + esc(opts.cancel || '取消') + '</button>' +
      '<button class="btn ' + (opts.danger ? 'btn--danger' : 'btn--primary') + '" data-sheet="ok">' + esc(opts.confirm || '确定') + '</button>' +
      '</div></div></div>';
    var ov = root.firstChild; sheetOpen = true;
    document.body.classList.add('sheet-open');
    if (!(history.state && history.state.sheet)) history.pushState({ sheet: true }, '');
    requestAnimationFrame(function () { ov.dataset.open = '1'; });
    var fi = $('input', ov); (fi || $('[data-sheet="ok"]', ov)).focus();
    return new Promise(function (resolve) {
      function finish(ok) { closeSheet(); resolve(ok); }
      ov.addEventListener('click', function (e) {
        if (e.target === ov) return finish(false);
        var t = e.target.closest('[data-sheet]'); if (!t) return;
        if (t.dataset.sheet === 'cancel') return finish(false);
        if (opts.onOk) {
          var res = opts.onOk(ov);
          if (res === false) return;
          if (res && typeof res.then === 'function') {
            t.disabled = true; t.textContent = '处理中…';
            res.then(function () { finish(true); }, function (err) { t.disabled = false; t.textContent = opts.confirm || '确定'; $('#sheetErr', ov).textContent = err.message || '失败'; });
            return;
          }
        }
        finish(true);
      });
      ov.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
          e.preventDefault(); var okBtn = $('[data-sheet="ok"]', ov); if (okBtn) okBtn.click(); return;
        }
        if (e.key === 'Escape') { e.preventDefault(); finish(false); }
        if (e.key === 'Tab') {
          var f = $$('button, input, select, [href]', ov).filter(function (el) { return !el.disabled; }); if (!f.length) return;
          var first = f[0], last = f[f.length - 1];
          if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
          else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
      });
    });
  }
  function confirmSheet(o) { return openSheet(o); }

  function userSelect(id) {
    var users = (data && data.users) || [];
    if (users.length < 2) return '<input type="hidden" id="' + id + '" value="' + (users[0] ? users[0].id : '') + '">';
    return '<label class="sr-only" for="' + id + '">归属账号</label><select id="' + id + '" aria-label="归属账号">' +
      users.map(function (u) { return '<option value="' + u.id + '">' + esc(u.display_name || ('账号 ' + u.id)) + '</option>'; }).join('') +
      '</select>';
  }

  function bindSheet(secret, deviceName) {
    return openSheet({
      title: '添加支付宝 UID', desc: '绑定到「' + (deviceName || '当前设备') + '」，只影响这台设备的授权。',
      fields: '<div class="fields">' + userSelect('sheetUser') +
              '<input id="sheetUid" inputmode="numeric" autocomplete="off" aria-label="支付宝 UID" placeholder="16 位支付宝 UID">' +
              '<input id="sheetLabel" autocomplete="off" aria-label="设备备注" placeholder="设备备注（可选，如 主力机）"></div>',
      confirm: '添加 UID',
      onOk: function (ov) {
        var uid = extractUid($('#sheetUid', ov).value), label = $('#sheetLabel', ov).value.trim();
        if (!uid) { $('#sheetErr', ov).textContent = '没找到 15–20 位 UID，粘贴 /bind 2088… 也可以'; $('#sheetUid', ov).focus(); return false; }
        var owner = ($('#sheetUser', ov) || {}).value; var body = { uid: uid, label: label };
        if (owner) body.user_id = Number(owner);
        if (secret) body.secret = secret;
        return api('bind', body).then(function (j) { if (j.secret) lastIssued = j.secret; return loadState(); });
      }
    });
  }
  function secretSheet() {
    return openSheet({
      title: '新增 Secret', desc: '给另一台设备用。生成后只显示一次，记得马上复制到模块里。',
      fields: '<div class="fields">' + userSelect('secretUser') +
              '<input id="secretNote" maxlength="12" autocomplete="off" aria-label="设备名称" placeholder="设备名称（可选，如 主力机）"></div>',
      confirm: '生成 Secret',
      onOk: function (ov) {
        var owner = Number($('#secretUser', ov).value) || 0;
        var body = { note: ($('#secretNote', ov).value || '').trim() };
        if (owner) body.user_id = owner;
        return api('secret', body).then(function (j) { lastIssued = j.secret; return loadState(); });
      }
    });
  }

  /* ---------------------------------------------------------- 顶栏 */
  function renderAppbar(r) {
    var ab = $('#appbar');
    if (r === 'settings') {
      ab.innerHTML = '<div class="eyebrow">SEN AUTH</div>' +
        '<div class="ab-row"><h1>设置</h1><div class="head-actions">' +
        '<a class="nav-btn" href="/admin" data-link aria-label="返回概览">' + icon('home') + '</a></div></div>';
    } else {
      var binds = ((data && data.users[0] && data.users[0].bindings) || []).length;
      ab.innerHTML = '<div class="eyebrow">SEN AUTH</div><div class="ab-row"><h1>概览</h1>' +
        '<div class="head-actions"><a class="nav-btn" href="/admin/settings" data-link aria-label="设置">' + icon('gear') + '</a></div></div>';
    }
    ab.hidden = false;
  }

  function skeletonView() {
    return '<div class="skeleton" aria-hidden="true">' +
      '<div class="sk sk-eyebrow"></div><div class="sk sk-title"></div>' +
      '<div class="sk sk-card"></div>' +
      '<div class="sk-stats"><div class="sk sk-stat"></div><div class="sk sk-stat"></div><div class="sk sk-stat"></div></div>' +
      '<div class="sk sk-list"></div></div>';
  }

  function banner() { return lastError ? '<div class="banner">' + icon('alert') + '<span>' + esc(lastError) + '</span><button data-act="retry">重试</button></div>' : ''; }
  function freshText() { if (!fetchedAt) return '加载中…'; var s = Math.max(0, Math.round((Date.now() - fetchedAt) / 1000)); return s < 2 ? '刚刚更新' : '更新于 ' + s + ' 秒前'; }
  function lastAuth() { var rows = ((data && data.log) || []).filter(function (x) { return x.path.indexOf('/auth/') >= 0; }); return rows[0] || null; }

  /* ---------------------------------------------------------- 概览 */
  function logTime(ts) {
    var d = new Date(ts * 1000), now = new Date();
    var same = d.toDateString() === now.toDateString();
    return same ? fmtClock(ts) : pad(d.getMonth() + 1) + '-' + pad(d.getDate());
  }
  function noteLabel(note) {
    var n = String(note || '');
    if (!n) return '';
    var map = {
      'login ok': '登录成功', 'me ok': '校验通过', 'issued key': '下发密钥',
      'key disabled (force plain)': '明文模式',
      'secret_invalid': 'Secret 无效', 'secret_revoked': 'Secret 已吊销',
      'user_banned': '账号封禁', 'token invalid': 'Token 失效', 'no token': '缺少 Token',
      'undecryptable envelope': '信封无法解密', 'bad_request': '请求格式错误'
    };
    if (map[n]) return map[n];
    if (n.indexOf('uid not bound') === 0) return 'UID 未绑定';
    return n;
  }
  function logBad(r) { return r.status >= 400 || (r.code || 0) >= 400; }
  function logCode(r) { return r.status >= 400 ? r.status : (r.code || r.status); }
  function logRowsHTML(logs) {
    var list = logs.filter(function (r) { return logFilter === 'fail' ? logBad(r) : true; });
    var rows = list.slice(0, logExpanded ? 30 : 6);
    return rows.map(function (r) {
      var p = String(r.path || '').replace('/api/v1/client', '') || '/';
      var ok = !logBad(r);
      var why = ok ? '' : noteLabel(r.note);
      var dev = r.device || (ok ? '未知设备' : '未识别设备');
      return '<div class="log-row"><span class="dot' + (ok ? ' ok' : ' bad') + '"></span>' +
        '<div class="log-main"><div class="log-l1"><span class="log-dev">' + esc(dev) + '</span>' +
        '<span class="log-state ' + (ok ? 'ok' : 'bad') + '">' + (ok ? '成功' : '失败') + '</span></div>' +
        '<div class="log-l2 mono">' + logTime(r.ts) + ' · ' + esc(p) +
        (ok ? '' : ' · <span class="log-code">' + logCode(r) + '</span>' + (why ? ' ' + esc(why) : '')) +
        ' · ' + (r.ms || 0) + 'ms</div></div></div>';
    }).join('') || (logFilter === 'fail' ? '<p class="hint">最近没有失败请求。</p>' : '<p class="hint">还没有请求。</p>');
  }

  function viewOverview() {
    var svc = data.service;
    var last = lastAuth();
    lastAuthTs = last ? last.ts : 0;
    var users = data.users || [];
    var user = users[0];
    var allSecrets = (user && user.secrets ? user.secrets : []).filter(function (x) { return x.status === 0; })
      .sort(function (a, b) { return a.created_at - b.created_at; });
    var allBinds = (user && user.bindings) || [];
    var anyBinding = allBinds.length > 0;

    // 还没有 Secret：第一步
    if (!user || !allSecrets.length) {
      return banner() + '<div class="grid"><section class="tile tile--wide">' +
        '<div class="tile-head"><h2>当前账号</h2><span class="status" data-off>未绑定</span></div>' +
        '<div class="empty-icon">' + icon('key') + '</div>' +
        '<h2 style="margin-top:2px">还没有 Secret</h2>' +
        '<p class="who-sub">生成一个 Secret 填进模块；再回来添加这台设备的支付宝 UID。</p>' +
        '<button class="cta" style="margin-top:20px" data-act="secret">生成 Secret</button>' +
        '</section></div>';
    }

    var cards = allSecrets.map(function (sec) {
      var binds = allBinds.filter(function (b) { return (b.secret || '') === sec.secret; });
      var pill = binds.length ? '已授权' : '待绑定';
      var off = binds.length ? '' : ' data-off';
      var name = sec.note || ('设备 ' + String(sec.secret).slice(-4));
      var uidRows = binds.map(function (b) {
        var show = !!revealedUids[b.alipay_uid];
        return '<div class="uid"><div class="uid-main">' +
          '<button class="uid-label" data-act="label" data-uid="' + esc(b.alipay_uid) + '" data-label="' + esc(b.label && b.label !== b.alipay_uid ? b.label : '') + '" aria-label="修改备注：' + esc(b.label && b.label !== b.alipay_uid ? b.label : '支付宝') + '">' +
          esc(b.label && b.label !== b.alipay_uid ? b.label : '支付宝') + '</button>' +
          '<button class="uid-val mono" data-act="reveal-uid" data-uid="' + esc(b.alipay_uid) + '" aria-pressed="' + show + '" title="点击' + (show ? '隐藏' : '显示') + '完整 UID">' +
          esc(show ? b.alipay_uid : maskUid(b.alipay_uid)) + '</button></div>' +
          '<button class="uid-del" data-act="unbind" data-uid="' + esc(b.alipay_uid) + '" aria-label="移除这台设备">' + icon('trash') + '</button></div>';
      }).join('') || '<p class="hint">还没有绑定 UID。</p>';

      return '<section class="tile tile--wide">' +
        '<div class="tile-head">' +
        '<button class="dev-name-btn" data-act="rename-secret" data-secret="' + esc(sec.secret) + '" data-name="' + esc(name) + '" aria-label="修改设备名称">' +
        '<span class="dev-name">' + esc(name) + '</span>' + icon('edit') + '</button>' +
        '<span class="status"' + off + '>' + pill + '</span></div>' +
        '<div class="secret-line"><button class="secret-copy" data-act="copy" data-value="' + esc(sec.secret) + '" aria-label="复制 Secret" title="点击复制">' +
        icon('copy') + '<span class="secret-val">' + esc(mask(sec.secret)) + '</span></button>' +
        '<button class="secret-del" data-act="revoke" data-secret="' + esc(sec.secret) + '" data-label="' + esc(name) + '" data-count="' + binds.length + '" aria-label="删除这台设备">' + icon('trash') + '</button></div>' +
        '<span class="meta">' + (sec.last_used_at ? '最近使用 ' + ago(sec.last_used_at) : '创建 ' + fmtIso(sec.created_at)) + '</span>' +
        '<div style="margin-top:10px">' + uidRows + '</div>' +
        '<button class="row-add" data-act="bind" data-secret="' + esc(sec.secret) + '" data-name="' + esc(name) + '">＋ 添加 UID</button>' +
        '</section>';
    }).join('');

    var stats = anyBinding ? '<div class="stats-row">' +
      '<section class="tile tile--stat"><b id="statReq">' + svc.requests + '</b><span>24h 校验</span></section>' +
      '<section class="tile tile--stat"><b id="statFail">' + svc.failed + '</b><span>24h 失败</span></section>' +
      '<section class="tile tile--stat"><b id="statP50">' + (svc.p50 || 0) + '<small>ms</small></b><span>中位延迟</span></section>' +
      '</div>' : '';

    var logs = data.log || [];
    var failN = logs.filter(logBad).length;
    var stale = (function () {
      if (!logs.length) return '';
      var gap = Math.floor(Date.now() / 1000) - logs[0].ts;
      return gap > 600 ? '<p class="log-stale">客户端 ' + Math.floor(gap / 60) + ' 分钟没有请求 · 检查模块地址与 Secret</p>' : '';
    })();
    var logTile = '<section class="log-section"><div class="log-head"><h3>最近请求</h3>' +
      '<div class="chips">' +
      '<button class="chip' + (logFilter === 'all' ? ' on' : '') + '" data-act="log-filter" data-filter="all" aria-pressed="' + (logFilter === 'all') + '">全部 <b id="logCountAll">' + logs.length + '</b></button>' +
      '<button class="chip' + (logFilter === 'fail' ? ' on' : '') + '" data-act="log-filter" data-filter="fail" aria-pressed="' + (logFilter === 'fail') + '" title="最近 30 条中的失败" aria-label="最近 30 条中的失败">失败 <b id="logCountFail">' + failN + '</b></button>' +
      '</div></div>' +
      stale + '<div id="logList">' + logRowsHTML(logs) + '</div>' +
      (logs.length > 6 ? '<button class="link" data-act="toggle-log">' + (logExpanded ? '收起' : '显示全部') + '</button>' : '') +
      '</section>';

    var reveal = lastIssued ? '<div class="reveal" style="margin-top:12px"><div class="reveal-head"><b>新 Secret（只显示一次）</b>' +
      '<button class="icon-btn" data-act="dismiss-secret" aria-label="关闭">' + icon('x') + '</button></div>' +
      '<code>' + esc(lastIssued) + '</code><button class="btn btn--action" data-act="copy" data-value="' + esc(lastIssued) + '">复制</button></div>' : '';

    var dock = '<div class="actionbar single"><button class="cta" data-act="secret">＋ 新增 Secret</button></div>';

    return banner() + '<div class="grid">' + cards + stats + logTile + '</div>' + reveal + dock;
  }

  function patchOverview() {
    var svc = data.service, last = lastAuth();
    lastAuthTs = last ? last.ts : 0;
    var set = function (id, v) { var el = $('#' + id); if (el) el.innerHTML = v; };
    set('statReq', svc.requests);
    set('statFail', svc.failed);
    set('statP50', (svc.p50 || 0) + '<small>ms</small>');
    var logs = data.log || [];
    var list = $('#logList'); if (list) list.innerHTML = logRowsHTML(logs);
    var ca = $('#logCountAll'); if (ca) ca.textContent = logs.length;
    var cf = $('#logCountFail'); if (cf) cf.textContent = logs.filter(logBad).length;
  }

  /* ---------------------------------------------------------- 设置 */
  function viewSettings() {
    if (!settings) return skeletonView();
    var svc = data.service, st = settings;
    var pub = svc.public_url || location.origin;
    var shown = String(pub).replace(/^https?:\/\//, '');
    return banner() +
      '<div class="grid">' +
      '<section class="tile tile--wide"><div class="tile-head"><h2>口令</h2></div>' +
        '<button class="row" data-act="password"><span class="m">修改后台口令<span class="s">至少 ' + minLen + ' 位 · 修改后其他设备需重新登录</span></span>' + icon('chev', 'chev') + '</button>' +
        '<button class="row" data-act="logout"><span class="m">退出登录<span class="s">撤销当前浏览器会话</span></span>' + icon('chev', 'chev') + '</button>' +
      '</section>' +
      '<section class="tile tile--wide"><div class="tile-head"><h2>运行</h2><span class="status">运行中</span></div>' +
        '<div class="row"><span class="m">记录请求日志<span class="s">保留 30 天 · 用于复核与排查</span></span>' +
          '<button class="switch" role="switch" aria-checked="' + (!!st.log_requests) + '" aria-label="记录请求日志"></button></div>' +
        '<button class="row" data-act="export"><span class="m">导出请求日志<span class="s">CSV · 最近 5000 条</span></span>' + icon('download', 'chev') + '</button>' +
        '<button class="row" data-act="cleanup"><span class="m">清理旧日志<span class="s">删除 30 天前的记录</span></span>' + icon('chev', 'chev') + '</button>' +
        '<button class="row danger" data-act="restart"><span class="m">重启授权服务<span class="s">客户端会自动重连</span></span></button>' +
      '</section>' +
      '<section class="tile tile--wide"><div class="tile-head"><h2>关于</h2></div>' +
        '<div class="row"><span class="m">版本</span><span class="v mono">v' + esc(svc.version) + '</span></div>' +
        '<button class="row" data-act="copy" data-value="' + esc(pub) + '"><span class="m">对外地址</span><span class="v mono">' + esc(shown) + '</span>' + icon('copy', 'chev') + '</button>' +
        '<div class="row"><span class="m">运行时长</span><span class="v">' + uptime(svc.uptime_s) + '</span></div>' +
      '</section></div>';
  }

  function viewGate() {
    if (initialized === null) return skeletonView();
    if (initialized === false) {
      return '<div class="gate-wrap"><section class="gate"><div class="brand">森 · 授权后台</div>' +
        '<h2>设置后台口令</h2><p>第一次使用，先设一个只有你知道的口令（至少 ' + minLen + ' 位）。浏览器不会替你记住它。</p>' +
        '<form id="setupForm">' +
        '<div class="pw-wrap"><input id="pw1" type="password" autocomplete="new-password" aria-label="设置口令" placeholder="设置口令" minlength="' + minLen + '" required>' +
        '<button type="button" class="pw-toggle" data-pw aria-label="显示口令">' + icon('eye') + '</button></div>' +
        '<div class="pw-wrap" style="margin-top:10px"><input id="pw2" type="password" autocomplete="new-password" aria-label="再输入一次" placeholder="再输入一次" minlength="' + minLen + '" required>' +
        '<button type="button" class="pw-toggle" data-pw aria-label="显示口令">' + icon('eye') + '</button></div>' +
        '<div class="field-error" id="gateErr"></div>' +
        '<button class="btn btn--primary" type="submit">保存并进入</button></form>' +
        '<p class="hint">忘了口令：在服务器执行 <code>python3 sen_admin.py reset-auth</code>，回到这里重设。</p></section></div>';
    }
    return '<div class="gate-wrap"><section class="gate"><div class="brand">森 · 授权后台</div>' +
      '<h2>输入口令</h2><p>用初始化时设置的口令登录，会话记住 30 天。</p>' +
      '<form id="gateForm"><div class="pw-wrap"><input id="adminPw" type="password" autocomplete="current-password" aria-label="后台口令" placeholder="口令" required>' +
      '<button type="button" class="pw-toggle" data-pw aria-label="显示口令">' + icon('eye') + '</button></div>' +
      '<div class="field-error" id="gateErr"></div>' +
      '<button class="btn btn--primary" type="submit">进入后台</button></form>' +
      '<p class="hint">连续输错 5 次会锁 60 秒。忘了口令：服务器上 <code>sen_admin.py reset-auth</code> 重设。</p></section></div>';
  }

  /* ---------------------------------------------------------- 渲染 */
  function render() {
    var r = route(), ab = $('#appbar'), view = $('#view');
    if (!token) { document.body.dataset.gate = '1'; ab.hidden = true; view.innerHTML = viewGate(); var fi = $('#adminPw') || $('#pw1'); if (fi) fi.focus(); return; }
    if (!data) {
      ab.hidden = true;
      view.innerHTML = lastError ? banner() + '<div class="empty">连不上服务</div>' : skeletonView();
      return;
    }
    delete document.body.dataset.gate;
    lastRoute = r;
    renderAppbar(r);
    if (r === 'settings' && !settings && !settingsLoading) loadSettings().then(render, function () {});
    view.innerHTML = r === 'settings' ? viewSettings() : viewOverview();
    view.setAttribute('aria-busy', inflight > 0 ? 'true' : 'false');
    startTimers(r);
  }

  function startTimers(r) {
    clearInterval(ticker); ticker = null;
    if (r === 'overview') {
      (function tick() {
        var el = $('#countdown');
        if (el) {
          if (!lastAuthTs) el.textContent = '复核 —';
          else { var left = Math.max(0, 300 - Math.floor(Date.now() / 1000 - lastAuthTs));
            el.textContent = left ? '复核 ' + Math.floor(left / 60) + ' 分 ' + pad(left % 60) + ' 秒' : '复核已到期';
            el.dataset.expired = left ? '0' : '1'; }
        }
      })();
      ticker = setInterval(function () {
        var el = $('#countdown');
        if (!el) return;
        if (!lastAuthTs) el.textContent = '复核 —';
        else { var left = Math.max(0, 300 - Math.floor(Date.now() / 1000 - lastAuthTs));
          el.textContent = left ? '复核 ' + Math.floor(left / 60) + ' 分 ' + pad(left % 60) + ' 秒' : '复核已到期';
          el.dataset.expired = left ? '0' : '1'; }
      }, 1000);
    }
    clearInterval(autoTimer);
    autoTimer = setInterval(function () { if (token && !document.hidden && !sheetOpen && route() === 'overview') loadState(true); }, 15000);
  }

  /* ---------------------------------------------------------- 动作 */
  document.addEventListener('click', function (e) {
    var link = e.target.closest('[data-link]');
    if (link) { e.preventDefault(); go(link.getAttribute('href')); return; }
    var pwBtn = e.target.closest('[data-pw]');
    if (pwBtn) {
      var inp = pwBtn.parentNode.querySelector('input');
      var show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      pwBtn.innerHTML = icon(show ? 'eyeOff' : 'eye');
      pwBtn.setAttribute('aria-label', show ? '隐藏口令' : '显示口令');
      return;
    }
    var swRow = e.target.closest('.switch');
    if (swRow && settings) {
      var next = !settings.log_requests;
      swRow.setAttribute('aria-checked', String(next));
      api('settings', { log_requests: next }).then(function () { settings.log_requests = next; toast(next ? '已开启请求日志' : '已关闭请求日志', 'ok'); })
        .catch(function (err) { swRow.setAttribute('aria-checked', String(!next)); toast(err.message, 'err'); });
      return;
    }
    var el = e.target.closest('[data-act]'); if (!el) return;
    var act = el.dataset.act;

    if (act === 'refresh') { loadState().then(function () { toast('已刷新', 'ok'); }); return; }
    if (act === 'retry') { loadState(); return; }
    if (act === 'copy') {
      copy(el.dataset.value || '');
      if (el.classList.contains('icon-btn')) { var old = el.innerHTML; el.innerHTML = icon('check'); setTimeout(function () { el.innerHTML = old; }, 1200); }
      return;
    }
    if (act === 'reveal-uid') { revealedUids[el.dataset.uid] = !revealedUids[el.dataset.uid]; render(); return; }
    if (act === 'toggle-log') { logExpanded = !logExpanded; render(); return; }
    if (act === 'log-filter') {
      logFilter = el.dataset.filter || 'all';
      var list = $('#logList'); if (list) list.innerHTML = logRowsHTML(data.log || []);
      $$('[data-act=log-filter]').forEach(function (b) {
        var on = b.dataset.filter === logFilter;
        b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on));
      });
      return;
    }
    if (act === 'dismiss-secret') { lastIssued = ''; render(); return; }
    if (act === 'bind') { bindSheet(el.dataset.secret || '', el.dataset.name || '').then(function (ok) { if (ok) render(); }); return; }
    if (act === 'secret') { secretSheet().then(function (ok) { if (ok) render(); }); return; }
    if (act === 'label') {
      var luid = el.dataset.uid, cur = el.dataset.label || '';
      openSheet({ title: '设备备注', desc: maskUid(luid) + ' · 只影响后台显示，不影响授权。',
        fields: '<div class="fields"><input id="labelInput" maxlength="12" autocomplete="off" aria-label="设备备注" placeholder="如 主力机 / 小号" value="' + esc(cur) + '"></div>',
        confirm: '保存',
        onOk: function (ov) {
          var name = $('#labelInput', ov).value.trim();
          if (!name) { $('#sheetErr', ov).textContent = '备注不能为空'; return false; }
          return api('bind', { uid: luid, label: name }).then(function () { toast('备注已更新', 'ok'); return loadState(); });
        } });
      return;
    }
    if (act === 'rename-secret') {
      var rsec = el.dataset.secret, rname = el.dataset.name || '';
      openSheet({ title: '设备名称', desc: '只影响后台显示和日志里的设备标识。',
        fields: '<div class="fields"><input id="devName" maxlength="12" autocomplete="off" aria-label="设备名称" placeholder="如 主力机" value="' + esc(rname) + '"></div>',
        confirm: '保存',
        onOk: function (ov) {
          var name = $('#devName', ov).value.trim();
          if (!name) { $('#sheetErr', ov).textContent = '名称不能为空'; return false; }
          return api('secret-note', { secret: rsec, note: name }).then(function () { toast('设备名称已更新', 'ok'); return loadState(); });
        } });
      return;
    }
    if (act === 'revoke') {
      var sec = el.dataset.secret, lab = el.dataset.label || '';
      var cnt = Number(el.dataset.count || 0);
      confirmSheet({ title: '删除「' + (lab || '这台设备') + '」？',
        desc: '会同时删除该 Secret 下已绑定的 ' + cnt + ' 个 UID，删除后无法恢复；其他 Secret 不受影响。',
        confirm: '删除 Secret', danger: true,
        onOk: function () { return api('revoke', { secret: sec }).then(function () { toast('Secret 已删除', 'ok'); return loadState(); }); } });
      return;
    }
    if (act === 'unbind') {
      var uid = el.dataset.uid;
      confirmSheet({ title: '解绑 ' + maskUid(uid) + '？', desc: '移除后这个支付宝将无法通过当前 Secret 授权；Secret 和其他 UID 不受影响。', confirm: '解绑', danger: true,
        onOk: function () { return api('unbind', { uid: uid }).then(function () { toast('已解绑', 'ok'); return loadState(); }); } });
      return;
    }
    if (act === 'rename') {
      var current = el.dataset.name || '', userId = el.dataset.uid;
      openSheet({ title: '账号名称', desc: '只影响显示，不参与授权判定。',
        fields: '<div class="fields"><input id="nameInput" maxlength="16" autocomplete="off" aria-label="账号名称" placeholder="给自己起个名字" value="' + esc(current) + '"></div>',
        confirm: '保存',
        onOk: function (ov) { var name = $('#nameInput', ov).value.trim(); if (!name) { $('#sheetErr', ov).textContent = '名称不能为空'; return false; } return api('account', { name: name, user_id: Number(userId) }).then(function () { toast('已更新名称', 'ok'); return loadState(); }); } });
      return;
    }
    if (act === 'password') {
      openSheet({ title: '修改后台口令', desc: '改完其他设备上的会话会失效。',
        fields: '<div class="fields">' +
                '<div class="pw-wrap"><input id="pwCur" type="password" autocomplete="current-password" aria-label="当前口令" placeholder="当前口令">' + pwToggle() + '</div>' +
                '<div class="pw-wrap"><input id="pwNew" type="password" autocomplete="new-password" aria-label="新口令" placeholder="新口令（至少 ' + minLen + ' 位）">' + pwToggle() + '</div>' +
                '<div class="pw-wrap"><input id="pwNew2" type="password" autocomplete="new-password" aria-label="再输一次新口令" placeholder="再输一次新口令">' + pwToggle() + '</div></div>',
        confirm: '保存新口令',
        onOk: function (ov) {
          var cur = $('#pwCur', ov).value, nw = $('#pwNew', ov).value, nw2 = $('#pwNew2', ov).value;
          if (nw.length < minLen) { $('#sheetErr', ov).textContent = '新口令至少 ' + minLen + ' 位'; return false; }
          if (nw !== nw2) { $('#sheetErr', ov).textContent = '两次输入不一致'; return false; }
          return api('password', { current: cur, new: nw }).then(function () { toast('口令已更新', 'ok'); });
        } });
      return;
    }
    if (act === 'logout') {
      confirmSheet({ title: '退出后台？', desc: '只撤销当前浏览器的会话，服务端口令不变。', confirm: '退出' })
        .then(function (ok) { if (!ok) return; api('logout', {}).catch(function () {}); token = ''; localStorage.removeItem(TOKEN_KEY); data = null; settings = null; lastIssued = ''; render(); });
      return;
    }
    if (act === 'export') {
      fetch('/admin/api/export', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token }, body: '{}' })
        .then(function (r) { if (r.status === 401) throw new Error('口令无效'); return r.blob(); })
        .then(function (b) {
          var a = document.createElement('a');
          a.href = URL.createObjectURL(b);
          a.download = 'sen-log-' + new Date().toISOString().slice(0, 10) + '.csv';
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
          toast('已导出 CSV', 'ok');
        }).catch(function (e) { toast(e.message || '导出失败', 'err'); });
      return;
    }
    if (act === 'cleanup') {
      confirmSheet({ title: '清理 30 天前的日志？', desc: '只删请求记录，不影响账号、Secret 与会话。', confirm: '清理', danger: true,
        onOk: function () { return api('cleanup', { keep_days: 30 }).then(function (j) { toast('已清理 ' + (j.deleted || 0) + ' 条', 'ok'); return loadState(true); }); } });
      return;
    }
    if (act === 'restart') {
      confirmSheet({ title: '重启授权服务？', desc: '客户端会短暂断开，随后自动重连；token 不会失效。', confirm: '重启', danger: true,
        onOk: function () { return api('restart', {}).then(function () { toast('服务正在重启，10 秒后刷新', 'ok'); setTimeout(function () { location.reload(); }, 10000); }); } });
      return;
    }
  });

  function enterApp(session) {
    token = session; localStorage.setItem(TOKEN_KEY, session);
    data = null; settings = null;
    loadState().then(function () { return loadSettings().catch(function () {}); }).catch(function (e) { toast(e.message || '加载失败', 'err'); });
  }
  document.addEventListener('submit', function (e) {
    if (e.target.id === 'gateForm') {
      e.preventDefault(); var pw = $('#adminPw').value, err = $('#gateErr'); err.textContent = '';
      api('login', { password: pw }).then(function (j) { if (!j.token) throw new Error('没有拿到会话'); initialized = true; enterApp(j.token); toast('已登录', 'ok'); }).catch(function (e2) { err.textContent = e2.message; });
    }
    if (e.target.id === 'setupForm') {
      e.preventDefault(); var p1 = $('#pw1').value, p2 = $('#pw2').value, err = $('#gateErr'); err.textContent = '';
      if (p1.length < minLen) { err.textContent = '口令至少 ' + minLen + ' 位'; return; }
      if (p1 !== p2) { err.textContent = '两次输入不一致'; return; }
      api('setup', { password: p1 }).then(function (j) { if (!j.token) throw new Error('初始化失败'); initialized = true; enterApp(j.token); toast('后台已初始化', 'ok'); }).catch(function (e2) { err.textContent = e2.message; });
    }
  });
  var scrollTick = false;
  window.addEventListener('scroll', function () {
    if (scrollTick) return;
    scrollTick = true;
    requestAnimationFrame(function () {
      scrollTick = false;
      var y = window.scrollY, on = document.body.dataset.scrolled === '1';
      if (!on && y > 32) document.body.dataset.scrolled = '1';
      else if (on && y < 16) document.body.dataset.scrolled = '0';
    });
  }, { passive: true });

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden && token && !sheetOpen && data && route() === 'overview') loadState(true);
  });

  window.addEventListener('popstate', function () {
    if (sheetOpen) { closeSheet(true, true); return; }
    if (route() === lastRoute) return;
    render();
  });

  /* ---------------------------------------------------------- 启动 */
  function authInfo() {
    return fetch('/admin/api/authinfo', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
      .then(function (r) { return r.json(); })
      .then(function (j) { initialized = !!j.initialized; minLen = j.min_len || 6; })
      .catch(function () { initialized = true; });
  }
  if (!token) { render(); authInfo().then(render); }
  else {
    loadState().then(function () { return loadSettings().catch(function () {}); }).catch(function () {});
    authInfo().then(render);
  }
  window.__sen = { route: route, get data() { return data; }, reload: loadState };
})();

// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 6.2.0 - Live Motion Intelligence (LMI): the "Live" tab.
   Every number, toast, feed row and map marker comes from a real event on /api/lmi/stream (server-sent events). Nothing is simulated.
   Animations run only when a real value changes. All text is inserted with textContent. Settings are saved in this browser only. */
(function () {
  'use strict';
  var panel = document.getElementById('lmiPanel');
  if (!panel) return;
  var KEY = 'wg-lmi', READ_KEY = 'wg-lmi-read', NS = 'http://www.w3.org/2000/svg';
  var DEF = { anim: true, live: true, mapAnim: true, chartAnim: true, sound: false, toastSec: 8, browser: false, sev: { critical: true, high: true, medium: true, low: true } };
  var SEVS = ['critical', 'high', 'medium', 'low', 'info'], COLORS = { critical: '#ff5d8f', high: '#ff9a4a', medium: '#ffc15a', low: '#22e1ff', info: '#94a3c4' };
  var CATS = {}, prefs = loadPrefs(), read = loadRead();
  var S = { events: [], byId: {}, m: null, sites: [], scan: {}, markers: [], series: {}, sources: {}, seq: 0, es: null, connected: false,
            paused: false, pending: [], view: 'overview', range: '1h', feedSev: '', feedQ: '', nf: 'all', nfQ: '', nfSev: '', nfRange: '', open: {}, prevM: {}, mapSeen: {}, prevSite: {}, prevScan: false };

  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function sv(tag, attrs, parent) { var n = document.createElementNS(NS, tag); for (var k in attrs) n.setAttribute(k, attrs[k]); if (parent) parent.appendChild(n); return n; }

  /* ---------- icons (inline SVG, 24x24 stroke set; no external files) ---------- */
  var ICONS = {
    critical: 'M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9zM12 8v5M12 16.5v.01',
    high: 'M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17v.01',
    medium: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 8v4M12 16v.01',
    low: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8v.01',
    info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM8.5 12.5l2.5 2.5 4.5-5',
    globe: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20',
    shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 15.5v.01',
    gauge: 'M12 14l4-4M3.3 17a10 10 0 1 1 17.4 0',
    scan: 'M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 12h10',
    ban: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM4.9 4.9l14.2 14.2',
    server: 'M4 3h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM4 13h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1zM7 7.5v.01M7 17.5v.01'
  };
  function icon(name, parent, cls) {
    var n = sv('svg', { viewBox: '0 0 24 24', 'class': 'lmi-ic' + (cls ? ' ' + cls : ''), 'aria-hidden': 'true', focusable: 'false' }, parent);
    sv('path', { d: ICONS[name] || ICONS.info }, n); return n;
  }
  function num(n) { return (n || 0).toLocaleString(); }
  function loadPrefs() { try { var s = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; var o = JSON.parse(JSON.stringify(DEF)); for (var k in s) { if (k === 'sev') { for (var j in s.sev) o.sev[j] = !!s.sev[j]; } else o[k] = s[k]; } return o; } catch (e) { return JSON.parse(JSON.stringify(DEF)); } }
  function savePrefs() { try { localStorage.setItem(KEY, JSON.stringify(prefs)); } catch (e) { } }
  function loadRead() { try { return JSON.parse(localStorage.getItem(READ_KEY) || '{}') || {}; } catch (e) { return {}; } }
  function saveRead() { try { localStorage.setItem(READ_KEY, JSON.stringify(read)); } catch (e) { } }
  function reduced() { return !!((window.WGPrefs && window.WGPrefs.reduced()) || (window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches)); }
  function animOn() { return prefs.anim && !reduced(); }
  function visible() { return !panel.classList.contains('wg-hidden') && !document.hidden; }
  function localTime(iso) { var d = new Date(iso); return isNaN(d) ? '' : d.toLocaleTimeString([], { hour12: false }); }
  function localDate(iso) { var d = new Date(iso); return isNaN(d) ? '' : d.toLocaleString([], { hour12: false }); }
  function getJson(url) { return fetch(url, { cache: 'no-store' }).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); }); }
  function flash(node, cls) { if (!node || !animOn()) return; node.classList.remove(cls); void node.offsetWidth; node.classList.add(cls); setTimeout(function () { node.classList.remove(cls); }, 1400); }

  /* ---------- rolling number ---------- */
  function Roll(host) { this.host = host; this.text = null; this.val = null; this.sig = ''; this.strips = []; }
  Roll.prototype.set = function (v, fmt) {
    var s = v == null ? '\u2014' : (fmt ? fmt(v) : num(v));
    if (s === this.text) return 0;
    var dir = typeof v === 'number' && typeof this.val === 'number' ? (v > this.val ? 1 : -1) : 0, first = this.text === null;
    this.text = s; this.val = v; this.host.setAttribute('aria-label', s);
    var sig = s.replace(/\d/g, '0');
    var rebuilt = sig !== this.sig;
    if (rebuilt) {
      this.sig = sig; this.host.textContent = ''; this.strips = [];
      this.host.classList.add('lmi-still');
      for (var i = 0; i < s.length; i++) {
        var c = el('span', 'lmi-ch', null, this.host); c.setAttribute('aria-hidden', 'true');
        if (/\d/.test(s[i])) { var w = el('span', 'lmi-dg', null, c), st = el('span', 'lmi-st', null, w); for (var k = 0; k < 10; k++) el('i', null, String(k), st); this.strips.push(st); }
        else { el('span', 'lmi-sym', s[i], c); this.strips.push(null); }
      }
    }
    for (var j = 0; j < s.length; j++) if (this.strips[j]) this.strips[j].style.transform = 'translateY(-' + (+s[j] * 10) + '%)';
    if (rebuilt) { void this.host.offsetWidth; }
    this.host.classList.toggle('lmi-still', !animOn() || first || rebuilt);
    if (rebuilt && animOn() && !first) { void this.host.offsetWidth; this.host.classList.remove('lmi-still'); }
    if (first && animOn()) { void this.host.offsetWidth; this.host.classList.remove('lmi-still'); }
    return dir || 1;
  };

  /* ---------- rolling digits for the Overview cards that already exist ---------- */
  ['wbScore', 'wg31Sites', 'wg31Incidents', 'wg31High', 'wg31Scans', 'wg31Attacks', 'wg31Down'].forEach(function (id) {
    var src = document.getElementById(id); if (!src || src.dataset.lmiRoll) return; src.dataset.lmiRoll = '1';
    var host = el('span', 'lmi-ovnum'); host.setAttribute('aria-hidden', 'true'); src.parentNode.insertBefore(host, src.nextSibling); src.classList.add('lmi-src');
    var r = new Roll(host);
    function sync() { var t = src.textContent.trim(); if (!t) return; r.set(/^\d+$/.test(t) ? Number(t) : t, function () { return t; }); }
    new MutationObserver(sync).observe(src, { childList: true, characterData: true, subtree: true }); sync();
  });

  /* ---------- skeleton ---------- */
  var head = el('div', 'lmi-head', null, null);
  panel.appendChild(head);
  var hl = el('div', null, null, head);
  el('span', 'eyebrow', 'WEBGUARD 6.2 \u00b7 LIVE MOTION INTELLIGENCE', hl);
  el('h2', null, 'Live', hl).id = 'lmiTitle';
  el('p', 'muted', 'Real events only. Numbers move, toasts appear and the feed updates when WebGuard\u2019s own modules report a change.', hl);
  var liveBadge = el('span', 'lmi-live is-off', null, head), liveDot = el('i', null, null, liveBadge), liveTxt = el('span', null, 'Connecting', liveBadge);
  liveBadge.setAttribute('role', 'status');
  var tabsEl = el('div', 'lmi-tabs', null, panel); tabsEl.setAttribute('role', 'tablist');
  var VIEWS = [['overview', 'Overview'], ['notifications', 'Security Notifications'], ['settings', 'Live settings']], tabBtns = {}, views = {};
  VIEWS.forEach(function (v) {
    var b = el('button', 'lmi-tab', v[1], tabsEl); b.type = 'button'; b.setAttribute('role', 'tab'); tabBtns[v[0]] = b;
    b.onclick = function () { showView(v[0]); };
    views[v[0]] = el('div', 'lmi-view', null, panel);
  });
  var toasts = el('div', 'lmi-toasts', null, document.body); toasts.setAttribute('aria-live', 'polite'); toasts.setAttribute('aria-label', 'Security notifications');

  /* ---------- overview: cards ---------- */
  var ov = views.overview, cardsEl = el('div', 'lmi-cards', null, ov), cards = {};
  var CARDS = [
    ['active_threats', 'Active threats', 'threat', 'shield'], ['vuln_critical', 'Critical open', 'crit', 'critical']];
  CARDS.forEach(function (c) {
    var d = el('div', 'lmi-card ' + c[2], null, cardsEl), lab = el('small', null, null, d), body = el('div', 'lmi-cardbody', null, d);
    icon(c[3], lab); el('span', null, c[1], lab);
    var val = el('div', 'lmi-num', null, body); val.setAttribute('role', 'text');
    var ring = null, rc = null;
    if (c[2] === 'score') {
      ring = sv('svg', { viewBox: '0 0 44 44', 'class': 'lmi-ring', 'aria-hidden': 'true' }, body);
      sv('circle', { cx: 22, cy: 22, r: 18, 'class': 'lmi-ring-bg' }, ring); rc = sv('circle', { cx: 22, cy: 22, r: 18, 'class': 'lmi-ring-fg', transform: 'rotate(-90 22 22)', 'stroke-dasharray': '113.1', 'stroke-dashoffset': '113.1' }, ring);
    }
    var sub = el('div', 'lmi-sub', '', d);
    cards[c[0]] = { box: d, roll: new Roll(val), sub: sub, rc: rc };
  });

  /* ---------- overview: map + scan ---------- */
  var row2 = el('div', 'lmi-grid2', null, ov);
  var mapBox = el('section', 'lmi-box', null, row2);
  el('h3', null, 'Global threat activity', mapBox);
  var mapTools = el('div', 'lmi-maptools', null, mapBox);
  var mapFilter = el('select', 'lmi-mapfilter', null, mapTools); mapFilter.setAttribute('aria-label', 'Filter map by severity');
  [['', 'All severities'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['info', 'Informational']].forEach(function (o) { var opt = el('option', null, o[1], mapFilter); opt.value = o[0]; });
  var mapCount = el('span', 'lmi-mapcount', '0 geolocated IPs', mapTools);
  mapFilter.onchange = paintMap;
  var mapSvg = sv('svg', { viewBox: '0 0 2000 1000', 'class': 'lmi-map', role: 'img', 'aria-label': 'World map of geolocated attack-like requests (approximate positions)' }, mapBox);
  sv('rect', { x: 0, y: 0, width: 2000, height: 1000, 'class': 'lmi-map-bg' }, mapSvg);
  if (window.WG_WORLD_PATH) sv('path', { d: window.WG_WORLD_PATH, 'class': 'lmi-land' }, mapSvg);
  var mapG = sv('g', {}, mapSvg), mapInfo = el('div', 'lmi-mapinfo', 'Select a marker for details.', mapBox);
  el('p', 'muted lmi-note', 'Positions are IP geolocation estimates (low confidence). They can point to a CDN, proxy or hosting provider and are not the attacker\u2019s confirmed physical location.', mapBox);
  var scanBox = el('section', 'lmi-box', null, row2);
  el('h3', null, 'Scan progress', scanBox);
  var scanPhase = el('div', 'lmi-scanphase', 'No scan running', scanBox), scanBar = el('div', 'lmi-bar', null, scanBox), scanFill = el('i', null, null, scanBar);
  var scanNum = el('div', 'lmi-scannum', null, scanBox), scanRoll = new Roll(el('span', 'lmi-num lmi-num-sm', null, scanNum)); el('span', null, '%', scanNum);
  var scanMeta = el('p', 'muted', '', scanBox);

  /* ---------- overview: charts ---------- */
  var chartsHead = el('div', 'lmi-charthead', null, ov);
  el('h3', null, 'Live charts', chartsHead);
  var rangeEl = el('div', 'lmi-ranges', null, chartsHead), rbtn = {};
  [['15m', '15 min'], ['1h', '1 hour'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']].forEach(function (r) {
    var b = el('button', 'lmi-chip', r[1], rangeEl); b.type = 'button'; rbtn[r[0]] = b; b.onclick = function () { S.range = r[0]; paintRanges(); drawTimeline(); };
  });
  var chartLive = el('span', 'lmi-chartlive', 'Updates as events arrive', chartsHead);
  var chartsEl = el('div', 'lmi-charts', null, ov), ch = {};
  [['tl', 'Threat activity'], ['vd', 'Open findings by severity'], ['wh', 'Website health (online %)'], ['sc', 'Security score history']].forEach(function (c) {
    var b = el('section', 'lmi-box', null, chartsEl); el('h4', null, c[1], b); ch[c[0]] = el('div', 'lmi-plot', null, b);
  });
  var chartNote = el('p', 'muted lmi-note', '', ov);

  /* ---------- overview: sites ---------- */
  var sitesBox = el('section', 'lmi-box', null, ov); el('h3', null, 'Website monitoring', sitesBox);
  var sitesEl = el('div', 'lmi-sites', null, sitesBox);

  /* ---------- overview: feed ---------- */
  var feedBox = el('section', 'lmi-box', null, ov);
  var fh = el('div', 'lmi-feedhead', null, feedBox); el('h3', null, 'Live activity feed', fh);
  var fctl = el('div', 'lmi-ctl', null, fh);
  var fsev = el('select', null, null, fctl); fsev.setAttribute('aria-label', 'Filter feed by severity');
  [['', 'All severities']].concat(SEVS.map(function (s) { return [s, s[0].toUpperCase() + s.slice(1)]; })).forEach(function (o) { var n = el('option', null, o[1], fsev); n.value = o[0]; });
  var fq = el('input', null, null, fctl); fq.type = 'search'; fq.placeholder = 'Search feed'; fq.setAttribute('aria-label', 'Search feed');
  var fpause = el('button', 'secondary', 'Pause', fctl); fpause.type = 'button';
  var feedEl = el('div', 'lmi-feed', null, feedBox);
  fsev.onchange = function () { S.feedSev = fsev.value; paintFeed(); };
  fq.oninput = function () { S.feedQ = fq.value; paintFeed(); };
  fpause.onclick = function () { S.paused = !S.paused; fpause.textContent = S.paused ? 'Resume' : 'Pause'; if (!S.paused) { S.pending.splice(0).forEach(function (c) { applyChange(c, true, true); }); paintFeed(); } paintPause(); };
  var pauseNote = el('p', 'muted lmi-note', '', feedBox);
  var srcNote = el('p', 'muted lmi-note', '', ov);

  /* ---------- notifications view ---------- */
  var nv = views.notifications, nTop = el('div', 'lmi-nftop', null, nv), nChips = el('div', 'lmi-ranges', null, nTop), nbtn = {};
  [['all', 'All'], ['critical', 'Critical'], ['high', 'High priority'], ['unread', 'Unread'], ['acknowledged', 'Acknowledged'], ['resolved', 'Resolved']].forEach(function (c) {
    var b = el('button', 'lmi-chip', c[1], nChips); b.type = 'button'; nbtn[c[0]] = b; b.onclick = function () { S.nf = c[0]; paintNf(); };
  });
  var nCtl = el('div', 'lmi-ctl', null, nTop);
  var nq = el('input', null, null, nCtl); nq.type = 'search'; nq.placeholder = 'Search notifications'; nq.setAttribute('aria-label', 'Search notifications');
  var nsev = el('select', null, null, nCtl); nsev.setAttribute('aria-label', 'Severity');
  [['', 'Any severity']].concat(SEVS.map(function (s) { return [s, s[0].toUpperCase() + s.slice(1)]; })).forEach(function (o) { var n = el('option', null, o[1], nsev); n.value = o[0]; });
  var nrg = el('select', null, null, nCtl); nrg.setAttribute('aria-label', 'Date range');
  [['', 'Any time'], ['15m', 'Last 15 minutes'], ['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days']].forEach(function (o) { var n = el('option', null, o[1], nrg); n.value = o[0]; });
  var nread = el('button', 'secondary', 'Mark all as read', nCtl); nread.type = 'button';
  var nexp = el('a', 'lmi-export', 'Export CSV', nCtl); nexp.setAttribute('download', 'webguard-notifications.csv');
  var nList = el('div', 'lmi-nflist', null, nv), nCount = el('p', 'muted lmi-note', '', nv);
  nq.oninput = function () { S.nfQ = nq.value; paintNf(); }; nsev.onchange = function () { S.nfSev = nsev.value; paintNf(); }; nrg.onchange = function () { S.nfRange = nrg.value; paintNf(); };
  nread.onclick = function () { S.events.forEach(function (e) { read[e.event_id] = 1; }); saveRead(); paintNf(); paintBadge(); };

  /* ---------- settings view ---------- */
  var sv2 = views.settings;
  el('h3', null, 'Live settings', sv2);
  var setNote = el('p', 'muted', 'Saved in this browser only. Reduced motion on your device always turns animation off.', sv2);
  function toggle(label, hint, get, set, disabled) {
    var r = el('label', 'lmi-setrow', null, sv2), t = el('span', null, null, r); el('strong', null, label, t); if (hint) el('small', 'muted', hint, t);
    var cb = el('input', null, null, r); cb.type = 'checkbox'; cb.checked = !!get(); if (disabled) cb.disabled = true;
    cb.onchange = function () { set(cb.checked); savePrefs(); applyPrefs(); }; return cb;
  }
  toggle('Number animations', 'Rolling digits and highlights when a value really changes.', function () { return prefs.anim; }, function (v) { prefs.anim = v; });
  toggle('Live updates', 'Receive events as they happen. Off pauses the stream until you turn it on.', function () { return prefs.live; }, function (v) { prefs.live = v; });
  toggle('Map animations', 'Pulse markers on new activity.', function () { return prefs.mapAnim; }, function (v) { prefs.mapAnim = v; });
  toggle('Chart animations', 'Smooth transitions when charts update.', function () { return prefs.chartAnim; }, function (v) { prefs.chartAnim = v; });
  toggle('Notification sounds', 'Critical: two-tone alert. High: short warning. Medium: soft tick. Low and info: silent.', function () { return prefs.sound; }, function (v) { prefs.sound = v; if (v) beep('medium'); });
  ['critical', 'high', 'medium', 'low'].forEach(function (s) {
    toggle('Show ' + s + ' alerts as pop-ups', s === 'critical' ? 'Critical pop-ups stay until you acknowledge them.' : '', function () { return prefs.sev[s]; }, function (v) { prefs.sev[s] = v; });
  });
  var dr = el('label', 'lmi-setrow', null, sv2), dt = el('span', null, null, dr); el('strong', null, 'Pop-up duration', dt); el('small', 'muted', 'How long non-critical pop-ups stay.', dt);
  var dsel = el('select', null, null, dr);
  [[5, '5 seconds'], [8, '8 seconds'], [15, '15 seconds'], [0, 'Until dismissed']].forEach(function (o) { var n = el('option', null, o[1], dsel); n.value = o[0]; if (o[0] === prefs.toastSec) n.selected = true; });
  dsel.onchange = function () { prefs.toastSec = parseInt(dsel.value, 10); savePrefs(); };
  var bcb = toggle('Browser notifications', 'Shown only while WebGuard is open in a background tab. The browser asks for permission.', function () { return prefs.browser; }, function (v) {
    prefs.browser = v; if (v && window.Notification && Notification.permission === 'default') Notification.requestPermission().then(function (p) { if (p !== 'granted') { prefs.browser = false; savePrefs(); bcb.checked = false; } });
    if (v && !window.Notification) { prefs.browser = false; bcb.checked = false; }
  });
  toggle('Email notifications', 'Not available: WebGuard has no mail server configured.', function () { return false; }, function () { }, true);
  var mute = el('button', 'secondary', null, sv2); mute.type = 'button';
  function paintMute() { mute.textContent = prefs.sound ? 'Mute sounds' : 'Sounds are muted'; }
  mute.onclick = function () { prefs.sound = !prefs.sound; savePrefs(); paintMute(); if (prefs.sound) beep('medium'); };
  paintMute();

  /* ---------- views and prefs ---------- */
  function showView(v) {
    S.view = v;
    VIEWS.forEach(function (x) { views[x[0]].hidden = x[0] !== v; tabBtns[x[0]].classList.toggle('is-on', x[0] === v); tabBtns[x[0]].setAttribute('aria-selected', x[0] === v ? 'true' : 'false'); });
    if (v === 'overview') drawAll(); if (v === 'notifications') paintNf();
  }
  function applyPrefs() { panel.classList.toggle('lmi-noanim', !animOn()); panel.classList.toggle('lmi-nomap', !prefs.mapAnim || reduced()); connect(); paintLive(); }
  function paintRanges() { for (var k in rbtn) rbtn[k].classList.toggle('is-on', k === S.range); }

  /* ---------- sound ---------- */
  var ac = null;
  function beep(sev) {
    if (!prefs.sound || (sev !== 'critical' && sev !== 'high' && sev !== 'medium')) return;
    try {
      ac = ac || new (window.AudioContext || window.webkitAudioContext)();
      var seq = sev === 'critical' ? [[880, 0, .16], [660, .2, .16], [880, .4, .16], [660, .6, .22]] : sev === 'high' ? [[740, 0, .18]] : [[520, 0, .08]], vol = sev === 'medium' ? .04 : .08, t0 = ac.currentTime;
      seq.forEach(function (n) { var o = ac.createOscillator(), g = ac.createGain(); o.type = 'sine'; o.frequency.value = n[0]; g.gain.value = vol; o.connect(g); g.connect(ac.destination); o.start(t0 + n[1]); o.stop(t0 + n[1] + n[2]); });
    } catch (e) { }
  }

  /* ---------- events ---------- */
  function sevPill(sev, parent) { var p = el('span', 'lmi-pill s-' + sev, null, parent); icon(sev, p); el('span', null, sev, p); return p; }
  function unreadCount() { return S.events.filter(function (e) { return !read[e.event_id]; }).length; }
  function paintBadge() {
    var b = document.querySelector('#wgTabs [data-tab="live"]'); if (!b) return;
    var n = S.events.filter(function (e) { return e.severity === 'critical' && e.status === 'open'; }).length, tag = b.querySelector('.lmi-tabbadge');
    if (!n) { if (tag) tag.remove(); return; }
    if (!tag) tag = el('span', 'lmi-tabbadge', '', b); tag.textContent = n > 9 ? '9+' : String(n); tag.setAttribute('aria-label', n + ' critical alerts waiting');
  }
  function applyChange(c, live, fromPause) {
    var e = c.event, old = S.byId[e.event_id];
    if (S.paused && live && !fromPause) { S.pending.push(c); paintPause(); if (c.kind === 'status') applyStatusOnly(e); return; }
    if (old) { for (var k in e) old[k] = e[k]; e = old; } else { S.byId[e.event_id] = e; S.events.unshift(e); if (S.events.length > 1000) { var g = S.events.pop(); delete S.byId[g.event_id]; } }
    if (c.kind === 'new' && live) { if (prefs.sev[e.severity]) toast(e); beep(e.severity); osNotify(e); scheduleCharts(); }
    if (c.kind === 'status') { var t = toastById[e.event_id]; if (t && e.status !== 'open') closeToast(e.event_id); }
    if (live) { var f = feedRows[e.event_id]; if (c.kind === 'new') addFeedRow(e, true); else if (f) { updateFeedRow(e); flash(f, 'lmi-hi'); } }
    if (S.view === 'notifications') paintNf(); paintBadge();
  }
  function applyStatusOnly(e) { var o = S.byId[e.event_id]; if (o) { o.status = e.status; if (toastById[e.event_id] && e.status !== 'open') closeToast(e.event_id); } }

  /* ---------- feed ---------- */
  var feedRows = {};
  function matchFeed(e) { var q = S.feedQ.trim().toLowerCase(); return (!S.feedSev || e.severity === S.feedSev) && (!q || (e.title + ' ' + e.description + ' ' + e.target).toLowerCase().indexOf(q) >= 0); }
  function buildRow(e) {
    var r = el('div', 'lmi-row s-' + e.severity); r.dataset.id = e.event_id;
    el('time', 'lmi-t', localTime(e.last_seen || e.timestamp), r); sevPill(e.severity, r);
    var m = el('div', 'lmi-rm', null, r); el('b', null, e.title, m); el('small', 'muted', e.description, m);
    el('span', 'lmi-cnt', '', r); el('span', 'lmi-st-t', '', r); updateRow(r, e); return r;
  }
  function updateRow(r, e) {
    r.querySelector('.lmi-cnt').textContent = e.count > 1 ? '\u00d7' + e.count : ''; r.querySelector('.lmi-st-t').textContent = e.status;
    r.querySelector('.lmi-rm small').textContent = e.description; r.querySelector('.lmi-t').textContent = localTime(e.last_seen || e.timestamp);
    r.className = r.className.replace(/ ?st-\w+/, '') + ' st-' + e.status;
  }
  function updateFeedRow(e) { var r = feedRows[e.event_id]; if (r) updateRow(r, e); }
  function addFeedRow(e, animate) {
    if (!matchFeed(e)) return;
    var r = buildRow(e); feedRows[e.event_id] = r; feedEl.insertBefore(r, feedEl.firstChild);
    if (animate && animOn()) r.classList.add('lmi-in');
    while (feedEl.children.length > 100) { var last = feedEl.lastChild; delete feedRows[last.dataset.id]; feedEl.removeChild(last); }
    emptyFeed();
  }
  function emptyFeed() { var n = feedEl.querySelector('.lmi-empty'); if (n && feedEl.children.length > 1) n.remove(); if (!feedEl.children.length) el('p', 'lmi-empty', 'No events yet. They appear here as soon as WebGuard observes something real.', feedEl); }
  function paintFeed() {
    feedEl.textContent = ''; feedRows = {};
    S.events.filter(matchFeed).slice(0, 100).forEach(function (e) { var r = buildRow(e); feedRows[e.event_id] = r; feedEl.appendChild(r); });
    emptyFeed();
  }
  function paintPause() { pauseNote.textContent = S.paused ? 'Feed paused. ' + S.pending.length + ' new update(s) are waiting; Resume adds them.' : ''; }

  /* ---------- toasts ---------- */
  var toastById = {};
  function toast(e) {
    if (toastById[e.event_id]) return;
    var t = el('div', 'lmi-toast s-' + e.severity, null, toasts); t.setAttribute('role', e.severity === 'critical' ? 'alert' : 'status');
    icon(e.severity, el('span', 'lmi-ti', null, t));
    var b = el('div', 'lmi-tb', null, t); el('b', null, e.title, b); el('p', null, e.description, b);
    var f = el('div', 'lmi-tf', null, b); el('time', null, localTime(e.timestamp) + ' \u00b7 ' + (CATS[e.category] || e.category), f);
    var v = el('button', 'secondary', 'View details', f); v.type = 'button'; v.onclick = function () { S.nf = 'all'; S.open[e.event_id] = true; read[e.event_id] = 1; saveRead(); showView('notifications'); var n = nList.querySelector('[data-id="' + e.event_id + '"]'); if (n) n.scrollIntoView({ block: 'center' }); };
    var a = el('button', 'secondary', e.severity === 'critical' ? 'Acknowledge' : 'Dismiss', f); a.type = 'button';
    a.onclick = function () { if (e.severity === 'critical') setStatus(e.event_id, 'acknowledged'); closeToast(e.event_id); };
    toastById[e.event_id] = t;
    if (e.severity !== 'critical' && prefs.toastSec > 0) setTimeout(function () { closeToast(e.event_id); }, prefs.toastSec * 1000);
    var ids = Object.keys(toastById).filter(function (id) { return S.byId[id] && S.byId[id].severity !== 'critical'; });
    while (Object.keys(toastById).length > 4 && ids.length) closeToast(ids.shift());
  }
  function closeToast(id) { var t = toastById[id]; if (!t) return; delete toastById[id]; t.classList.add('lmi-out'); setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, animOn() ? 250 : 0); }
  function osNotify(e) { if (prefs.browser && document.hidden && window.Notification && Notification.permission === 'granted' && prefs.sev[e.severity]) { try { new Notification('WebGuard: ' + e.title, { body: e.description, tag: e.event_id }); } catch (x) { } } }
  function setStatus(id, status) {
    return fetch('/api/lmi/events/' + encodeURIComponent(id) + '/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: status }) })
      .then(function (r) { return r.json(); }).then(function (d) { if (d.event) applyChange({ kind: 'status', event: d.event }, true, true); });
  }

  /* ---------- notifications page ---------- */
  function nfMatch(e) {
    var q = S.nfQ.trim().toLowerCase();
    if (S.nf === 'critical' && e.severity !== 'critical') return false; if (S.nf === 'high' && e.severity !== 'high') return false;
    if (S.nf === 'unread' && read[e.event_id]) return false; if ((S.nf === 'acknowledged' || S.nf === 'resolved') && e.status !== S.nf) return false;
    if (S.nfSev && e.severity !== S.nfSev) return false;
    if (S.nfRange) { var span = { '15m': 900, '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000 }[S.nfRange]; if (Date.now() / 1000 - e.last_ts > span) return false; }
    return !q || (e.event_id + ' ' + e.title + ' ' + e.description + ' ' + e.target + ' ' + e.source).toLowerCase().indexOf(q) >= 0;
  }
  function paintNf() {
    for (var k in nbtn) nbtn[k].classList.toggle('is-on', k === S.nf);
    var list = S.events.filter(nfMatch); nList.textContent = '';
    var params = ['format=csv']; if (S.nfSev) params.push('severity=' + S.nfSev); if (S.nfRange) params.push('range=' + S.nfRange); if (S.nfQ) params.push('q=' + encodeURIComponent(S.nfQ));
    if (S.nf === 'acknowledged' || S.nf === 'resolved') params.push('status=' + S.nf); if (S.nf === 'critical' || S.nf === 'high') params.push('severity=' + S.nf);
    nexp.href = '/api/lmi/events?' + params.join('&');
    list.slice(0, 200).forEach(function (e) {
      var d = el('article', 'lmi-nf s-' + e.severity + (read[e.event_id] ? '' : ' is-unread'), null, nList); d.dataset.id = e.event_id;
      var top = el('button', 'lmi-nftoprow', null, d); top.type = 'button'; top.setAttribute('aria-expanded', S.open[e.event_id] ? 'true' : 'false');
      sevPill(e.severity, top); el('b', null, e.title, top); el('span', 'muted', e.event_id, top); el('span', 'lmi-st-t st-' + e.status, e.status, top);
      var det = el('div', 'lmi-nfdet', null, d); det.hidden = !S.open[e.event_id];
      var dl = el('dl', null, null, det);
      [['Event ID', e.event_id], ['Category', CATS[e.category] || e.category], ['Detected', localDate(e.timestamp)], ['Last seen', localDate(e.last_seen)], ['Occurrences', String(e.count)], ['Source', e.source], ['Target', e.target || '\u2014'], ['Status', e.status], ['Details', e.description]].forEach(function (p) { el('dt', null, p[0], dl); el('dd', null, p[1], dl); });
      var act = el('div', 'lmi-tf', null, det);
      if (e.status === 'open') { var a = el('button', 'secondary', 'Acknowledge', act); a.type = 'button'; a.onclick = function () { setStatus(e.event_id, 'acknowledged'); }; }
      if (e.status !== 'resolved') { var r = el('button', 'secondary', 'Mark resolved', act); r.type = 'button'; r.onclick = function () { setStatus(e.event_id, 'resolved'); }; }
      top.onclick = function () { S.open[e.event_id] = !S.open[e.event_id]; read[e.event_id] = 1; saveRead(); det.hidden = !S.open[e.event_id]; d.classList.remove('is-unread'); top.setAttribute('aria-expanded', S.open[e.event_id] ? 'true' : 'false'); paintBadge(); };
    });
    nCount.textContent = list.length ? 'Showing ' + Math.min(list.length, 200) + ' of ' + list.length + ' \u00b7 ' + unreadCount() + ' unread. Events are kept in memory for this WebGuard session.' : 'No notifications match. Events appear when WebGuard observes something real.';
  }

  /* ---------- metrics ---------- */
  function paintMetrics() {
    var m = S.m; if (!m) return;
    var vals = { total_websites: m.total_websites, active_threats: m.active_threats, vuln_critical: m.vuln_critical, vuln_high: m.vuln_high, security_score: m.security_score, scans_completed: m.scans_completed, blocked_ips: m.blocked_ips, online_services: m.online_services };
    CARDS.forEach(function (c) {
      var id = c[0], v = vals[id], card = cards[id], fmt = id === 'security_score' ? function (x) { return x + '%'; } : null;
      var dir = card.roll.set(v, fmt), was = S.prevM[id];
      if (dir && was !== undefined && was !== v && typeof v === 'number' && typeof was === 'number') {
        var up = v > was, bad = id === 'active_threats' || id === 'vuln_critical' || id === 'vuln_high';
        card.box.classList.remove('is-up', 'is-down'); card.box.classList.add(up ? 'is-up' : 'is-down'); card.roll.host.classList.toggle('lmi-nudge-up', up); card.roll.host.classList.toggle('lmi-nudge-down', !up);
        flash(card.box, bad ? (up ? 'lmi-hi-bad' : 'lmi-hi-good') : 'lmi-hi'); setTimeout(function (c2) { c2.roll.host.classList.remove('lmi-nudge-up', 'lmi-nudge-down'); }, 700, card);
        card.trend = (up ? '\u25b2 +' : '\u25bc ') + (up ? v - was : v - was);
      }
      S.prevM[id] = v;
      var s = '';
      if (id === 'active_threats') s = (card.trend ? card.trend + ' \u00b7 ' : '') + m.new_1h + ' new in the last hour (' + m.prev_1h + ' the hour before) \u00b7 ' + m.resolved_24h + ' resolved in 24 h';
      else if (id === 'vuln_critical') s = m.unacknowledged_critical + ' not yet acknowledged';
      else if (id === 'vuln_high') s = 'Open items from the incident queue';
      else if (id === 'security_score') s = v == null ? 'No graded site yet' : 'Average site grade score';
      else if (id === 'blocked_ips') s = 'Entries on your block list';
      else if (id === 'online_services') s = 'of ' + m.total_websites + ' monitored';
      else if (card.trend) s = card.trend;
      card.sub.textContent = s;
      if (card.rc) card.rc.setAttribute('stroke-dashoffset', String(113.1 * (1 - Math.max(0, Math.min(100, v || 0)) / 100)));
    });
    cards.active_threats.sub.title = 'A lower count is not proof that things improved: it can mean threats were resolved, blocked, or simply stopped being observed.';
  }
  function paintSites() {
    sitesEl.textContent = '';
    if (!S.sites.length) { el('p', 'lmi-empty', 'No monitored websites yet. Add one on the Sites tab.', sitesEl); return; }
    var LAB = { ok: ['Online', 'ok'], down: ['Offline', 'bad'], alert: ['Degraded', 'warn'], pending: ['Pending', 'muted'] };
    S.sites.forEach(function (s) {
      var l = LAB[s.state] || ['Unknown', 'muted'], d = el('div', 'lmi-site st-' + l[1], null, sitesEl);
      var t = el('div', 'lmi-sitetop', null, d); el('b', null, s.url, t); el('span', 'lmi-pill p-' + l[1], l[0], t);
      el('small', 'muted', 'HTTP ' + (s.status == null ? '\u2014' : s.status) + ' \u00b7 ' + (s.latency_ms == null ? '\u2014' : Math.round(s.latency_ms) + ' ms') + ' \u00b7 uptime 24 h ' + (s.uptime_24h == null ? '\u2014' : s.uptime_24h + '%'), d);
      var tls = s.tls_days == null ? 'SSL: no data' : s.tls_days <= 14 ? 'SSL warning: expires in ' + s.tls_days + ' day(s)' : 'SSL valid, ' + s.tls_days + ' days left';
      el('small', s.tls_days != null && s.tls_days <= 14 ? 'is-warn' : 'muted', tls, d);
      if (S.prevSite[s.url] && S.prevSite[s.url] !== s.state) flash(d, s.state === 'down' ? 'lmi-hi-bad' : 'lmi-hi-good');
      S.prevSite[s.url] = s.state;
    });
  }
  function paintScan() {
    var s = S.scan || {}, pct = Math.round(s.progress_percent || 0);
    if (s.active) { S.finished = false; scanBox.classList.remove('is-done'); }
    else if (S.prevActive && !s.error) { S.finished = true; scanBox.classList.add('is-done'); flash(scanBox, 'lmi-hi-good'); }
    S.prevActive = !!s.active;
    scanPhase.textContent = s.active ? (s.phase || 'Scanning') + (s.base_url ? ' \u2014 ' + s.base_url : '') : S.finished ? 'Scan finished' : 'No scan running';
    var shown = s.active ? pct : S.finished ? 100 : 0;
    scanFill.style.width = shown + '%'; scanRoll.set(shown);
    scanMeta.textContent = s.active ? 'Elapsed ' + Math.round(s.elapsed_seconds || 0) + ' s \u00b7 ' + num(s.pages_attempted) + ' of ' + num(s.pages_discovered) + ' pages \u00b7 ' + num(s.security_findings) + ' item(s) for review so far'
      : s.error ? 'Last scan error: ' + s.error : '';
  }
  function paintMap() {
    mapG.textContent = '';
    var visibleMarkers = S.markers.filter(function (m) { return (!mapFilter.value || (m.severity || 'low') === mapFilter.value) && Number.isFinite(Number(m.lat)) && Number.isFinite(Number(m.lon)) && Math.abs(Number(m.lat)) <= 90 && Math.abs(Number(m.lon)) <= 180; });
    mapCount.textContent = visibleMarkers.length + ' geolocated IP' + (visibleMarkers.length === 1 ? '' : 's') + ' · ' + S.markers.reduce(function (n, m) { return n + (Number(m.count) || 0); }, 0) + ' observed requests';
    visibleMarkers.forEach(function (m) {
      var x = (Number(m.lon) + 180) / 360 * 2000, y = (90 - Number(m.lat)) / 180 * 1000, sev = m.severity || 'low', col = COLORS[sev] || COLORS.low, r = sev === 'critical' ? 16 : sev === 'high' ? 13 : sev === 'medium' ? 11 : 9;
      var g = sv('g', { 'class': 'lmi-mk s-' + sev, tabindex: '0', role: 'button', 'aria-label': (m.country || 'Unknown country') + ', ' + sev + ' activity, ' + m.count + ' request(s)' }, mapG);
      var fresh = S.mapInit && S.mapSeen[m.ip] !== m.count;
      if (fresh) sv('circle', { cx: x, cy: y, r: r, 'class': 'lmi-pulse', stroke: col, fill: 'none' }, g);
      if (sev === 'medium') sv('rect', { x: x - r * .8, y: y - r * .8, width: r * 1.6, height: r * 1.6, transform: 'rotate(45 ' + x + ' ' + y + ')', fill: col, 'fill-opacity': .85 }, g);
      else if (sev === 'low') sv('circle', { cx: x, cy: y, r: r * .8, fill: 'none', stroke: col, 'stroke-width': 3 }, g);
      else { sv('circle', { cx: x, cy: y, r: r, fill: col, 'fill-opacity': .9 }, g); if (sev === 'high') sv('circle', { cx: x, cy: y, r: r + 6, fill: 'none', stroke: col, 'stroke-width': 2 }, g); }
      S.mapSeen[m.ip] = m.count;
      var title = sv('title', {}, g); title.textContent = m.ip + ' · ' + (m.country || 'Unknown') + ' · ' + sev + ' · ' + (m.count || 0) + ' requests';
      function show() {
        mapInfo.textContent = ''; el('b', null, m.ip + ' \u2014 ' + (m.city ? m.city + ', ' : '') + (m.country || 'Unknown country'), mapInfo);
        el('div', null, 'Severity: ' + sev.toUpperCase() + ' · ' + (m.count || 0) + ' request(s) observed this session', mapInfo);
        el('div', null, 'Approximate coordinates: ' + Number(m.lat).toFixed(3) + ', ' + Number(m.lon).toFixed(3), mapInfo);
        el('div', null, 'Last observed: ' + (m.last_ts ? localDate(new Date(m.last_ts * 1000).toISOString()) : 'Unknown'), mapInfo);
        el('small', 'muted', 'Geolocation confidence: low. This may identify a CDN, VPN, proxy or hosting provider—not the attacker or their confirmed physical location.', mapInfo);
      }
      g.onclick = show; g.onkeydown = function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); show(); } };
    });
    S.mapInit = true;
    if (!visibleMarkers.length) { var t = sv('text', { x: 1000, y: 520, 'text-anchor': 'middle', 'class': 'lmi-map-empty' }, mapG); t.textContent = 'No geolocated activity yet'; }
  }

  /* ---------- charts (Plotly, already loaded by WebGuard) ---------- */
  var chartTimer = null;
  function layout(extra) {
    var l = { margin: { l: 36, r: 10, t: 6, b: 30 }, height: 210, paper_bgcolor: 'rgba(0,0,0,0)', plot_bgcolor: 'rgba(0,0,0,0)', font: { color: '#94a3c4', size: 11 }, showlegend: false,
      xaxis: { gridcolor: '#1b2740' }, yaxis: { gridcolor: '#1b2740', rangemode: 'tozero' }, transition: { duration: prefs.chartAnim && animOn() ? 400 : 0, easing: 'cubic-in-out' } };
    for (var k in extra) l[k] = extra[k]; return l;
  }
  function plot(div, traces, lay) { if (!window.Plotly) { div.textContent = 'Charts need the Plotly library to load.'; return; } Plotly.react(div, traces, layout(lay || {}), { displayModeBar: false, responsive: true }); }
  function drawTimeline() {
    if (!visible() || S.view !== 'overview') return;
    getJson('/api/lmi/timeline?range=' + S.range).then(function (d) {
      var x = d.buckets.map(function (b) { return new Date(b.t); });
      plot(ch.tl, ['info', 'low', 'medium', 'high', 'critical'].map(function (s) { return { type: 'bar', name: s, x: x, y: d.buckets.map(function (b) { return b[s]; }), marker: { color: COLORS[s] }, hovertemplate: s + ': %{y}<extra></extra>' }; }), { barmode: 'stack', showlegend: true, legend: { orientation: 'h', y: 1.2 } });
      chartNote.textContent = 'Threat activity counts every real occurrence WebGuard has seen since this session started (' + localDate(d.data_since) + '). Longer ranges fill as WebGuard keeps running.';
    }).catch(function () { ch.tl.textContent = 'Could not load activity.'; });
  }
  function drawRest() {
    var m = S.m || {}, labels = ['Critical', 'High', 'Medium', 'Low'], vals = [m.vuln_critical || 0, m.vuln_high || 0, m.vuln_medium || 0, m.vuln_low || 0];
    plot(ch.vd, [{ type: 'bar', x: labels, y: vals, marker: { color: [COLORS.critical, COLORS.high, COLORS.medium, COLORS.low] }, hovertemplate: '%{x}: %{y}<extra></extra>' }]);
    function line(div, arr, color, max) { if (!arr || !arr.length) { div.textContent = 'No history yet. A point is added each time WebGuard measures it.'; return; } plot(div, [{ type: 'scatter', mode: 'lines+markers', x: arr.map(function (p) { return new Date(p.t); }), y: arr.map(function (p) { return p.v; }), line: { color: color, shape: 'spline' }, marker: { size: 4 } }], { yaxis: { gridcolor: '#1b2740', range: [0, max] } }); }
    line(ch.wh, S.series.online, '#3dffb0', 100); line(ch.sc, S.series.score, '#22e1ff', 100);
  }
  function drawAll() { if (!visible()) return; paintRanges(); drawTimeline(); drawRest(); }
  function scheduleCharts() { if (chartTimer || !visible() || S.view !== 'overview') return; chartTimer = setTimeout(function () { chartTimer = null; drawTimeline(); }, 3000); }

  /* ---------- stream ---------- */
  function paintLive() {
    var on = S.connected && prefs.live; liveBadge.classList.toggle('is-off', !on); liveTxt.textContent = !prefs.live ? 'Paused' : S.connected ? 'Live' : 'Reconnecting';
    chartLive.textContent = on ? 'Updating as events arrive' : 'Live updates are off';
  }
  function takeMetrics(d) {
    S.m = d.metrics; S.sites = d.sites || []; S.scan = d.scan || {}; S.markers = d.markers || []; S.series = d.series || {}; S.sources = d.sources || {};
    paintMetrics(); paintSites(); paintScan(); paintMap();
    var bad = Object.keys(S.sources).filter(function (k) { return S.sources[k] !== 'ok'; });
    srcNote.textContent = bad.length ? 'Data source problem: ' + bad.join(', ') + ' could not be read just now.' : 'All data sources responding.';
    if (visible() && S.view === 'overview') drawRest();
  }
  function connect() {
    if (S.es) { S.es.close(); S.es = null; }
    if (!prefs.live || !window.EventSource) { S.connected = false; paintLive(); return; }
    var es = new EventSource('/api/lmi/stream?since=' + S.seq); S.es = es;
    es.onopen = function () { S.connected = true; paintLive(); };
    es.onerror = function () { S.connected = false; paintLive(); };
    es.addEventListener('events', function (ev) { var d = JSON.parse(ev.data); S.seq = d.seq; d.changes.forEach(function (c) { applyChange(c, true); }); });
    es.addEventListener('metrics', function (ev) { takeMetrics(JSON.parse(ev.data)); });
  }
  function boot() {
    getJson('/api/lmi/snapshot').then(function (d) {
      CATS = d.categories || {}; S.seq = d.seq; d.events.slice().reverse().forEach(function (e) { S.byId[e.event_id] = e; S.events.unshift(e); });
      var ids = {}; S.events.forEach(function (e) { ids[e.event_id] = 1; }); Object.keys(read).forEach(function (k) { if (!ids[k]) delete read[k]; }); saveRead();
      takeMetrics(d); paintFeed(); paintBadge(); applyPrefs(); showView('overview'); connect();
    }).catch(function (err) { el('p', 'lmi-empty', 'Live data could not be loaded: ' + err.message, views.overview); liveTxt.textContent = 'Offline'; });
  }
  new MutationObserver(function () { if (visible()) { if (S.view === 'overview') drawAll(); } }).observe(panel, { attributes: true, attributeFilter: ['class'] });
  document.addEventListener('visibilitychange', function () { if (visible()) drawAll(); });
  setInterval(function () { if (visible() && S.view === 'overview') drawTimeline(); }, 30000);
  showView('overview'); paintRanges(); boot();
})();

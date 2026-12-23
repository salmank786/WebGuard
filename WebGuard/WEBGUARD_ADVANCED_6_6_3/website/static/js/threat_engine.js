// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 6.1.0 - Threat Intelligence Engine screen: Detections, live OSINT map, MITRE ATT&CK map, Providers.
   Read-only. Uses /api/ti/detections, /api/ti/attack-matrix and /api/ti/osint-live. WebGuard never contacts a flagged indicator.
   Labels: confirmed / suspicious / clear / unverified, always with the source and when it was last updated. All text is inserted with textContent. */
(function () {
  'use strict';
  var panel = document.getElementById('threatEnginePanel');
  if (!panel) return;
  var NS = 'http://www.w3.org/2000/svg', W = 2000, H = 1000;
  var body = document.getElementById('teBody'), tabsEl = document.getElementById('teTabs');
  var TABS = [['det', 'Detections'], ['map', 'Live OSINT'], ['att', 'ATT&CK map'], ['prov', 'Providers']];
  var tab = 'det', filter = 'all', det = null, detErr = null, mat = null, matErr = null, osint = null, osintErr = null, osintAt = 0, prevKeys = null, srcFilter = 'all', selTech = 'T1552.001';
  var LABELS = { confirmed: 'Confirmed', suspicious: 'Suspicious', clear: 'Clear', unverified: 'Unverified' };
  var timers = {};

  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function sv(tag, attrs, parent) { var n = document.createElementNS(NS, tag); for (var k in attrs) n.setAttribute(k, attrs[k]); if (parent) parent.appendChild(n); return n; }
  function num(n) { return (n || 0).toLocaleString(); }
  function px(lat, lon) { return [(lon + 180) / 360 * W, (90 - lat) / 180 * H]; }
  function getJson(url) { return fetch(url, { cache: 'no-store' }).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); }); }
  function visible() { return !panel.classList.contains('wg-hidden') && !document.hidden; }

  /* ---------- tabs ---------- */
  var btns = {};
  TABS.forEach(function (t) {
    var b = el('button', 'te-tab', t[1], tabsEl); b.type = 'button'; b.setAttribute('role', 'tab'); btns[t[0]] = b;
    b.onclick = function () { tab = t[0]; render(); if (tab === 'att') loadMatrix(); if (tab === 'map') loadOsint(); };
  });

  /* ---------- Detections ---------- */
  function kpi(parent, label, value, cls) { var k = el('div', 'te-kpi', null, parent); el('small', null, label, k); el('b', cls || '', value, k); }
  function badge(label, parent) { return el('span', 'te-badge l-' + label, LABELS[label] || label, parent); }
  function drawDet() {
    if (detErr) { el('p', 'te-empty', 'Detections could not be loaded: ' + detErr, body); return; }
    if (!det) { el('p', 'te-empty', 'Loading…', body); return; }
    var s = det.summary, active = det.providers.filter(function (p) { return p.state === 'on'; }).length;
    var row = el('div', 'te-kpis', null, body);
    kpi(row, 'Indicators checked (last 24 h)', num(s.checked)); kpi(row, 'Confirmed malicious', num(s.confirmed), s.confirmed ? 'is-bad' : '');
    kpi(row, 'Suspicious', num(s.suspicious), s.suspicious ? 'is-warn' : ''); kpi(row, 'Unverified', num(s.unverified)); kpi(row, 'Clear', num(s.clear), 'is-ok');
    kpi(row, 'Key providers active', active + ' of ' + det.providers.length);
    var f = el('div', 'te-filters', null, body);
    [['all', 'All'], ['confirmed', 'Confirmed'], ['suspicious', 'Suspicious'], ['unverified', 'Unverified'], ['clear', 'Clear']].forEach(function (x) {
      var b = el('button', 'te-chip' + (filter === x[0] ? ' is-on' : ''), x[1], f); b.type = 'button'; b.onclick = function () { filter = x[0]; render(); };
    });
    var list = det.indicators.filter(function (d) { return filter === 'all' || d.label === filter; });
    if (!list.length) {
      el('p', 'te-empty', det.indicators.length ? 'Nothing with this label.' : (det.attack_logs_enabled ? 'No indicators found yet. Attack-like requests in your logs and third-party domains from your scans appear here.' :
        'No indicators yet. Turn on attack-log monitoring (Settings) and run a scan: WebGuard takes indicators from your own logs and scans.'), body);
    }
    list.forEach(function (d) {
      var c = el('div', 'te-row l-' + d.label, null, body), top = el('div', 'te-rtop', null, c);
      el('code', 'te-ind', d.indicator, top); el('span', 'te-type', d.type, top); badge(d.label, top);
      el('b', 'te-score', d.score == null ? '—' : String(d.score), top).title = 'Score: a guide, not a verdict';
      if (d.pending) el('span', 'te-pending', 'checking providers…', top);
      var seen = el('div', 'te-seen', null, c); d.seen.forEach(function (x) { el('span', null, x.where + ': ' + x.detail, seen); });
      var sg = el('div', 'te-sigs', null, c);
      if (!d.signals.length) el('span', 'te-sig s-none', det.providers.some(function (p) { return p.state === 'on'; }) ? 'No source has data yet' : 'No source has data. Add a provider key for more checks', sg);
      d.signals.forEach(function (x) {
        var chip = el('span', 'te-sig s-' + x.verdict, null, sg); el('b', null, x.source, chip); el('span', null, ' ' + (x.verdict === 'listed' ? 'lists it: ' : '') + x.detail, chip);
        el('small', null, 'updated ' + (x.updated_utc || 'unknown'), chip);
      });
      if (d.techniques && d.techniques.length) el('div', 'te-tech', 'ATT&CK: ' + d.techniques.join(', '), c);
      var act = el('div', 'te-act', null, c); var inv = el('button', 'te-btn', 'Open in Investigate', act); inv.type = 'button';
      inv.onclick = function () { if (window.WG && window.WG.investigate) window.WG.investigate(d.indicator); };
    });
    el('p', 'te-note', det.notice + ' Updated ' + det.updated_utc + '. Feeds last updated ' + (det.feed_updated_utc || 'not yet') + '.', body);
  }

  /* ---------- Live OSINT ---------- */
  function defang(t) { return String(t).replace(/^http/i, 'hxxp'); }
  function ago(sec) { if (sec == null) return 'time unknown'; if (sec < 90) return 'just now'; if (sec < 5400) return Math.round(sec / 60) + ' min ago'; if (sec < 129600) return Math.round(sec / 3600) + ' h ago'; return Math.round(sec / 86400) + ' d ago'; }
  function drawMap() {
    var head = el('div', 'te-maphead', null, body);
    el('b', null, 'Live OSINT: the newest threat indicators from open sources', head);
    el('small', null, 'Open-source feeds (Feodo Tracker, URLhaus and ThreatFox) update about every five minutes, so this is near real time, not instant. No open feed shows every threat on the internet. It shows where reported infrastructure is, not attacks on you. Positions are approximate.', head);
    if (osintErr) { el('p', 'te-empty', 'The live OSINT feed could not be loaded: ' + osintErr, body); return; }
    if (!osint) { el('p', 'te-empty', 'Loading live OSINT…', body); return; }
    var meta = el('div', 'te-mapmeta', null, body);
    el('span', 'te-live', '● LIVE', meta); el('span', null, 'Updated ' + osint.updated_utc, meta);
    var cd = el('span', 'te-countdown', '', meta); cd.id = 'teCountdown';
    var rb = el('button', 'te-btn', 'Refresh now', meta); rb.type = 'button'; rb.onclick = function () { loadOsint(); };
    var st = el('div', 'te-sources', null, body);
    osint.sources.forEach(function (x) {
      var c = el('div', 'te-source st-' + x.state, null, st); el('b', null, x.name, c);
      el('span', null, x.state === 'online' ? '● online · ' + num(x.records) + ' indicators' : x.state === 'needs_key' ? '● needs your free key' : '● problem', c);
      var recent = osint.new_last_hour[x.name]; if (x.state === 'online') el('small', null, num(recent || 0) + ' first seen in the last hour', c);
      el('small', null, x.note + (x.collected_utc ? ' Collected ' + x.collected_utc + '.' : ''), c);
    });
    var f = el('div', 'te-filters', null, body);
    [['all', 'All sources']].concat(osint.sources.map(function (x) { return [x.name, x.name]; })).forEach(function (x) {
      var b = el('button', 'te-chip' + (srcFilter === x[0] ? ' is-on' : ''), x[1], f); b.type = 'button'; b.onclick = function () { srcFilter = x[0]; render(); };
    });
    var rows = osint.items.filter(function (r) { return srcFilter === 'all' || r.source === srcFilter; });
    var elapsed = Math.round((Date.now() - osintAt) / 1000), mapped = rows.filter(function (r) { return r.lat != null && r.lon != null; }), locating = rows.filter(function (r) { return r.locating; }).length;
    var box = el('div', 'te-mapbox', null, body);
    var s = sv('svg', { viewBox: '0 20 ' + W + ' 810', role: 'img', 'aria-label': 'World map of the newest reported threat infrastructure', preserveAspectRatio: 'xMidYMid meet', 'class': 'te-svg' }, box);
    sv('rect', { x: 0, y: 20, width: W, height: 810, 'class': 'tm-sea' }, s); sv('path', { d: window.WG_WORLD_PATH || '', 'class': 'tm-land' }, s);
    var COL = { 'Feodo Tracker': '#ff5d8f', ThreatFox: '#22e1ff', URLhaus: '#ffc15a' };
    mapped.forEach(function (r) {
      var age = (r.age_seconds == null ? 1e9 : r.age_seconds + elapsed), p = px(r.lat, r.lon), isNew = prevKeys && !prevKeys[r.source + '|' + r.indicator], col = COL[r.source] || '#fff';
      if (isNew) sv('circle', { cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: 10, fill: 'none', stroke: col, 'stroke-width': 3, 'class': 'te-pulse', 'vector-effect': 'non-scaling-stroke' }, s);
      var c = sv('circle', { cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: age < 900 ? 9 : 6.5, fill: col, 'fill-opacity': age < 900 ? 0.95 : 0.5, stroke: '#fff', 'stroke-width': age < 900 ? 1.6 : 0.6, 'vector-effect': 'non-scaling-stroke' }, s);
      sv('title', {}, c).textContent = r.indicator + ' · ' + r.category + ' · ' + (r.country || 'unknown') + ' · ' + r.source + ' · first seen ' + ago(age);
    });
    var lg = el('div', 'te-legend', null, body);
    Object.keys(COL).forEach(function (k) { var i = el('span', null, null, lg); var d = el('i', null, null, i); d.style.background = COL[k]; i.appendChild(document.createTextNode(' ' + k)); });
    el('span', null, 'Pulsing ring = new since the last refresh', lg); el('span', null, 'Large bright dot = first seen in the last 15 minutes', lg);
    el('span', null, num(mapped.length) + ' on the map' + (locating ? ' · ' + locating + ' still being located' : '') + ' · only IP addresses can be placed', lg);
    var lst = el('div', 'te-maplist', null, body); el('b', null, 'Newest first', lst);
    if (!rows.length) el('p', 'te-empty', 'No indicators from this source yet.', lst);
    rows.slice(0, 40).forEach(function (r) {
      var age = r.age_seconds == null ? null : r.age_seconds + elapsed, line = el('div', 'te-mrow', null, lst);
      el('span', 'te-age', ago(age), line); el('code', null, r.type === 'URL' ? defang(r.indicator) : r.indicator, line);
      el('span', null, r.category + ' · ' + (r.country || (r.locating ? 'locating…' : r.type === 'IPv4' || r.type === 'IPv6' ? 'location unknown' : r.type)), line);
      el('small', 'te-src', r.source, line);
      if (r.listed) badge('confirmed', line); else el('span', 'te-badge', 'Low confidence ' + r.confidence + '%', line);
    });
    el('p', 'te-note', 'A feed listing means an authoritative open source reported it: shown as Confirmed. Listings can be out of date, because servers get cleaned or reused. URLs are shown with hxxp so they cannot be clicked by accident. WebGuard never contacts a listed address.', body);
    tickCountdown();
  }
  function tickCountdown() {
    var c = document.getElementById('teCountdown'); if (!c || !osint) return;
    var left = Math.max(0, (osint.refresh_seconds || 30) - Math.round((Date.now() - osintAt) / 1000)); c.textContent = 'Next refresh in ' + left + ' s';
  }

  /* ---------- ATT&CK map ---------- */
  function drawAttack() {
    var head = el('div', 'te-maphead', null, body);
    el('b', null, 'MITRE ATT&CK map: what attackers tried against you', head);
    el('small', null, 'Each box is a technique WebGuard can recognise in your logs, scans and indicators (last 24 hours). Grey means none seen. Techniques WebGuard cannot observe are not listed.', head);
    if (matErr) { el('p', 'te-empty', 'The ATT&CK map could not be loaded: ' + matErr, body); return; }
    if (!mat) { el('p', 'te-empty', 'Loading…', body); return; }
    var scroll = el('div', 'te-matrix', null, body), cols = {};
    mat.tactics.forEach(function (t) { var c = el('div', 'te-col', null, scroll); el('div', 'te-tac', t, c); cols[t] = c; });
    mat.techniques.forEach(function (t) {
      var b = el('button', 'te-tech-cell' + (t.count >= 200 ? ' h3' : t.count >= 100 ? ' h2' : t.count >= 1 ? ' h1' : '') + (t.id === selTech ? ' is-sel' : ''), null, cols[t.tactic] || scroll); b.type = 'button';
      el('code', null, t.id, b); el('b', null, t.name, b); el('span', null, t.count ? num(t.count) + ' seen' : 'none seen', b);
      b.onclick = function () { selTech = t.id; render(); };
    });
    var lg = el('div', 'te-legend', null, body);
    [['h3', '200+ seen'], ['h2', '100+ seen'], ['h1', '1+ seen'], ['', 'none seen']].forEach(function (x) { var i = el('span', null, null, lg); el('i', 'sw ' + x[0], null, i); i.appendChild(document.createTextNode(' ' + x[1])); });
    var t = mat.techniques.filter(function (x) { return x.id === selTech; })[0] || mat.techniques[0];
    var g = el('div', 'te-detail', null, body);
    var a = el('div', 'te-dcard', null, g); el('b', 'te-dh', t.id + '  ' + t.name, a); el('small', null, 'Tactic: ' + t.tactic, a); el('p', null, t.plain, a);
    el('p', 'te-warn', 'WebGuard matched ' + num(t.count) + ' item' + (t.count === 1 ? '' : 's') + ' to this technique in the last ' + mat.window_hours + ' hours.', a);
    var lk = el('a', 'te-btn', 'Open ATT&CK page ↗', a); lk.href = t.url; lk.target = '_blank'; lk.rel = 'noopener noreferrer';
    var e = el('div', 'te-dcard', null, g); el('b', 'te-dh', 'Evidence from your data', e);
    if (!t.count) el('p', 'te-empty', 'Nothing seen for this technique.', e);
    t.paths.forEach(function (p) { el('div', 'te-ev', p.count + ' × ' + p.path + '  →  ' + p.status, e); });
    if (t.answered_ok) el('p', 'te-bad', t.answered_ok + ' of them got a normal answer (200 or redirect). That does not prove anything leaked: check those pages.', e);
    t.top_ips.forEach(function (x) { var r = el('div', 'te-ev', null, e); r.appendChild(document.createTextNode(x.ip + ' (' + x.count + ') ')); if (x.label) badge(x.label, r); });
    t.domains.forEach(function (d) { el('div', 'te-ev', 'Third-party domain: ' + d, e); });
    var w = el('div', 'te-dcard', null, g); el('b', 'te-dh', 'What to do', w);
    t.todo.forEach(function (x, i) { el('div', 'te-todo', (i + 1) + '  ' + x, w); });
    el('p', 'te-note', mat.note + ' Updated ' + mat.updated_utc + '.', body);
  }

  /* ---------- Providers ---------- */
  function drawProv() {
    if (detErr) { el('p', 'te-empty', 'Providers could not be loaded: ' + detErr, body); return; }
    if (!det) { el('p', 'te-empty', 'Loading…', body); return; }
    el('p', 'te-lead', 'Feodo Tracker and CISA KEV need no key. URLhaus and ThreatFox need your free abuse.ch key (urlhaus_key.txt). Key providers are opt-in: a provider is used only if you paste its key into its key file and restart WebGuard. When a provider is on, the IP addresses and domains found in your logs and scans are sent to that provider for a lookup. Private addresses are never sent. WebGuard never contacts the flagged address itself.', body);
    var g = el('div', 'te-pgrid', null, body);
    det.feeds.forEach(function (f) {
      var c = el('div', 'te-pcard', null, g); el('b', null, f.name, c);
      el('span', 'te-st ' + (f.status === 'online' ? 'on' : 'off'), '● ' + (f.status === 'online' ? 'Online · ' + num(f.records) + ' records' : 'Not working'), c);
      if (f.description) el('small', null, f.description, c); if (f.error) el('small', 'te-bad', f.error, c);
    });
    det.providers.forEach(function (p) {
      var c = el('div', 'te-pcard', null, g); el('b', null, p.name, c);
      el('span', 'te-st ' + (p.state === 'on' ? 'on' : p.state === 'problem' ? 'bad' : 'off'), '● ' + (p.state === 'on' ? 'On' : p.state === 'problem' ? 'Needs attention' : 'Not set up'), c);
      el('small', null, p.note, c); el('small', null, 'Checks: ' + p.kinds.join(' and ') + ' · key file: ' + p.key_file, c);
      var lk = el('a', 'te-link', 'Get a free key ↗', c); lk.href = p.signup; lk.target = '_blank'; lk.rel = 'noopener noreferrer';
    });
    el('p', 'te-note', 'Keep key files private: do not include them in a zip or screenshot you share.', body);
  }

  function render() {
    TABS.forEach(function (t) { btns[t[0]].setAttribute('aria-selected', t[0] === tab ? 'true' : 'false'); btns[t[0]].classList.toggle('is-on', t[0] === tab); });
    body.textContent = '';
    (tab === 'det' ? drawDet : tab === 'map' ? drawMap : tab === 'att' ? drawAttack : drawProv)();
  }
  function loadDet() { return getJson('/api/ti/detections').then(function (d) { det = d; detErr = null; }).catch(function (e) { detErr = e.message; }).then(function () { if (tab === 'det' || tab === 'prov') render(); schedulePending(); }); }
  function loadMatrix() { return getJson('/api/ti/attack-matrix').then(function (d) { mat = d; matErr = null; }).catch(function (e) { matErr = e.message; }).then(function () { if (tab === 'att') render(); }); }
  function loadOsint() {
    return getJson('/api/ti/osint-live').then(function (d) {
      prevKeys = null; if (osint) { prevKeys = {}; osint.items.forEach(function (r) { prevKeys[r.source + '|' + r.indicator] = 1; }); }
      osint = d; osintErr = null; osintAt = Date.now();
    }).catch(function (e) { osintErr = e.message; }).then(function () { if (tab === 'map') render(); });
  }
  function schedulePending() { clearTimeout(timers.p); if (det && det.indicators.some(function (d) { return d.pending; })) timers.p = setTimeout(function () { if (visible()) loadDet(); else schedulePending(); }, 10000); }
  setInterval(function () { if (!visible()) return; if (tab === 'map') loadOsint(); else if (tab === 'att') loadMatrix(); else loadDet(); }, 60000);
  setInterval(function () { if (visible() && tab === 'map') { tickCountdown(); if (osint && Date.now() - osintAt >= (osint.refresh_seconds || 30) * 1000) loadOsint(); } }, 1000);
  new MutationObserver(function () { if (visible() && !panel.dataset.te) { panel.dataset.te = '1'; loadDet(); } }).observe(panel, { attributes: true, attributeFilter: ['class'] });
  render(); if (visible()) { panel.dataset.te = '1'; loadDet(); }
})();

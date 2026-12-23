// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 5.7.0 - Global Threat Intelligence: tabs, attacks-on-your-sites summary and scanner results.
   Read-only. Uses only existing local endpoints: /api/attack-logs/live,
   /api/health-grades, /api/threat-intel/fusion and /api/threat-intel/correlations.
   Everything shown is real data or an honest empty state; nothing is simulated. All text is inserted with textContent. */
(function () {
  'use strict';
  var panel = document.getElementById('threatIntelPanel');
  if (!panel) return;
    var secs = Array.prototype.slice.call(panel.querySelectorAll(':scope > .gt-sec'));   // 01 overview, 02 landscape, 03 sources, 04 IOC, 05 analytics
  var feedIps = new Map();   // ip -> {category, source}
  var attack = null;

  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function num(n) { return (n || 0).toLocaleString(); }
  function getJson(url) { return fetch(url, { cache: 'no-store' }).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); }); }
  function cleanIp(v) { v = String(v || '').trim(); var m = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/.exec(v); return m ? m[1] : v; }

  /* ---------- tabs ---------- */
  var TABS = [['overview', 'Overview map', [0, 1]], ['sites', 'Your sites', ['sites']], ['ioc', 'IOC search', [3]], ['analytics', 'Analytics', [4]], ['csf', 'CSF action plan', [5]], ['sources', 'Sources', [2]]];
  var sitesSec = el('section', 'gt-sec gt-sites', null, null);
  sitesSec.setAttribute('aria-labelledby', 'gtSitesT');
  var bar = el('div', 'gt-tabs', null, null); bar.setAttribute('role', 'tablist');
  var tabBtns = {};
  function show(id) {
    TABS.forEach(function (t) {
      var on = t[0] === id; tabBtns[t[0]].setAttribute('aria-selected', on ? 'true' : 'false'); tabBtns[t[0]].classList.toggle('is-on', on);
      t[2].forEach(function (i) { var s = i === 'sites' ? sitesSec : secs[i]; if (s) s.hidden = !on; });
    });
    try { sessionStorage.setItem('wg_gti_tab', id); } catch (e) { /* storage may be blocked */ }
    if (id === 'overview') window.dispatchEvent(new Event('resize'));
  }
  TABS.forEach(function (t) {
    var b = el('button', 'gt-tab', t[1], bar); b.type = 'button'; b.setAttribute('role', 'tab'); b.id = 'gtTab-' + t[0];
    b.addEventListener('click', function () { show(t[0]); }); tabBtns[t[0]] = b;
  });
  var ctx = panel.querySelector('.gt-context');
  panel.insertBefore(bar, ctx ? ctx.nextSibling : secs[0]);
  panel.insertBefore(sitesSec, secs[3]);
  sitesSec.hidden = true;

  /* ---------- KPI card ---------- */
  var kpis = panel.querySelector('.gt-kpis');
  var kAtk = el('article', 'gt-kpi gt-kpi-atk', null, kpis);
  el('small', null, 'Attacks on your sites (last hour)', kAtk);
  var kAtkN = el('strong', null, '—', kAtk); kAtkN.id = 'gtiAttackHour';

  /* ---------- Your sites tab ---------- */
  var hd = el('header', 'gt-sechead', null, sitesSec); var hdd = el('div', null, null, hd);
  el('span', 'gt-idx', '06', hdd); var h3 = el('h3', null, 'Your sites', hdd); h3.id = 'gtSitesT';
  var sitesPill = el('span', 'gt-pill gt-pill-mute', 'WAITING', hd);
  var grid = el('div', 'gt-sites-grid', null, sitesSec);
  function card(title, sub) { var c = el('div', 'gt-card', null, grid); var h = el('div', 'gt-cardhead', null, c); var d = el('div', null, null, h); el('b', null, title, d); if (sub) el('small', null, sub, d); return el('div', 'gt-cardbody', null, c); }
  var bodySeen = card('Seen attacking you', 'Feed indicators that also appear in your own attack logs (last hour)');
  var bodyMatch = card('Your sites against the feeds', 'Public IPs your monitors resolve to, compared with Feodo Tracker');
  var bodyGrade = card('Scanner results', 'Latest grade per site from stored scans and monitors');
  var bodyCty = card('Where attacks came from', 'Last hour, approximate IP location');
  var evCard = el('div', 'gt-card gt-evcard', null, sitesSec);
  var evh = el('div', 'gt-cardhead', null, evCard); var evd = el('div', null, null, evh);
  el('b', null, 'Live attack feed', evd); el('small', null, 'Newest first, from your own access logs. Click an IP to open it in Investigate.', evd);
  var evBody = el('div', 'gt-evlist', null, evCard);
  el('p', 'gt-note', 'An attack-like request is a pattern match in your access logs (probe, injection, scan), not proof of a breach. A match with a threat feed is an indicator for review. WebGuard never contacts or blocks an attacker.', sitesSec);

  function empty(body, text) { body.textContent = ''; el('p', 'gt-empty', text, body); }

  function renderSeen() {
    var ev = (attack && attack.events) || [], counts = {};
    ev.forEach(function (e) { counts[e.ip] = (counts[e.ip] || 0) + 1; });
    (attack && attack.top_ips || []).forEach(function (t) { counts[t.ip] = Math.max(counts[t.ip] || 0, t.count); });
    var hits = Object.keys(counts).filter(function (ip) { return feedIps.has(ip); });
    bodySeen.textContent = '';
    if (!attack || attack.enabled === false) { empty(bodySeen, 'Attack-log monitoring is not enabled, so nothing can be matched.'); return hits.length; }
    if (!feedIps.size) { empty(bodySeen, 'Threat feeds are not loaded yet, so nothing can be matched.'); return 0; }
    if (!hits.length) { var p = el('p', 'gt-ok', '✓ No feed indicator matches an IP seen in your logs.', bodySeen); el('p', 'gt-note', 'Checked ' + num(Object.keys(counts).length) + ' source IPs against ' + num(feedIps.size) + ' feed IPs (feeds keep the newest 2,000 records per source).', bodySeen); return 0; }
    hits.sort(function (a, b) { return counts[b] - counts[a]; }).forEach(function (ip) {
      var f = feedIps.get(ip), row = el('div', 'gt-hit', null, bodySeen);
      el('b', 'gt-hit-ip', ip, row); el('span', null, f.category + ' · ' + f.source, row); el('em', null, num(counts[ip]) + ' requests', row);
    });
    return hits.length;
  }

  function renderGrades(d) {
    bodyGrade.textContent = '';
    var sites = (d && d.sites) || [];
    if (!sites.length) { empty(bodyGrade, 'No scan or monitor data yet. Run a scan or add a monitor.'); return; }
    sites.forEach(function (s) {
      var row = el('div', 'gt-grade', null, bodyGrade);
      el('b', 'gt-g gt-g-' + String(s.grade || 'none').charAt(0).toLowerCase(), s.grade || '—', row);
      var m = el('div', null, null, row); el('span', 'gt-gsite', String(s.site || '').replace(/^https?:\/\//, ''), m); el('small', null, s.summary || '', m);
    });
  }

  function renderMatch(d) {
    bodyMatch.textContent = '';
    if (!d) { empty(bodyMatch, 'Not checked yet.'); return 0; }
    if (!d.monitored_targets) { empty(bodyMatch, 'No monitored sites yet. Add a website in Live Website Monitoring.'); return 0; }
    if (!d.match_count) { el('p', 'gt-ok', '✓ None of your ' + d.monitored_targets + ' monitored site(s) resolve to a Feodo Tracker botnet IP.', bodyMatch); el('p', 'gt-note', 'Checked ' + d.checked_utc + '. ' + d.disclaimer, bodyMatch); return 0; }
    d.matches.forEach(function (m) { var row = el('div', 'gt-hit', null, bodyMatch); el('b', 'gt-hit-ip', m.ip, row); el('span', null, m.url || 'monitored site', row); });
    el('p', 'gt-note', d.disclaimer, bodyMatch);
    return d.match_count;
  }

  function renderCountries() {
    bodyCty.textContent = '';
    var list = (attack && attack.top_countries) || [];
    if (!list.length) { empty(bodyCty, attack && attack.enabled === false ? 'Attack-log monitoring is not enabled.' : 'No located attack requests in the last hour.'); return; }
    var max = Math.max.apply(null, list.map(function (c) { return c.count; }));
    list.forEach(function (c) { var r = el('div', 'gt-cty', null, bodyCty); el('b', null, c.country, r); el('span', null, num(c.count), r); var i = el('i', null, null, r); i.style.width = (c.count / max * 100) + '%'; });
  }

  function renderEvents() {
    evBody.textContent = '';
    var ev = ((attack && attack.events) || []).slice().sort(function (a, b) { return b.ts - a.ts; }).slice(0, 25);
    if (!ev.length) { el('p', 'gt-empty', attack && attack.enabled === false ? 'Attack-log monitoring is not enabled. Enable it in Settings to see live requests here.' : 'No attack-like requests recorded yet.', evBody); return; }
    ev.forEach(function (e) {
      var r = el('div', 'gt-ev sev-' + (e.severity || 'low'), null, evBody);
      el('time', null, new Date(e.ts * 1000).toISOString().slice(11, 19) + ' UTC', r);
      var ip = el('button', 'gt-link gt-evip', e.ip, r); ip.type = 'button'; ip.dataset.ip = e.ip;
      el('span', 'gt-evtype', (e.types || []).join(', '), r);
      el('span', 'gt-evpath', String(e.path || '').slice(0, 90), r);
      if (feedIps.has(e.ip)) el('em', 'gt-evflag', 'IN THREAT FEED', r);
    });
  }
  evBody.addEventListener('click', function (e) {
    var b = e.target.closest('.gt-evip'); if (!b) return;
    if (window.WG && typeof window.WG.investigate === 'function') window.WG.investigate(b.dataset.ip);   // same pivot the IOC table uses
  });

  var lastMatch = null, lastGrades = null;
  function renderAll() {
    var seen = renderSeen(), matches = renderMatch(lastMatch);
    renderGrades(lastGrades); renderCountries(); renderEvents();
    var hour = attack ? attack.last_hour : null;
    kAtkN.textContent = hour == null ? '—' : num(hour);
    kAtkN.classList.toggle('is-bad', !!hour);
    var total = seen + matches;
    sitesPill.textContent = total ? total + ' MATCH' + (total > 1 ? 'ES' : '') : (attack && attack.enabled !== false ? 'NO MATCHES' : 'LOGS OFF');
    sitesPill.className = 'gt-pill ' + (total ? 'is-bad' : 'is-ok');
  }

  function loadAttack() {
    return getJson('/api/attack-logs/live?since=0').then(function (d) { attack = d; })
      .catch(function () { attack = null; });
  }
  function loadGrades() { return getJson('/api/health-grades').then(function (d) { lastGrades = d; }).catch(function () { lastGrades = null; }); }
  function loadFeeds() {
    return getJson('/api/threat-intel/fusion').then(function (d) {
      feedIps = new Map(); (d.records || []).forEach(function (r) { if (r.type === 'IPv4' || r.type === 'IPv6') feedIps.set(cleanIp(r.indicator), { category: r.category, source: r.source }); });
    }).catch(function () { /* feeds offline: matching shows its own empty state */ });
  }
  function loadMatch() { return getJson('/api/threat-intel/correlations').then(function (d) { lastMatch = d; }).catch(function () { lastMatch = null; }); }

  var busy = false;
  function fast() { if (busy) return; busy = true; loadAttack().then(renderAll).then(function () { busy = false; }, function () { busy = false; }); }
  function slow() { Promise.all([loadFeeds(), loadGrades(), loadMatch()]).then(function () { return loadAttack(); }).then(renderAll); }
  var rb = document.getElementById('threatRefresh'); if (rb) rb.addEventListener('click', slow);

  var start = 'overview'; try { start = sessionStorage.getItem('wg_gti_tab') || 'overview'; } catch (e) { /* ignore */ }
  show(tabBtns[start] ? start : 'overview');
  slow(); setInterval(fast, 15000); setInterval(slow, 300000);
})();

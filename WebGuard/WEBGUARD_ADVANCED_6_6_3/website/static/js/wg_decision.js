// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.15: decision features for the Overview.
   1. "Needs attention now" card (from the existing, explainable incident queue)   2. Overview / Analyst / Report views
   3. one-click pivot: any public IP or domain in a table can be sent to Investigate   4. (freshness badges live in wg_freshness.js)
   Read-only: only GET requests to existing endpoints; all text is inserted with textContent. */
(function () {
  'use strict';
  var L = window.WGLogic, F = window.WGFresh;
  var main = document.querySelector('main');
  if (!L || !F || !main) return;
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function WG() { return window.WG || {}; }
  function utc() { return new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'; }

  /* ---------- 1. Needs attention now ---------- */
  var queue = null, queueFailed = false;
  function loadQueue() {
    return fetch('/api/incidents/queue', { cache: 'no-store' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(function (d) { queue = d; queueFailed = false; }, function () { queueFailed = true; })
      .then(function () { renderAttention(); if (document.body.classList.contains('wg-report')) buildReport(); document.dispatchEvent(new CustomEvent('wg:queue')); });
  }
  var SNOOZE_KEY = 'wgSnooze', showHidden = false, actionMsg = '';
  function readSnooze() { try { return JSON.parse(localStorage.getItem(SNOOZE_KEY) || '{}') || {}; } catch (e) { return {}; } }
  function writeSnooze(m) { try { localStorage.setItem(SNOOZE_KEY, JSON.stringify(m)); } catch (e) { } }
  function changed() { renderAttention(); if (document.body.classList.contains('wg-report')) buildReport(); document.dispatchEvent(new CustomEvent('wg:queue')); }
  /* acknowledge = the server's "assigned" status, resolve = "resolved", reopen = "open" (all stored by WebGuard, see /api/incidents/status) */
  function setStatus(key, status) {
    return fetch('/api/incidents/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: key, status: status }) })
      .then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); })
      .then(function () { actionMsg = ''; return loadQueue(); }, function (e) { actionMsg = 'Could not update the item: ' + e.message; renderAttention(); });
  }
  function snooze(key, on) { var m = readSnooze(); if (on) m[key] = Date.now() + 24 * 3600 * 1000; else delete m[key]; writeSnooze(m); changed(); }
  function btn(parent, label, cls, fn, aria) { var b = el('button', cls || 'secondary', label, parent); b.type = 'button'; b.onclick = fn; if (aria) b.setAttribute('aria-label', label + ': ' + aria); return b; }
  function hhmm(ms) { return new Date(ms).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }); }

  function itemEl(parent, it, mode, until) {
    var li = el('li', 'wg-attn-item' + (mode === 'open' ? '' : ' wg-attn-dim'), null, parent);
    var row = el('div', 'wg-attn-row', null, li);
    el('span', 'wg-sev sev-' + String(it.severity || 'Low'), String(it.severity || 'Low'), row);
    el('strong', null, it.title || 'Finding', row);
    el('small', 'muted', (it.site ? ' · ' + it.site : '') + ((it.count || 1) > 1 ? ' · ' + it.count + ' occurrences' : ''), row);
    if (mode === 'acked') el('span', 'wg-chip', 'Acknowledged', row);
    if (mode === 'snoozed') el('span', 'wg-chip', 'Snoozed until ' + hhmm(until), row);
    var why = it.reasons || [];
    if (why.length) el('p', 'wg-why', 'Why: ' + why[0], li);
    if (mode === 'open') {
      if (why.length > 1) el('p', 'wg-why wg-more', 'Also: ' + why.slice(1).join(' · '), li);
      el('p', 'wg-more muted', 'Score ' + (it.score != null ? it.score : '?') + '/100 · source ' + (it.source || '?') + (it.since ? ' · since ' + it.since : ''), li);
      el('p', 'wg-next', 'Suggested next step: ' + L.nextStep(it), li);
    }
    var acts = el('div', 'wg-attn-actions', null, li), host = L.isPublicTarget(it.site), t = it.title || 'finding';
    if (mode === 'open') {
      if (host) btn(acts, 'Investigate ' + host, null, function () { WG().investigate && WG().investigate(host); });
      btn(acts, 'Acknowledge', 'secondary', function () { setStatus(it.key, 'assigned'); }, t);
      btn(acts, 'Snooze 24 h', 'secondary', function () { snooze(it.key, true); }, t);
      btn(acts, 'Resolve', 'secondary', function () { setStatus(it.key, 'resolved'); }, t).title = 'Marks it resolved in the WebGuard queue. Use after you have fixed and checked it.';
      btn(acts, 'Open in Incidents', 'secondary', function () { WG().goTo && WG().goTo('incidentQueuePanel'); });
    } else if (mode === 'acked') {
      btn(acts, 'Reopen', 'secondary', function () { setStatus(it.key, 'open'); }, t);
      btn(acts, 'Resolve', 'secondary', function () { setStatus(it.key, 'resolved'); }, t);
    } else {
      btn(acts, 'Wake now', 'secondary', function () { snooze(it.key, false); }, t);
    }
    return li;
  }

  function renderAttention() {
    var box = $('wgAttention'); if (!box) return;
    box.textContent = '';
    var head = el('div', 'wg-attn-head', null, box);
    var t = el('div', null, null, head);
    el('h2', null, 'Needs attention now', t).id = 'wgAttnTitle';
    el('p', 'muted wg-attn-sub', 'The most urgent open items from the incident queue, ranked by triage score. Next steps are general guidance, not a diagnosis.', t);
    head.appendChild(F.makeBadge(['/api/incidents/queue'], 300, 'Incident queue'));

    if (queueFailed && !queue) { el('p', 'muted', 'The incident queue could not be loaded. Check that the WebGuard server is running.', box); return; }
    var all = queue && Array.isArray(queue.items) ? queue.items : [], now = Date.now();
    var sn = L.pruneSnoozes(readSnooze(), now, all.map(function (i) { return i.key; }));
    if (queue && JSON.stringify(sn) !== JSON.stringify(readSnooze())) writeSnooze(sn);
    var part = L.partitionAttention(all, sn, now, 5);
    if (actionMsg) el('p', 'wg-attn-msg', actionMsg, box).setAttribute('role', 'alert');

    if (!part.shown.length) {
      el('p', 'wg-attn-empty', part.acked.length || part.snoozed.length ? 'Nothing open needs attention right now.' : 'Nothing needs attention right now. This only reflects the monitors, scans and logs WebGuard has data for.', box);
    } else {
      el('p', 'muted wg-attn-count', 'Showing ' + part.shown.length + ' of ' + part.open.length + ' open item' + (part.open.length === 1 ? '' : 's') + '.', box);
      var ol = el('ol', 'wg-attn-list', null, box);
      part.shown.forEach(function (it) { itemEl(ol, it, 'open'); });
    }
    var hid = part.acked.length + part.snoozed.length;
    if (hid) {
      var bar = el('p', 'muted wg-attn-hidden', null, box);
      bar.append(part.acked.length + ' acknowledged · ' + part.snoozed.length + ' snoozed (snoozes are kept in this browser) ');
      var tg = el('button', 'secondary wg-link', showHidden ? 'Hide' : 'Show', bar); tg.type = 'button'; tg.setAttribute('aria-expanded', String(showHidden));
      tg.onclick = function () { showHidden = !showHidden; renderAttention(); };
      if (showHidden) {
        var ol2 = el('ol', 'wg-attn-list', null, box);
        part.acked.forEach(function (it) { itemEl(ol2, it, 'acked'); });
        part.snoozed.forEach(function (it) { itemEl(ol2, it, 'snoozed', sn[it.key]); });
      }
    }
  }

  /* ---------- 2. views ---------- */
  var VIEWS = ['overview', 'analyst', 'report'], view = 'overview';
  function setView(v, opts) {
    if (VIEWS.indexOf(v) < 0) v = 'overview'; view = v;
    document.body.classList.toggle('wg-analyst', v === 'analyst');
    document.body.classList.toggle('wg-report', v === 'report');
    document.querySelectorAll('#wgViews button').forEach(function (b) { var on = b.dataset.view === v; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
    var rep = $('wgReport'); if (rep) rep.style.display = v === 'report' ? 'block' : 'none';
    if (v === 'analyst') document.querySelectorAll('main details').forEach(function (d) { d.open = true; });
    if (v === 'report') { buildReport(); window.scrollTo(0, 0); }
    if (v !== 'report' && WG().show && !(opts && opts.init)) WG().show('overview');
    try { localStorage.setItem('wgView', v === 'report' ? 'overview' : v); } catch (e) { }   // never reopen straight into the report
    syncNav();
  }
  /* sidebar entries "Analyst" and "Report": highlighted while that view is active (the Overview entry steps aside) */
  function syncNav() {
    document.querySelectorAll('.wg-view-tab').forEach(function (b) { var on = b.dataset.view === view; b.classList.toggle('on', on); b.setAttribute('aria-selected', String(on)); });
    if (view !== 'overview') { var o = document.querySelector('.wg-tab[data-tab="overview"]'); if (o) { o.classList.remove('on'); o.setAttribute('aria-selected', 'false'); } }
  }

  function buildReport() {
    var r = $('wgReport'); if (!r) return; r.textContent = '';
    var d = window.WG_DATA || {}, sc = WG().computeScore ? WG().computeScore(d.ov, d.atk) : { score: null, reason: 'Not available.' };
    var gr = sc.score != null && WG().grade ? WG().grade(sc.score)[0] : null;

    var bar = el('div', 'wg-report-bar no-print', null, r);
    function btn(label, cls, fn, tip) { var b = el('button', cls || null, label, bar); b.type = 'button'; if (tip) b.title = tip; b.onclick = fn; return b; }
    btn('Download PDF', null, function () { window.print(); }, 'Opens the print window: choose Save as PDF');
    btn('Download HTML', 'secondary', function () { dlHtml(r); });
    btn('Download CSV', 'secondary', function () { dlCsv(r); });
    btn('Schedule', 'secondary', function () { var p = $('wgSchedPanel'); if (p) p.hidden = !p.hidden; });
    btn('Back to dashboard', 'secondary', function () { setView('overview'); });
    schedulePanel(r);

    var head = el('div', 'wg-report-head', null, r);
    var hl = el('span', 'wg-report-logo', null, head); hl.innerHTML = DOG_SVG;
    var ht = el('div', 'wg-report-headtext', null, head);
    el('p', 'wg-report-eyebrow', 'CyberDog WebGuard', ht);
    el('h1', null, 'Security summary report', ht);
    el('p', 'wg-report-meta', 'Generated ' + utc() + ' · from the data currently loaded in this browser', ht);
    var tg0 = d.ov && Array.isArray(d.ov.targets) ? d.ov.targets : null, tl0 = tg0 ? tg0.map(function (t) { return t.tls_days; }).filter(function (x) { return typeof x === 'number'; }) : [];
    var tiles = el('div', 'wg-report-tiles', null, r);
    [['Posture score', sc.score == null ? '—' : sc.score + ' / 100', sc.score == null ? 'No score yet' : 'Grade ' + gr],
     ['Monitored sites', tg0 ? String(tg0.length) : '—', tg0 ? 'in this report' : 'unavailable'],
     ['Open alerts', d.ov ? String((d.ov.active_alerts || []).length) : '—', 'site monitors'],
     ['Attack-like requests', d.atk && d.atk.enabled ? String(d.atk.last_hour || 0) : '—', d.atk && d.atk.enabled ? 'last hour' : 'no access log'],
     ['Soonest certificate', tl0.length ? Math.min.apply(null, tl0) + ' days' : '—', tl0.length ? 'until expiry' : 'no certificate data']
    ].forEach(function (t) { var c = el('div', 'wg-report-tile', null, tiles); el('small', null, t[0], c); el('b', null, t[1], c); el('span', null, t[2], c); });

    el('h2', null, 'Posture', r);
    el('p', null, sc.score == null ? (sc.reason || 'No score yet.') : 'Posture score ' + sc.score + ' / 100 (' + gr + '). Points are deducted only for live monitor and attack-log issues.', r);
    if (sc.why && sc.why.length) { var ul = el('ul', null, null, r); sc.why.forEach(function (w) { el('li', null, w.label + ': -' + w.pts, ul); }); }

    el('h2', null, 'Key figures', r);
    var targets = d.ov && Array.isArray(d.ov.targets) ? d.ov.targets : null, tls = targets ? targets.map(function (t) { return t.tls_days; }).filter(function (x) { return typeof x === 'number'; }) : [];
    table(r, ['Measure', 'Value'], [
      ['Monitored sites', targets ? String(targets.length) : 'Unavailable'],
      ['Open monitor alerts', d.ov ? String((d.ov.active_alerts || []).length) : 'Unavailable'],
      ['Attack-like requests, last hour', d.atk ? (d.atk.enabled ? String(d.atk.last_hour || 0) : 'No access log connected') : 'Unavailable'],
      ['Soonest certificate expiry', tls.length ? Math.min.apply(null, tls) + ' days' : 'No certificate data']
    ]);

    el('h2', null, 'Needs attention', r);
    var part = L.partitionAttention(queue && queue.items, L.pruneSnoozes(readSnooze(), Date.now()), Date.now(), 8), top = part.shown;
    if (!top.length) el('p', null, queueFailed && !queue ? 'The incident queue could not be loaded.' : 'No open items in the incident queue.', r);
    else table(r, ['#', 'Severity', 'Finding', 'Site', 'Suggested next step'], top.map(function (it, i) { return [String(i + 1), String(it.severity || ''), it.title || '', it.site || '', L.nextStep(it)]; }));

    if (part.acked.length || part.snoozed.length) el('p', 'wg-report-note', part.acked.length + ' acknowledged and ' + part.snoozed.length + ' snoozed item(s) are not listed (snoozes are stored in the browser that made this report).', r);
    if (window.WGBlock && window.WGBlock.data()) {
      var bl = window.WGBlock.data(), c = bl.counts, hh = bl.hits;
      el('h2', null, 'Block list (marking only)', r);
      el('p', null, c.total ? c.total + ' listed (' + c.ip + ' IP, ' + c.cidr + ' network, ' + c.domain + ' website). ' + (hh.requests_1h ? hh.requests_1h + ' attack-like request(s) from ' + hh.sources_1h + ' listed source(s) in the last hour.' : 'No attack-like requests from listed sources in the last hour.') + ' WebGuard does not block anything; the list only highlights and counts.' : 'No entries. Nothing is marked.', r);
    }
    if (window.WGCsf && window.WGCsf.data()) {
      var cs = window.WGCsf.data();
      el('h2', null, 'NIST CSF 2.0 coverage of WebGuard', r);
      table(r, ['Function', 'Rating', 'Supported', 'Partly', 'Not covered'], cs.functions.map(function (f) { return [f.name + ' (' + f.id + ')', f.label, String(f.counts.supported), String(f.counts.partial), String(f.counts.none)]; }));
      el('p', 'wg-report-note', cs.disclaimer, r);
    }
    el('h2', null, 'Data freshness', r);
    table(r, ['Source', 'Status'], F.snapshot().map(function (s) { return [s.source, s.text]; }));

    el('h2', null, 'Basis and limits', r);
    el('p', 'wg-report-note', 'Scores and rankings are triage aids, not proof of compromise. Suggested next steps are general guidance. Threat-feed matches are investigation leads: hosting location is not attacker nationality, and shared hosting, CDNs and VPNs can mislead. WebGuard does not contact or block any source IP. Event data is held in memory and is lost when the application restarts.', r);
  }

  /* ---------- report downloads and schedule ---------- */
  /* CyberDog mascot with its colours written into the drawing, so it also shows in the PDF and in the downloaded HTML */
  var DOG_SVG = '<svg viewBox="0 0 120 120" width="64" height="64" role="img" aria-label="CyberDog logo" xmlns="http://www.w3.org/2000/svg" fill="none" stroke="#3dffb0" stroke-width="4" stroke-linejoin="round"><path d="M60 4 L110 32 V88 L60 116 L10 88 V32 Z" fill="#082d47"/><path d="M60 12 L102 36 V84 L60 108 L18 84 V36 Z" stroke-opacity=".45" stroke-width="2"/><path d="M38 34 L82 34 L88 46 L88 66 L78 80 L60 88 L42 80 L32 66 L32 46 Z" fill="#0b3a5b"/><path d="M32 40 L20 48 L22 74 L34 68"/><path d="M88 40 L100 48 L98 74 L86 68"/><path d="M40 52 L56 56 L54 62 L42 60 Z M80 52 L64 56 L66 62 L78 60 Z" fill="#3dffb0" stroke="none"/><path d="M54 72 L66 72 L62 80 L58 80 Z" fill="#3dffb0" stroke="none"/></svg>';
  var SCHED_KEY = 'wg-report-schedule';
  function stamp() { var n = new Date(), p = function (x) { return String(x).padStart(2, '0'); }; return n.getFullYear() + '-' + p(n.getMonth() + 1) + '-' + p(n.getDate()); }
  function saveFile(text, type, ext) {
    var a = document.createElement('a'), u = URL.createObjectURL(new Blob([text], { type: type + ';charset=utf-8' }));
    a.href = u; a.download = 'webguard-report-' + stamp() + '.' + ext; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 1000);
  }
  var REPORT_CSS = 'body{margin:0;background:#eef1f6;font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif;color:#111827}.sheet{max-width:860px;margin:24px auto;background:#fff;padding:34px;border-radius:10px}' +
    '.wg-report-head{display:flex;align-items:center;gap:18px;background:#0b3a5b;color:#fff;border-radius:10px;padding:22px 26px;-webkit-print-color-adjust:exact;print-color-adjust:exact}.wg-report-logo svg{display:block;width:64px;height:64px}.wg-report-head p{margin:0;color:#cfe3f3;font-size:13px}.wg-report-head h1{margin:4px 0;font-size:28px;color:#fff}' +
    '.wg-report-tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:16px 0}.wg-report-tile{border:1px solid #d9e0ea;border-radius:8px;padding:10px}.wg-report-tile small{display:block;color:#6b7280;font-size:11px}.wg-report-tile b{font-size:20px}.wg-report-tile span{display:block;color:#6b7280;font-size:11px}' +
    'h2{color:#0b3a5b;font-size:17px;border-bottom:1px solid #d9e0ea;padding-bottom:4px;margin-top:26px}table{width:100%;border-collapse:collapse;font-size:13px}th{background:#eef2f8;text-align:left;padding:7px 8px;color:#374151}td{padding:7px 8px;border-top:1px solid #e5e7eb}.wg-report-note{color:#6b7280;font-size:12px}';
  function dlHtml(r) {
    var c = r.cloneNode(true); c.querySelectorAll('.no-print').forEach(function (n) { n.remove(); });
    saveFile('<!doctype html><html lang="en"><meta charset="utf-8"><title>CyberDog WebGuard security report ' + stamp() + '</title><style>' + REPORT_CSS + '</style><body><div class="sheet">' + c.innerHTML + '</div></body></html>', 'text/html', 'html');
  }
  function csvCell(v) { v = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }
  function dlCsv(r) {
    var out = [csvCell('CyberDog WebGuard security report') + ',' + csvCell(utc())];
    r.querySelectorAll('.wg-report-tablewrap').forEach(function (w) {
      var h = w.previousElementSibling; out.push(''); out.push(csvCell(h && h.tagName === 'H2' ? h.textContent : 'Table'));
      w.querySelectorAll('tr').forEach(function (tr) { out.push(Array.prototype.map.call(tr.children, function (c) { return csvCell(c.textContent); }).join(',')); });
    });
    saveFile('\ufeff' + out.join('\r\n'), 'text/csv', 'csv');
  }
  function readSched() { try { return JSON.parse(localStorage.getItem(SCHED_KEY) || 'null'); } catch (e) { return null; } }
  function schedText(x) { return x ? 'Reminder saved: ' + ({ daily: 'every day', weekly: 'every ' + ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][x.day], monthly: 'on the 1st of each month' }[x.freq] || '') + ' at ' + x.time + '.' : 'No reminder saved yet.'; }
  function nextStart(x) {
    var parts = x.time.split(':'), n = new Date(), i, c;
    for (i = 0; i < 40; i++) { c = new Date(n.getFullYear(), n.getMonth(), n.getDate() + i, +parts[0], +parts[1], 0);
      if (c <= n) continue; if (x.freq === 'daily' || (x.freq === 'weekly' && c.getDay() === +x.day) || (x.freq === 'monthly' && c.getDate() === 1)) return c; }
    return n;
  }
  function ics(x) {
    var p = function (v) { return String(v).padStart(2, '0'); }, f = function (d) { return d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + 'T' + p(d.getHours()) + p(d.getMinutes()) + '00'; };
    var rule = x.freq === 'daily' ? 'FREQ=DAILY' : x.freq === 'weekly' ? 'FREQ=WEEKLY;BYDAY=' + ['SU', 'MO', 'TU', 'WE', 'TH', 'FR', 'SA'][x.day] : 'FREQ=MONTHLY;BYMONTHDAY=1';
    return ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//CyberDog WebGuard//Report reminder//EN', 'BEGIN:VEVENT', 'UID:wg-report-' + Date.now() + '@webguard.local',
      'DTSTAMP:' + new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z/, 'Z'), 'DTSTART:' + f(nextStart(x)), 'RRULE:' + rule, 'SUMMARY:Download the WebGuard security report',
      'DESCRIPTION:Open WebGuard (' + location.origin + ') and use Report > Download PDF\\, HTML or CSV.', 'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:WebGuard report', 'TRIGGER:-PT10M', 'END:VALARM', 'END:VEVENT', 'END:VCALENDAR'].join('\r\n');
  }
  function schedulePanel(r) {
    var pn = el('section', 'wg-sched no-print', null, r); pn.id = 'wgSchedPanel'; pn.hidden = true;
    el('h3', null, 'Schedule this report', pn);
    el('p', null, 'WebGuard runs in your browser, so it cannot email or save reports while closed. Save a reminder here and add it to your calendar: it repeats on your schedule and tells you to open WebGuard and download the report.', pn);
    var row = el('div', 'wg-sched-row', null, pn), cur = readSched() || { freq: 'weekly', day: 1, time: '09:00' };
    function field(label, node) { var l = el('label', null, null, row); el('span', null, label, l); l.appendChild(node); return node; }
    var fq = field('Repeat', el('select')); [['daily', 'Every day'], ['weekly', 'Every week'], ['monthly', '1st of each month']].forEach(function (o) { var op = el('option', null, o[1], fq); op.value = o[0]; }); fq.value = cur.freq;
    var dy = field('Day', el('select')); ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'].forEach(function (n, i) { var op = el('option', null, n, dy); op.value = i; }); dy.value = cur.day;
    var tm = field('Time', el('input')); tm.type = 'time'; tm.value = cur.time;
    var st = el('p', 'wg-sched-status', schedText(readSched()), pn); st.setAttribute('role', 'status');
    function val() { return { freq: fq.value, day: +dy.value, time: tm.value || '09:00' }; }
    function sync() { dy.parentNode.style.display = fq.value === 'weekly' ? '' : 'none'; } fq.onchange = sync; sync();
    var a = el('div', 'wg-sched-actions', null, pn);
    var sv = el('button', null, 'Save reminder', a); sv.type = 'button'; sv.onclick = function () { var x = val(); try { localStorage.setItem(SCHED_KEY, JSON.stringify(x)); st.textContent = schedText(x); } catch (e) { st.textContent = 'This browser blocked saving. Use the calendar file instead.'; } };
    var ic = el('button', 'secondary', 'Add to calendar (.ics)', a); ic.type = 'button'; ic.onclick = function () { saveFile(ics(val()), 'text/calendar', 'ics'); };
  }
  function table(parent, heads, rows) {
    var w = el('div', 'wg-report-tablewrap', null, parent), t = el('table', null, null, w), tr = el('tr', null, null, el('thead', null, null, t));
    heads.forEach(function (h) { el('th', null, h, tr); });
    var tb = el('tbody', null, null, t);
    rows.forEach(function (row) { var x = el('tr', null, null, tb); row.forEach(function (c) { el('td', null, c, x); }); });
  }

  /* ---------- 3. one-click pivot to Investigate ---------- */
  function decorate() {
    var inv = $('investigationPanel');
    main.querySelectorAll('td:not([data-pivot]), .tf-ip:not([data-pivot])').forEach(function (n) {
      n.dataset.pivot = '1';
      var rep = $('wgReport');
      if ((inv && inv.contains(n)) || (rep && rep.contains(n)) || n.children.length) return;
      var t = (n.textContent || '').trim();
      if (!t || t.length > 64 || /\s/.test(t) || !L.isPublicTarget(t)) return;
      n.classList.add('wg-pivot'); n.setAttribute('role', 'link'); n.tabIndex = 0; n.title = 'Investigate ' + t;
    });
  }
  function pivot(n) { var h = L.isPublicTarget(n.textContent); if (h && WG().investigate) WG().investigate(h); }
  document.addEventListener('click', function (e) { var n = e.target.closest && e.target.closest('.wg-pivot'); if (n && !e.target.closest('a,button')) pivot(n); });
  document.addEventListener('keydown', function (e) { if ((e.key === 'Enter' || e.key === ' ') && e.target.classList && e.target.classList.contains('wg-pivot')) { e.preventDefault(); pivot(e.target); } });
  var queued = false;   // re-decorate before the next paint so the links do not flicker when a table is redrawn
  new MutationObserver(function () { if (queued) return; queued = true; requestAnimationFrame(function () { queued = false; decorate(); }); }).observe(main, { childList: true, subtree: true });

  /* ---------- start ---------- */
  document.querySelectorAll('#wgViews button').forEach(function (b) { b.onclick = function () { setView(b.dataset.view); }; });
  document.querySelectorAll('.wg-view-tab').forEach(function (b) { b.onclick = function () { setView(b.dataset.view); }; });   // replaces the generic tab handler from modern.js
  var saved = 'overview'; try { saved = localStorage.getItem('wgView') || 'overview'; } catch (e) { }
  setView(saved === 'analyst' ? 'analyst' : 'overview', { init: true });
  renderAttention(); loadQueue(); decorate();
  setInterval(function () { if (!document.hidden) loadQueue(); }, 60000);
  document.addEventListener('wg:data', function () { if (view === 'report') buildReport(); });
  document.addEventListener('wg:blocklist', function () { if (view === 'report') buildReport(); });
  document.addEventListener('wg:csf', function () { if (view === 'report') buildReport(); });
  window.WGDecision = { setView: setView, refresh: loadQueue, queue: function () { return queue; } };
})();

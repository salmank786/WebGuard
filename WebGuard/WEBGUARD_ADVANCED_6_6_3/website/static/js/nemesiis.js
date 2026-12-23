// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.19: NemesIIS (CVE-2026-142748) checks on the Incidents tab.
   - Log check: runs the heuristics over the IIS W3C logs already configured under Live Attacks (the server picks the files).
   - Your sites (3.21): which monitored or scanned sites look like IIS / ASP.NET, from saved headers (no requests sent).
   - Host check: w3wp.exe child processes and, on Windows, the KB numbers you enter. Only the computer running WebGuard is checked.
   Read-only: nothing is changed, blocked or patched. All text is inserted with textContent. */
(function () {
  'use strict';
  var panel = document.getElementById('nemesiisPanel');
  if (!panel) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function api(path) {
    return fetch(path, { cache: 'no-store' }).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); });
  }
  function table(parent, heads, rows) {
    var w = el('div', 'tablewrap', null, parent), t = el('table', null, null, w), tr = el('tr', null, null, el('thead', null, null, t)), tb = el('tbody', null, null, t);
    heads.forEach(function (h) { el('th', null, h, tr); });
    rows.forEach(function (r) { var row = el('tr', r.cls || null, null, tb); r.cells.forEach(function (c, i) { el('td', i === r.mono ? 'wg-bl-value' : null, c, row); }); });
  }
  var ui = {};

  function build() {
    panel.textContent = '';
    var head = el('div', 'wg-bl-head', null, panel), t = el('div', null, null, head);
    el('h2', null, 'NemesIIS check (CVE-2026-142748)', t).id = 'nmTitle';
    el('p', 'muted', 'Looks for NemesIIS-style probing in your own IIS logs and for signs on this computer. A match is a lead to check, not proof of exploitation. The fix is Microsoft’s .NET Framework security update.', t);

    el('h3', null, 'Your sites', panel);
    el('p', 'muted', 'Which sites look like IIS / ASP.NET, from headers WebGuard already saved. No requests are sent.', panel);
    var f0 = el('div', 'wg-bl-form', null, panel);
    ui.expBtn = el('button', 'secondary', 'Refresh', f0); ui.expBtn.type = 'button'; ui.expBtn.onclick = runExposure;
    ui.expMsg = el('p', 'wg-bl-msg', '', panel); ui.expMsg.setAttribute('role', 'status');
    ui.expOut = el('div', null, null, panel);

    el('h3', null, 'IIS logs', panel);
    var f1 = el('div', 'wg-bl-form', null, panel), lab = el('label', null, 'Sensitivity ', f1);
    ui.th = el('select', null, null, lab); ui.th.setAttribute('aria-label', 'Alert threshold');
    [['2', 'More alerts (score 2+)'], ['3', 'Balanced (score 3+)'], ['4', 'Fewer alerts (score 4+)']].forEach(function (o) { var x = el('option', null, o[1], ui.th); x.value = o[0]; });
    ui.th.value = '3';
    ui.logBtn = el('button', null, 'Check IIS logs', f1); ui.logBtn.type = 'button';
    ui.dl = el('a', 'wg-bl-dl hidden', 'Download report (.md)', f1); ui.dl.href = '/api/nemesiis/report'; ui.dl.setAttribute('download', '');
    ui.logMsg = el('p', 'wg-bl-msg', '', panel); ui.logMsg.setAttribute('role', 'status');
    ui.logOut = el('div', null, null, panel);

    el('h3', null, 'This computer', panel);
    var f2 = el('div', 'wg-bl-form', null, panel);
    ui.kb = el('input', null, null, f2); ui.kb.placeholder = 'KB number(s) of the .NET update, e.g. KB5012345 (Windows only, optional)';
    ui.kb.setAttribute('aria-label', 'KB numbers to look for'); ui.kb.maxLength = 120;
    ui.hostBtn = el('button', 'secondary', 'Check this computer', f2); ui.hostBtn.type = 'button';
    ui.hostMsg = el('p', 'wg-bl-msg', '', panel); ui.hostMsg.setAttribute('role', 'status');
    ui.hostOut = el('div', null, null, panel);

    ui.logBtn.onclick = runLogs;
    ui.hostBtn.onclick = runHost;
    ui.kb.addEventListener('keydown', function (e) { if (e.key === 'Enter') runHost(); });
  }

  function runLogs() {
    ui.logBtn.disabled = true; ui.logMsg.dataset.state = ''; ui.logMsg.textContent = 'Reading IIS logs…'; ui.logOut.textContent = '';
    api('/api/nemesiis/logs?threshold=' + encodeURIComponent(ui.th.value)).then(function (d) {
      if (!d.ran) { ui.logMsg.dataset.state = 'bad'; ui.logMsg.textContent = d.message; ui.dl.classList.add('hidden'); return; }
      var c = d.counts, s = d.stats;
      ui.logMsg.dataset.state = c.HIGH ? 'bad' : 'ok';
      ui.logMsg.textContent = s.rows + ' requests in ' + d.files.length + ' IIS log file' + (d.files.length === 1 ? '' : 's') + ': ' +
        (d.alerts.length ? (c.HIGH + c.MEDIUM + c.LOW) + ' suspicious (' + c.HIGH + ' high, ' + c.MEDIUM + ' medium, ' + c.LOW + ' low).' : 'nothing suspicious at this sensitivity.') +
        (s.malformed ? ' ' + s.malformed + ' unreadable line' + (s.malformed === 1 ? '' : 's') + ' skipped.' : '');
      ui.dl.classList.remove('hidden');
      if (d.alerts.length) {
        table(ui.logOut, ['Time (UTC)', 'Source', 'Request', 'Status', 'Score', 'Why'], d.alerts.map(function (a) {
          return { cls: a.severity === 'HIGH' ? 'wg-bl-hot' : null, mono: 2,
                   cells: [a.timestamp.replace('T', ' ').replace('Z', ''), a.client_ip, a.method + ' ' + a.uri_stem.slice(0, 160), a.status, a.score + ' (' + a.severity.toLowerCase() + ')', a.hits.map(function (h) { return h.rule; }).join(', ')] };
        }));
        if (d.truncated) el('p', 'muted wg-bl-note', 'Showing the highest-scoring ' + d.alerts.length + '. The report download has the summary for all.', ui.logOut);
      }
      var notes = 'Only the newest ' + d.max_mb_per_file + ' MB of each file is read.';
      if (d.skipped.length) notes += ' Skipped (not IIS W3C): ' + d.skipped.map(function (f) { return f.file; }).join(', ') + '.';
      el('p', 'muted wg-bl-note', notes + ' ' + d.note, ui.logOut);
    }, function (e) { ui.logMsg.dataset.state = 'bad'; ui.logMsg.textContent = e.message; }).then(function () { ui.logBtn.disabled = false; });
  }

  function runHost() {
    ui.hostBtn.disabled = true; ui.hostMsg.dataset.state = ''; ui.hostMsg.textContent = 'Checking this computer…'; ui.hostOut.textContent = '';
    api('/api/nemesiis/host?kb=' + encodeURIComponent(ui.kb.value.trim())).then(function (d) {
      var p = d.patch, parts = [];
      if (d.psutil_missing) parts.push('Process check unavailable: install psutil (pip install psutil).');
      else parts.push(d.processes.length ? d.processes.length + ' unexpected process' + (d.processes.length === 1 ? '' : 'es') + ' under w3wp.exe (' + d.process_high + ' high).' : 'No unexpected processes under w3wp.exe.');
      parts.push({ PATCH_PRESENT: 'Update found: ' + (p.matched || []).join(', ') + '.', NOT_FOUND: 'None of those KBs are installed. ' + (p.detail || ''),
                   UNKNOWN: 'Update status unknown: ' + (p.detail || '') + '.', NOT_CHECKED: p.detail }[p.status] || p.status);
      ui.hostMsg.dataset.state = (d.process_high || p.status === 'NOT_FOUND') ? 'bad' : 'ok';
      ui.hostMsg.textContent = parts.join(' ');
      if (d.processes && d.processes.length) {
        table(ui.hostOut, ['Severity', 'Process', 'PID', 'w3wp PID', 'Command line'], d.processes.map(function (r) {
          return { cls: r.severity === 'HIGH' ? 'wg-bl-hot' : null, mono: 4, cells: [r.severity.toLowerCase(), r.child_name, String(r.child_pid), String(r.w3wp_pid), r.cmdline || '—'] };
        }));
      }
      el('p', 'muted wg-bl-note', d.note, ui.hostOut);
    }, function (e) { ui.hostMsg.dataset.state = 'bad'; ui.hostMsg.textContent = e.message; }).then(function () { ui.hostBtn.disabled = false; });
  }

  var EXP_CHIP = { likely: 'ls-bad', possible: 'ls-warn', hidden: 'ls-none', unknown: 'ls-none', not_iis: 'ls-ok' };
  function runExposure() {
    ui.expBtn.disabled = true; ui.expOut.textContent = '';
    api('/api/nemesiis/exposure').then(function (d) {
      var c = d.counts;
      if (!d.total) { ui.expMsg.dataset.state = ''; ui.expMsg.textContent = 'No sites yet. Scan or monitor a site first.'; return; }
      ui.expMsg.dataset.state = c.likely ? 'bad' : (c.possible ? '' : 'ok');
      ui.expMsg.textContent = d.total + ' site' + (d.total === 1 ? '' : 's') + ': ' + c.likely + ' likely IIS / ASP.NET, ' + c.possible + ' possibly, ' + (c.hidden + c.unknown) + ' unknown or hidden, ' + c.not_iis + ' not IIS.';
      var list = el('div', 'ls-list', null, ui.expOut);
      d.sites.forEach(function (r) {
        var row = el('div', 'ls-row', null, list), info = el('div', 'ls-info', null, row);
        el('p', 'ls-name', r.site, info);
        if (r.evidence.length) el('p', 'ls-path', r.evidence.join(' · '), info);
        el('p', 'muted ls-hint', r.advice + ' (from ' + r.sources.join(' + ') + (r.seen_utc ? ', ' + r.seen_utc.slice(0, 16).replace('T', ' ') : '') + ')', info);
        el('span', 'ls-chip ' + EXP_CHIP[r.verdict], r.label, el('div', 'ls-act', null, row));
      });
      el('p', 'muted wg-bl-note', d.note, ui.expOut);
    }, function (e) { ui.expMsg.dataset.state = 'bad'; ui.expMsg.textContent = e.message; }).then(function () { ui.expBtn.disabled = false; });
  }

  build();
  runExposure();
})();

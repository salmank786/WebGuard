// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.15: data freshness. Loaded BEFORE the other scripts so it can record every GET /api/* request (time and success).
   Read-only: it never changes a request or a response. Badges show "Updated 2 min ago", "Stale" or "Refresh failed". */
(function () {
  'use strict';
  var L = window.WGLogic; if (!L || !window.fetch) return;
  var reg = {};                                    // path -> {lastOk, lastFail, status}
  var badges = [];                                 // {el, paths:[...], stale}
  function pathOf(u) { try { var x = new URL(u, location.href); return x.origin === location.origin ? x.pathname : null; } catch (e) { return null; } }
  function record(p, ok, status) {
    var r = reg[p] || (reg[p] = {}); r.status = status;
    if (ok) r.lastOk = Date.now(); else r.lastFail = Date.now();
    schedule();
  }
  var orig = window.fetch.bind(window);
  window.fetch = function (input, init) {
    var url = typeof input === 'string' ? input : (input && input.url) || '', method = String((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    var p = pathOf(url);
    if (method !== 'GET' || !p || p.indexOf('/api/') !== 0) return orig(input, init);
    return orig(input, init).then(function (r) { record(p, r.ok, r.status); return r; }, function (e) { record(p, false, 0); throw e; });
  };

  function stateFor(paths, stale) { return L.worst(paths.map(function (p) { return L.freshState(reg[p], Date.now(), stale); })); }
  function paint(b) {
    var s = stateFor(b.paths, b.stale);
    b.el.textContent = L.freshText(s); b.el.dataset.state = s.state;
    b.el.title = 'Source: ' + b.label + '. ' + (s.state === 'failed' ? 'The latest refresh did not succeed, so the figures may be out of date.' : s.state === 'stale' ? 'No fresh data for longer than expected.' : 'Checked from this browser.');
  }
  var pending = false;
  function schedule() { if (pending) return; pending = true; setTimeout(function () { pending = false; badges.forEach(paint); }, 200); }
  setInterval(function () { badges.forEach(paint); }, 15000);

  function makeBadge(paths, stale, label) {
    var el = document.createElement('span'); el.className = 'wg-fresh'; el.setAttribute('role', 'status');
    var b = { el: el, paths: paths, stale: stale, label: label }; badges.push(b); paint(b); return el;
  }

  /* panel id -> sources [paths], seconds before "stale", label */
  var PANELS = {
    threatIntelPanel: [['/api/threat-intel/overview', '/api/threat-intel/fusion'], 900, 'Public threat feeds'],
    sourceIntelPanel: [['/api/threat-intel/source-correlations'], 900, 'Feed correlation'],
    correlationPanel: [['/api/threat-intel/correlations'], 900, 'Feed correlation'],
    incidentQueuePanel: [['/api/incidents/queue'], 300, 'Incident queue'],
    socOverview: [['/api/attack-logs/live'], 120, 'Access logs'],
    atkPanel: [['/api/attack-logs/live'], 120, 'Access logs'],
    monitorPanel: [['/api/monitor/overview'], 180, 'Site monitors'],
    certificatePanel: [['/api/monitor/overview'], 180, 'Site monitors']
  };
  function attach() {
    Object.keys(PANELS).forEach(function (id) {
      var panel = document.getElementById(id); if (!panel || panel.querySelector('.wg-fresh')) return;
      var h = panel.querySelector('h2') || panel.querySelector('h3'); if (!h) return;
      var cfg = PANELS[id]; h.appendChild(makeBadge(cfg[0], cfg[1], cfg[2]));
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', attach); else attach();
  window.addEventListener('load', attach);

  window.WGFresh = {
    makeBadge: makeBadge,
    snapshot: function () {            // for the printable report
      var rows = [['Site monitors', ['/api/monitor/overview'], 180], ['Access logs', ['/api/attack-logs/live'], 120], ['Incident queue', ['/api/incidents/queue'], 300], ['Public threat feeds', ['/api/threat-intel/overview', '/api/threat-intel/fusion'], 900]];
      return rows.map(function (r) { var s = stateFor(r[1], r[2]); return { source: r[0], state: s.state, text: L.freshText(s) }; });
    }
  };
})();

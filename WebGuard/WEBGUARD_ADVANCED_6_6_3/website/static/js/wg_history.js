// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.17: history kept in THIS browser only (localStorage), nothing is sent anywhere.
   1. "Since your last visit": compares now with the state saved at the end of the previous visit.
   2. Posture score trend: one sample every 10 minutes while the dashboard is open, kept for 7 days, drawn next to the score. */
(function () {
  'use strict';
  var L = window.WGLogic; if (!L) return;
  var K_VISIT = 'wgVisit', K_SCORE = 'wgScoreHist', MIN_GAP = 10 * 60 * 1000, KEEP = 7 * 24 * 3600 * 1000, WINDOW = 24 * 3600 * 1000;
  function rd(k) { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch (e) { return null; } }
  function wr(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } }
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  var NS = 'http://www.w3.org/2000/svg';

  function score() {
    var d = window.WG_DATA, g = window.WG;
    try { if (d && d.ov && g && g.computeScore) { var r = g.computeScore(d.ov, d.atk); return typeof r.score === 'number' ? r.score : null; } } catch (e) { }
    return null;
  }

  /* ---------- 1. since your last visit ---------- */
  var baseline = rd(K_VISIT), cur = null;
  function snapshot() {
    var q = window.WGDecision && window.WGDecision.queue && window.WGDecision.queue(), d = window.WG_DATA;
    if (!q || !Array.isArray(q.items) || !d) return null;
    return {
      t: Date.now(), score: score(), sites: d.ov && Array.isArray(d.ov.targets) ? d.ov.targets.length : null,
      open: L.dedupeByKey(q.items).filter(function (i) { return String(i.status || 'open') === 'open'; }).slice(0, 300).map(function (i) { return { k: i.key, title: i.title || 'Finding', sev: i.severity || '' }; })
    };
  }
  function line(parent, text, cls) { return el('li', cls || null, text, parent); }
  function renderChanges() {
    var box = document.getElementById('wgChanges'); if (!box) return;
    cur = snapshot(); if (!cur) return;
    var d = L.diffSnapshots(baseline, cur);
    box.textContent = '';
    var head = el('div', 'wg-chg-head', null, box), t = el('div', null, null, head);
    el('h2', null, 'Since your last visit', t).id = 'wgChgTitle';
    el('p', 'muted wg-chg-sub', d.first ? 'First visit in this browser.' : 'Compared with ' + L.ageLabel(d.ageSec) + '. Kept in this browser only.', t);
    if (!d.first && !d.same) { var b = el('button', 'secondary', 'Mark as seen', head); b.type = 'button'; b.onclick = function () { baseline = cur; wr(K_VISIT, cur); renderChanges(); }; }
    if (d.first) { el('p', null, 'Changes will appear here the next time you open WebGuard.', box); return; }
    if (d.same) { el('p', 'wg-attn-empty', 'No changes since your last visit.', box); return; }
    var ul = el('ul', 'wg-chg-list', null, box);
    if (d.newItems.length) {
      var high = d.newItems.filter(function (o) { return /^(high|critical)$/i.test(o.sev); }).length;
      var li = line(ul, d.newItems.length + ' new open item' + (d.newItems.length === 1 ? '' : 's') + (high ? ' (' + high + ' High)' : '') + ': ', 'wg-chg-new');
      li.append(d.newItems.slice(0, 3).map(function (o) { return o.title; }).join('; ') + (d.newItems.length > 3 ? '; and ' + (d.newItems.length - 3) + ' more' : ''));
    }
    if (d.goneItems.length) line(ul, d.goneItems.length + ' item' + (d.goneItems.length === 1 ? '' : 's') + ' no longer open (acknowledged, resolved or gone).', 'wg-chg-gone');
    if (d.scoreDelta) line(ul, 'Posture score ' + baseline.score + ' → ' + cur.score + ' (' + (d.scoreDelta > 0 ? 'up ' : 'down ') + Math.abs(d.scoreDelta) + ').', d.scoreDelta > 0 ? 'wg-chg-gone' : 'wg-chg-new');
    if (d.siteDelta) line(ul, 'Monitored sites ' + baseline.sites + ' → ' + cur.sites + '.');
  }
  function save() { if (cur) wr(K_VISIT, cur); }
  document.addEventListener('visibilitychange', function () { if (document.hidden) save(); });
  window.addEventListener('pagehide', save);
  setInterval(save, 120000);

  /* ---------- 2. posture score trend ---------- */
  var trendBox = null;
  function mountTrend() {
    if (trendBox) return trendBox;
    var anchor = document.getElementById('wbSub'); if (!anchor) return null;
    trendBox = el('div', 'wg-trend'); trendBox.id = 'wgScoreTrend'; anchor.after(trendBox); return trendBox;
  }
  function renderTrend() {
    var box = mountTrend(); if (!box) return;
    var now = Date.now(), s = score(), list = rd(K_SCORE) || [];
    if (s != null) { var next = L.appendSample(list, now, s, MIN_GAP, KEEP); if (next.length !== list.length || (next[next.length - 1] || {}).t !== (list[list.length - 1] || {}).t) wr(K_SCORE, next); list = next; }
    var sum = L.trendSummary(list, now, WINDOW);
    box.textContent = '';
    if (!sum.enough) { el('small', 'muted', 'Score trend appears after the dashboard has been open for a while (a point every 10 minutes, kept 7 days in this browser).', box); return; }
    var W = 220, H = 40, lo = sum.min - 2, hi = Math.max(sum.max + 2, lo + 6), t0 = sum.pts[0].t, t1 = sum.pts[sum.pts.length - 1].t || t0 + 1;
    var pts = sum.pts.map(function (p) { return [(p.t - t0) / Math.max(1, t1 - t0) * (W - 6) + 3, H - 4 - (p.score - lo) / (hi - lo) * (H - 8)]; });
    var svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H); svg.setAttribute('class', 'wg-spark'); svg.setAttribute('role', 'img');
    var d = L.smoothPath(pts), path = document.createElementNS(NS, 'path'); path.setAttribute('d', d); path.setAttribute('class', 'wg-spark-line'); svg.appendChild(path);
    var last = pts[pts.length - 1], dot = document.createElementNS(NS, 'circle'); dot.setAttribute('cx', last[0]); dot.setAttribute('cy', last[1]); dot.setAttribute('r', 3); dot.setAttribute('class', 'wg-spark-dot'); svg.appendChild(dot);
    var txt = 'Last 24 h: ' + (sum.delta === 0 ? 'no change' : (sum.delta > 0 ? 'up ' : 'down ') + Math.abs(sum.delta)) + ' (low ' + sum.min + ', high ' + sum.max + ').';
    svg.setAttribute('aria-label', 'Posture score trend. ' + txt);
    box.append(svg); el('small', sum.delta < 0 ? 'wg-trend-down' : 'muted', txt, box);
  }

  document.addEventListener('wg:queue', renderChanges);
  document.addEventListener('wg:data', function () { renderTrend(); renderChanges(); });
  renderTrend();
})();

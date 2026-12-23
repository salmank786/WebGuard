// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 5.5.0: built-in world map for Global Threat Intelligence.
   Replaces the Plotly choropleth. Needs wg_world_data.js (geometry); no network, no third-party library.
   Input is the existing /api/threat-intel/overview figure data. Feed text is only ever set with textContent. */
(function () {
  'use strict';
  var NS = 'http://www.w3.org/2000/svg';
  var LOW = [38, 56, 84], HIGH = [34, 225, 255];

  function el(tag, attrs, parent, ns) {
    var n = ns === false ? document.createElement(tag) : document.createElementNS(NS, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }
  function div(cls, parent, text) {
    var n = document.createElement('div');
    n.className = cls;
    if (text != null) n.textContent = text;
    if (parent) parent.appendChild(n);
    return n;
  }
  function unesc(s) {
    return String(s == null ? '' : s).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#x27;|&#39;/g, "'").replace(/&amp;/g, '&');
  }
  function ramp(t) {
    var c = [0, 1, 2].map(function (i) { return Math.round(LOW[i] + (HIGH[i] - LOW[i]) * t); });
    return 'rgb(' + c.join(',') + ')';
  }
  function project(W, lat, lon) {
    var l = lon * Math.PI / 180, p = lat * Math.PI / 180, p2 = p * p, p4 = p2 * p2;
    var x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)));
    var y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)));
    return [W.w / 2 + x * W.k, W.h / 2 - y * W.k];
  }
  function parseHover(t) {
    var parts = unesc(t).split('<br>'), name = (parts[0] || '').replace(/<\/?b>/g, '');
    var m = /(\d+)/.exec(parts[1] || ''), cats = [];
    for (var i = 2; i < parts.length; i++) {
      parts[i].split(/, (?=[^,]*: \d+(?:,|$))/).forEach(function (seg) {
        var j = seg.lastIndexOf(': ');
        if (j > 0) cats.push([seg.slice(0, j), parseInt(seg.slice(j + 2), 10) || 0]);
      });
    }
    return { name: name, n: m ? parseInt(m[1], 10) : 0, cats: cats };
  }
  function nameOf(cc) {
    var W = window.WG_WORLD, up = String(cc || '').toUpperCase();
    if (!W) return up;
    for (var k in W.names) if (W.names[k][0] === up) return W.names[k][1];
    return up;
  }

  function render(host, traces) {
    var W = window.WG_WORLD;
    if (!host) return { rows: [], points: 0 };
    host.textContent = '';
    if (!W) { div('gt-empty', host, 'Map geometry did not load. Reload WebGuard.'); return { rows: [], points: 0 }; }

    // ---- read the figure
    var rows = [], pts = [];
    (traces || []).forEach(function (t) {
      if (t.type === 'choropleth') {
        (t.locations || []).forEach(function (iso, i) {
          var h = parseHover((t.text || [])[i]);
          var n = h.n || Math.round(Math.pow(10, (t.z || [])[i] || 0));
          var nm = h.name || (W.names[iso] ? W.names[iso][1] : iso);
          rows.push({ iso3: iso, iso2: W.names[iso] ? W.names[iso][0] : '', name: nm, n: n, cats: h.cats });
        });
      } else if (t.type === 'scattergeo') {
        (t.lat || []).forEach(function (la, i) { if (la != null && t.lon[i] != null) pts.push([la, t.lon[i], unesc((t.text || [])[i])]); });
      }
    });
    rows.sort(function (a, b) { return b.n - a.n; });
    var max = rows.length ? rows[0].n : 1, min = rows.length ? rows[rows.length - 1].n : 1;
    function tOf(n) { return max === min ? 1 : 0.18 + 0.82 * (Math.log(n) - Math.log(min)) / (Math.log(max) - Math.log(min)); }

    // ---- structure
    var wrap = div('gt-wm', host);
    var svg = el('svg', { 'class': 'gt-wm-svg', viewBox: '0 0 ' + W.w + ' ' + W.h, role: 'img',
      'aria-label': rows.length ? 'World map of reported threat infrastructure: ' + rows.length + ' countries, ' + rows.reduce(function (s, r) { return s + r.n; }, 0) + ' indicators. The table beside the map lists the same figures.'
        : 'World map with no reported threat infrastructure yet.' }, wrap);
    el('path', { 'class': 'gt-wm-ocean', d: W.outline }, svg);
    el('path', { 'class': 'gt-wm-grat', d: W.grat }, svg);
    var land = el('g', { 'class': 'gt-wm-land' }, svg);
    for (var iso in W.paths) el('path', { d: W.paths[iso] }, land);
    var hot = el('g', { 'class': 'gt-wm-hot' }, svg);
    var byIso = {};
    rows.forEach(function (r) {
      byIso[r.iso3] = r;
      if (W.paths[r.iso3]) el('path', { d: W.paths[r.iso3], fill: ramp(tOf(r.n)), 'data-iso': r.iso3 }, hot);
    });
    var gp = el('g', { 'class': 'gt-wm-pts' }, svg);
    pts.forEach(function (p) {
      var xy = project(W, p[0], p[1]);
      var c = el('circle', { cx: xy[0].toFixed(1), cy: xy[1].toFixed(1), r: 2.4, 'data-pt': p[2] }, gp);
      c.setAttribute('data-base', '2.4');
    });
    var bub = el('g', { 'class': 'gt-wm-bub' }, svg);
    var bubbles = [];
    rows.forEach(function (r) {
      var c = W.ct[r.iso3];
      if (!c) return;
      var base = 4.5 + Math.sqrt(r.n) * 1.9;
      var b = el('circle', { cx: c[0], cy: c[1], r: base, tabindex: '0', 'data-iso': r.iso3, 'data-base': base.toFixed(2),
        'aria-label': r.name + ': ' + r.n + (r.n === 1 ? ' indicator' : ' indicators') }, bub);
      bubbles.push(b);
    });

    var pul = el('g', { 'class': 'gt-wm-pulse' }, svg);
    bubbles.forEach(function (b) { var c = el('circle', { cx: b.getAttribute('cx'), cy: b.getAttribute('cy'), r: b.getAttribute('data-base'), 'data-base': b.getAttribute('data-base') }, pul); c.setAttribute('class', 'gt-wm-ring'); });
    var labs = el('g', { 'class': 'gt-wm-labs' }, svg);
    rows.filter(function (r, i) { return i < 6 || r.iso3 === 'UKR'; }).forEach(function (r) {
      var c = W.ct[r.iso3]; if (!c) return;
      var t = el('text', { x: +c[0] + 9, y: +c[1] + 4, 'data-fs': '11' }, labs); t.textContent = r.name;
    });
    if (!rows.length) div('gt-wm-empty', wrap, 'No country-level indicators yet. Feeds are collected every 5 minutes.');

    // ---- legend, tools, tooltip
    var lg = div('gt-wm-legend', wrap);
    div('gt-wm-legend-t', lg, 'Indicators');
    div('gt-wm-ramp', lg);
    var lr = div('gt-wm-legend-r', lg);
    div('', lr, String(min)); div('', lr, String(max));
    var tools = div('gt-wm-tools', wrap);
    function tool(txt, label, fn) {
      var b = document.createElement('button');
      b.type = 'button'; b.textContent = txt; b.setAttribute('aria-label', label); b.title = label;
      b.addEventListener('click', fn); tools.appendChild(b);
    }
    var tip = div('gt-wm-tip', wrap); tip.hidden = true; tip.setAttribute('role', 'status');

    // ---- zoom and pan (viewBox)
    var vb = { x: 0, y: 0, w: W.w, h: W.h };
    function apply() {
      vb.w = Math.min(W.w, Math.max(W.w / 8, vb.w)); vb.h = vb.w * W.h / W.w;
      vb.x = Math.min(W.w - vb.w, Math.max(0, vb.x)); vb.y = Math.min(W.h - vb.h, Math.max(0, vb.y));
      svg.setAttribute('viewBox', [vb.x, vb.y, vb.w, vb.h].map(function (v) { return +v.toFixed(2); }).join(' '));
      var z = W.w / vb.w;
      svg.classList.toggle('is-zoomed', z > 1.01);
      [].forEach.call(svg.querySelectorAll('text[data-fs]'), function (t) { t.setAttribute('font-size', (11 / Math.sqrt(z)).toFixed(2)); });
      [].forEach.call(svg.querySelectorAll('circle[data-base]'), function (c) { c.setAttribute('r', (parseFloat(c.getAttribute('data-base')) / Math.sqrt(z)).toFixed(2)); });
    }
    function zoom(f, cx, cy) {
      var nw = Math.min(W.w, Math.max(W.w / 8, vb.w / f));
      cx = cx == null ? vb.x + vb.w / 2 : cx; cy = cy == null ? vb.y + vb.h / 2 : cy;
      var s = nw / vb.w; vb.x = cx - (cx - vb.x) * s; vb.y = cy - (cy - vb.y) * s; vb.w = nw; apply();
    }
    tool('+', 'Zoom in', function () { zoom(1.6); });
    tool('−', 'Zoom out', function () { zoom(1 / 1.6); });
    tool('↺', 'Reset map view', function () { vb = { x: 0, y: 0, w: W.w, h: W.h }; apply(); });
    svg.addEventListener('dblclick', function (e) {
      var r = svg.getBoundingClientRect();
      zoom(1.8, vb.x + (e.clientX - r.left) / r.width * vb.w, vb.y + (e.clientY - r.top) / r.height * vb.h);
    });
    var drag = null;
    svg.addEventListener('pointerdown', function (e) {
      if (vb.w >= W.w - 0.5) return;
      drag = { x: e.clientX, y: e.clientY, vx: vb.x, vy: vb.y };
      try { svg.setPointerCapture(e.pointerId); } catch (x) { /* ignore */ }
      svg.classList.add('is-drag');
    });
    svg.addEventListener('pointermove', function (e) {
      if (!drag) return;
      var r = svg.getBoundingClientRect();
      vb.x = drag.vx - (e.clientX - drag.x) / r.width * vb.w; vb.y = drag.vy - (e.clientY - drag.y) / r.height * vb.h; apply();
    });
    function endDrag() { drag = null; svg.classList.remove('is-drag'); }
    svg.addEventListener('pointerup', endDrag); svg.addEventListener('pointercancel', endDrag);

    // ---- tooltip
    function showTip(target, ev) {
      var iso = target.getAttribute('data-iso'), pt = target.getAttribute('data-pt');
      tip.textContent = '';
      if (iso && byIso[iso]) {
        var r = byIso[iso];
        div('gt-wm-tip-h', tip, r.name + (r.iso2 ? ' (' + r.iso2 + ')' : ''));
        div('gt-wm-tip-n', tip, r.n + (r.n === 1 ? ' indicator' : ' indicators'));
        r.cats.slice(0, 5).forEach(function (c) { div('gt-wm-tip-c', tip, c[0] + ': ' + c[1]); });
      } else if (pt) { div('gt-wm-tip-h', tip, pt); div('gt-wm-tip-c', tip, 'Geolocated IP address'); }
      else { tip.hidden = true; return; }
      tip.hidden = false;
      var wr = wrap.getBoundingClientRect(), pr = ev.clientX != null && ev.clientX ? { x: ev.clientX, y: ev.clientY } : (function () { var b = target.getBoundingClientRect(); return { x: b.left + b.width / 2, y: b.top }; })();
      var x = pr.x - wr.left + 14, y = pr.y - wr.top + 14;
      x = Math.max(6, Math.min(x, wr.width - tip.offsetWidth - 6)); y = Math.max(6, Math.min(y, wr.height - tip.offsetHeight - 6));
      tip.style.left = x + 'px'; tip.style.top = y + 'px';
    }
    function hit(e) { return e.target && e.target.closest ? e.target.closest('[data-iso],[data-pt]') : null; }
    svg.addEventListener('pointerover', function (e) { var t = hit(e); if (t) showTip(t, e); else tip.hidden = true; });
    svg.addEventListener('pointermove', function (e) { var t = hit(e); if (t && !drag) showTip(t, e); });
    svg.addEventListener('pointerleave', function () { tip.hidden = true; });
    svg.addEventListener('focusin', function (e) { var t = hit(e); if (t) showTip(t, e); });
    svg.addEventListener('focusout', function () { tip.hidden = true; });

    apply();
    return { rows: rows, points: pts.length };
  }

  window.WGMap = { render: render, nameOf: nameOf };
})();

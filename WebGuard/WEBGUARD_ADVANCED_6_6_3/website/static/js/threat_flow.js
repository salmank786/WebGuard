// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.13: live threat flow map for the Global Threat Intelligence panel.
   Draws /api/threat-intel/flow as an animated SVG. DOM is built with createElement/textContent (feed text is never parsed as HTML). */
(function () {
  'use strict';
  var host = document.getElementById('threatFlow');
  if (!host) return;
  var NS = 'http://www.w3.org/2000/svg', XL = 'http://www.w3.org/1999/xlink';
  var W = 2000, H = 1000;
  var COLORS = ['#38bdf8', '#818cf8', '#f59e0b', '#f87171'];
  // Motion follows WebGuard's own Display > Reduce motion switch. The device setting alone no longer hides the map's movement
  // (many Windows PCs have animations switched off system-wide); a Pause/Play button on the map lets anyone stop it.
  var appReduced = document.documentElement.getAttribute('data-motion') === 'reduced';
  var playing = !appReduced, reduce = !playing, raf = 0, comets = [];
  var busy = false;

  function $(id) { return document.getElementById(id); }
  function svg(tag, attrs, parent) {
    var n = document.createElementNS(NS, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }
  function html(tag, cls, text, parent) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    if (parent) parent.appendChild(n);
    return n;
  }
  function px(lat, lon) { return [(lon + 180) / 360 * W, (90 - lat) / 180 * H]; }
  function colorFor(cat) {
    var h = 0;
    for (var i = 0; i < cat.length; i++) h = (h * 31 + cat.charCodeAt(i)) >>> 0;
    return COLORS[h % COLORS.length];
  }

  var TAIL = 0.16;
  function frame(ts, still) {
    var host_ok = host.offsetParent !== null;
    if (!host_ok) return;
    comets.forEach(function (c) {
      var t = still ? 0.5 : ((ts / 1000) * c.speed + c.phase) % 1;
      var e = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;       // gentle ease in and out
      var at = e * c.len, from = Math.max(0, at - c.len * TAIL), pt = c.p.getPointAtLength(at);
      c.head.setAttribute('cx', pt.x.toFixed(1)); c.head.setAttribute('cy', pt.y.toFixed(1));
      c.tail.setAttribute('stroke-dasharray', (at - from).toFixed(1) + ' ' + (c.len * 2).toFixed(1));
      c.tail.setAttribute('stroke-dashoffset', (-from).toFixed(1));
      c.head.style.opacity = still ? 0.9 : Math.min(1, Math.min(t, 1 - t) * 8 + 0.15);
    });
  }
  function loop(ts) { frame(ts, false); raf = requestAnimationFrame(loop); }
  function start() { stop(); raf = requestAnimationFrame(loop); }
  function stop() { if (raf) cancelAnimationFrame(raf); raf = 0; }

  function render(d) {
    stop(); comets = [];
    host.textContent = '';
    var stage = html('div', 'tf-stage', null, host);
    var s = svg('svg', { viewBox: '0 20 ' + W + ' 810', role: 'img', 'aria-label': 'World map with animated arcs from the country hosting reported threat infrastructure to another country', preserveAspectRatio: 'xMidYMid meet' }, stage);
    svg('rect', { x: 0, y: 20, width: W, height: 810, 'class': 'tf-sea' }, s);
    svg('path', { d: window.WG_WORLD_PATH || '', 'class': 'tf-land' }, s);

    var hubs = d.hubs.map(function (h) { return px(h.lat, h.lon); });
    var arcs = svg('g', { 'class': 'tf-arcs' }, s), dots = svg('g', {}, s), moving = svg('g', {}, s);

    d.threats.forEach(function (t, i) {
      var a = px(t.lat, t.lon), b = hubs[t.dest];
      var dx = b[0] - a[0], dy = b[1] - a[1];
      var bend = 0.18 + (i % 5) * 0.04;
      var cx = (a[0] + b[0]) / 2 + dy * bend, cy = (a[1] + b[1]) / 2 - dx * bend;
      var path = 'M' + a[0].toFixed(1) + ',' + a[1].toFixed(1) + ' Q' + cx.toFixed(1) + ',' + cy.toFixed(1) + ' ' + b[0].toFixed(1) + ',' + b[1].toFixed(1);
      var color = colorFor(t.category), id = 'tfp' + i;
      svg('path', { d: path, id: id, 'class': 'tf-arc', stroke: color }, arcs);
      var dot = svg('circle', { cx: a[0].toFixed(1), cy: a[1].toFixed(1), r: 4, fill: color, 'class': 'tf-origin' }, dots);
      svg('title', {}, dot).textContent = t.ip + ' · ' + t.category + ' · ' + t.country + (t.exact ? '' : ' (country centre, approximate)');
      var tail = svg('path', { d: path, 'class': 'tf-tail', stroke: color }, moving);
      var head = svg('circle', { r: 4.2, fill: color, 'class': 'tf-head' }, moving);
      svg('title', {}, head).textContent = t.country + ' → ' + t.dest_country + ' · ' + t.ip + ' · ' + t.category;
      comets.push({ p: document.getElementById(id), tail: tail, head: head, len: 0, speed: 0.07 + (i % 7) * 0.012, phase: (i * 0.137) % 1 });
    });

    d.hubs.forEach(function (h, i) {
      var p = hubs[i];
      svg('circle', { cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: 7, 'class': 'tf-ring' }, s);
      var c = svg('circle', { cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: 5, 'class': 'tf-hub' }, s);
      svg('title', {}, c).textContent = h.name + ' (illustrative destination)';
      var lbl = svg('text', { x: (p[0] + 12).toFixed(1), y: (p[1] + 6).toFixed(1), 'class': 'tf-hublabel' }, s);
      lbl.textContent = h.name;
    });

    var ctl = html('button', 'secondary tf-play', playing ? 'Pause motion' : 'Play motion', stage);
    ctl.type = 'button';
    ctl.onclick = function () { playing = !playing; reduce = !playing; ctl.textContent = playing ? 'Pause motion' : 'Play motion'; if (playing) start(); else stop(); };
    comets.forEach(function (c) { c.len = c.p.getTotalLength(); });
    if (playing) start(); else frame(0.0, true);

    // side list
    var side = html('div', 'tf-side', null, host);
    html('div', 'tf-side-title', 'Recent indicators', side);
    var viewport = html('div', 'tf-list-view', null, side);
    var list = html('ol', 'tf-list' + (reduce ? '' : ' tf-scroll'), null, viewport);
    var rows = d.threats.slice().sort(function (a, b) { return a.ip < b.ip ? -1 : 1; });
    (reduce ? rows : rows.concat(rows)).forEach(function (t) {
      var li = html('li', 'tf-row', null, list);
      var dot = html('i', 'tf-dot', null, li);
      dot.style.background = colorFor(t.category);
      html('span', 'tf-ip', t.ip, li);
      html('span', 'tf-cat', t.category, li);
      html('span', 'tf-cc', (t.cc || '?') + '→' + (t.dest_cc || '?'), li);
    });
    if (!reduce) list.style.setProperty('--tf-dur', Math.max(20, rows.length * 1.5) + 's');

    var cats = {}, legend = html('div', 'tf-legend', null, side);
    d.threats.forEach(function (t) { cats[t.category] = (cats[t.category] || 0) + 1; });
    Object.keys(cats).sort(function (a, b) { return cats[b] - cats[a]; }).slice(0, 5).forEach(function (c) {
      var item = html('span', 'tf-leg', null, legend);
      var sw = html('i', 'tf-dot', null, item);
      sw.style.background = colorFor(c);
      item.appendChild(document.createTextNode(' ' + c + ' (' + cats[c] + ')'));
    });
  }

  function load() {
    if (busy) return;
    busy = true;
    var status = $('threatFlowStatus'), meta = $('threatFlowMeta');
    if (status) status.textContent = 'Loading threat flow…';
    var block = $('threatBlocklist') && $('threatBlocklist').checked ? '1' : '0';
    fetch('/api/threat-intel/flow?blocklist=' + block, { cache: 'no-store' })
      .then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Threat flow request failed'); return d; }); })
      .then(function (d) {
        render(d);
        if (meta) meta.textContent = d.shown + ' of ' + d.total_indicators + ' indicators shown · ' + d.countries + ' countries · updated ' + d.updated_utc;
        if (status) status.textContent = d.note + ((d.notes || []).length ? ' ' + d.notes.join(' | ') : '');
      })
      .catch(function (e) {
        host.textContent = '';
        if (status) status.textContent = 'Threat flow unavailable: ' + e.message + ' · Try again when Internet access is available.';
      })
      .then(function () { busy = false; });
  }

  var btn = $('threatRefresh'); if (btn) btn.addEventListener('click', load);
  var chk = $('threatBlocklist'); if (chk) chk.addEventListener('change', load);
  load();
  setInterval(load, 300000);
})();

// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 6.2.0 - dark / light / system theme.
   Dark is the original look and stays the default: light mode only defines extra colour variables (css/light.css) and never changes the dark rules.
   Loaded right after Plotly so charts can follow the theme. The choice is saved in this browser only. */
(function () {
  'use strict';
  var KEY = 'wg-mode', root = document.documentElement, mq = window.matchMedia ? matchMedia('(prefers-color-scheme: light)') : null, subs = [];
  function stored() { try { var v = localStorage.getItem(KEY); return v === 'light' || v === 'system' ? v : 'dark'; } catch (e) { return 'dark'; } }
  var mode = stored();
  function effective() { return mode === 'system' ? (mq && mq.matches ? 'light' : 'dark') : mode; }
  function apply() { root.setAttribute('data-mode', effective()); retheme(); subs.forEach(function (f) { try { f(mode, effective()); } catch (e) { } }); }
  function set(m) { if (m !== 'dark' && m !== 'light' && m !== 'system') return; mode = m; try { localStorage.setItem(KEY, m); } catch (e) { } apply(); }
  function cycle() { set(mode === 'dark' ? 'light' : mode === 'light' ? 'system' : 'dark'); }
  if (mq && mq.addEventListener) mq.addEventListener('change', function () { if (mode === 'system') apply(); });
  window.WGTheme = { get: function () { return mode; }, effective: effective, set: set, cycle: cycle, onChange: function (f) { subs.push(f); } };

  /* ---- Plotly follows the theme: layout colours are adjusted on the way in; the original arguments are kept so switching back is exact ---- */
  var seen = typeof WeakMap === 'function' ? new WeakMap() : null, P = window.Plotly;
  function isLightText(c) { var m = /^#([0-9a-f]{6})$/i.exec(String(c || '')); if (!m) return false; var n = parseInt(m[1], 16); return ((n >> 16) * .299 + ((n >> 8) & 255) * .587 + (n & 255) * .114) > 150; }
  function themedLayout(layout) {
    var l = JSON.parse(JSON.stringify(layout || {})); l.font = Object.assign({}, l.font, { color: '#1b2433' });
    Object.keys(l).forEach(function (k) {
      if (/^[xy]axis\d*$/.test(k)) l[k] = Object.assign({}, l[k], { gridcolor: 'rgba(15,25,45,.12)', linecolor: 'rgba(15,25,45,.35)', zerolinecolor: 'rgba(15,25,45,.25)', tickfont: Object.assign({}, l[k] && l[k].tickfont, { color: '#394357' }) });
    });
    if (l.legend) l.legend = Object.assign({}, l.legend, { font: Object.assign({}, l.legend.font, { color: '#1b2433' }) });
    if (l.geo) l.geo = Object.assign({}, l.geo, { bgcolor: 'rgba(0,0,0,0)', landcolor: '#dde5f0', oceancolor: '#f3f6fb', lakecolor: '#f3f6fb', coastlinecolor: '#8fa0b8', countrycolor: '#aebbd0', subunitcolor: '#aebbd0' });
    if (l.paper_bgcolor && isLightText(l.paper_bgcolor) === false && /^#0|^#1/i.test(l.paper_bgcolor)) l.paper_bgcolor = 'rgba(0,0,0,0)';
    if (l.plot_bgcolor && /^#0|^#1/i.test(l.plot_bgcolor)) l.plot_bgcolor = 'rgba(0,0,0,0)';
    return l;
  }
  function themedData(data) {
    if (!Array.isArray(data)) return data;
    return data.map(function (t) { if (t && t.textfont && isLightText(t.textfont.color)) { var c = Object.assign({}, t); c.textfont = Object.assign({}, t.textfont, { color: '#1b2433' }); return c; } return t; });
  }
  function wrap(name) {
    if (!P || !P[name] || P[name].__wg) return;
    var orig = P[name].bind(P);
    P[name] = function (gd, data, layout, config) {
      var el = typeof gd === 'string' ? document.getElementById(gd) : gd;
      if (seen && el) seen.set(el, { name: name, data: data, layout: layout, config: config });
      return effective() === 'light' ? orig(gd, themedData(data), themedLayout(layout), config) : orig(gd, data, layout, config);
    };
    P[name].__wg = true; P['_wgOrig_' + name] = orig;
  }
  function retheme() {
    if (!P || !seen) return;
    [].slice.call(document.querySelectorAll('.js-plotly-plot')).forEach(function (el) {
      var a = seen.get(el); if (!a) return;
      try { var l = effective() === 'light'; P['_wgOrig_' + a.name](el, l ? themedData(a.data) : a.data, l ? themedLayout(a.layout) : a.layout, a.config); } catch (e) { }
    });
  }
  wrap('newPlot'); wrap('react');

  /* ---- floating switch, only while the sidebar is not shown (the sidebar has its own item) ---- */
  function fab() {
    var b = document.createElement('button'); b.type = 'button'; b.className = 'wg-theme-fab'; document.body.appendChild(b);
    function paint() { var t = { dark: 'Dark', light: 'Light', system: 'System' }[mode]; b.textContent = 'Theme: ' + t; b.title = 'Switch theme (Ctrl+Shift+L)'; }
    b.onclick = cycle; subs.push(paint); paint();
  }
  document.addEventListener('keydown', function (e) { if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'l') { e.preventDefault(); cycle(); } });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { fab(); apply(); }); else { fab(); apply(); }
})();

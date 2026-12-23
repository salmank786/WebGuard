// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 6.2.0 - icon sidebar + quick jump (Ctrl+K).
   The sidebar mirrors the existing top tabs (#wgTabs): every item just clicks the matching original tab, so all current tab logic keeps working.
   Choice of layout and label width is saved in this browser only. */
(function () {
  'use strict';
  var tabs = document.getElementById('wgTabs');
  if (!tabs) return;
  var NS = 'http://www.w3.org/2000/svg', KEY = 'wg-nav', WIDE = window.matchMedia ? matchMedia('(min-width: 900px)') : { matches: true, addEventListener: function () { } };
  var ICON = {
    overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z', attacks: 'M3 12h4l3-8 4 16 3-8h4',
    security: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', investigate: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3',
    threat: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20',
    integrity: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M9 15l2 2 4-4',
    incidents: 'M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17v.01',
    apex: 'M12 2l10 6-10 6L2 8zM2 16l10 6 10-6M2 12l10 6 10-6',
    'attack-framework': 'M4 4h4v4H4zM10 4h4v4h-4zM16 4h4v4h-4zM4 10h4v4H4zM10 10h4v4h-4zM16 10h4v4h-4zM4 16h4v4H4zM10 16h4v4h-4z',
    sites: 'M4 3h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM4 13h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1zM7 7.5v.01M7 17.5v.01',
    scanner: 'M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 12h10',
    changes: 'M2 12s4-8 10-8 10 8 10 8-4 8-10 8S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
    engine: 'M9 9h6v6H9zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3M5 5h14v14H5z',
    live: 'M12 12v.01M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8',
    'view-analyst': 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
    'view-report': 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h8',
    settings: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',
    _search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3', _left: 'M15 18l-6-6 6-6', _right: 'M9 18l6-6-6-6', _top: 'M3 5h18M3 12h18M3 19h18', _moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
    _sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4', _system: 'M3 4h18v12H3zM8 20h8M12 16v4', _dot: 'M12 12v.01'
  };
  var GROUPS = [['Monitor', ['overview', 'attacks', 'live']], ['Detect and respond', ['security', 'investigate', 'threat', 'integrity', 'incidents']],
    ['Workbench', ['apex', 'attack-framework', 'sites', 'scanner', 'changes', 'engine']], ['Views', ['view-analyst', 'view-report']]];
  var prefs = load();
  function load() { try { return Object.assign({ layout: 'side', open: false }, JSON.parse(localStorage.getItem(KEY) || '{}')); } catch (e) { return { layout: 'side', open: false }; } }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(prefs)); } catch (e) { } }
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function icon(name, parent) { var s = document.createElementNS(NS, 'svg'); s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('class', 'ws-ic'); s.setAttribute('aria-hidden', 'true'); s.setAttribute('focusable', 'false'); var p = document.createElementNS(NS, 'path'); p.setAttribute('d', ICON[name] || ICON._dot); s.appendChild(p); parent.appendChild(s); return s; }

  var orig = {}, order = [];
  [].slice.call(tabs.querySelectorAll('.wg-tab[data-tab]')).forEach(function (b) { orig[b.dataset.tab] = b; order.push(b.dataset.tab); });
  var known = {}; GROUPS.forEach(function (g) { g[1].forEach(function (k) { known[k] = 1; }); }); known.settings = 1;
  var extra = order.filter(function (k) { return !known[k]; });
  var groups = GROUPS.map(function (g) { return [g[0], g[1].filter(function (k) { return orig[k]; })]; }); if (extra.length) groups.push(['More', extra]);

  var nav = el('nav', 'ws', null, document.body); nav.setAttribute('aria-label', 'WebGuard sections');
  var top = el('div', 'ws-top', null, nav), logo = el('span', 'ws-logo', 'W', top); logo.setAttribute('aria-hidden', 'true'); el('span', 'ws-brand', 'CyberDog WebGuard', top);
  /* Use the CyberDog mascot from the page header in place of the blue W. */
  var dog = document.querySelector('.wg-brandrow .wg-dog');
  if (dog) { var copy = dog.cloneNode(true); copy.setAttribute('class', 'wg-dog ws-dog'); copy.removeAttribute('role'); copy.removeAttribute('aria-label'); copy.setAttribute('aria-hidden', 'true'); top.replaceChild(copy, logo); }
  var scroll = el('div', 'ws-scroll', null, nav), bot = el('div', 'ws-bot', null, nav), items = {};
  function item(key, parent, label) {
    var o = orig[key]; label = label || (o ? o.textContent.replace(/\d+$/, '').trim() : key);
    var b = el('button', 'ws-it', null, parent); b.type = 'button'; b.dataset.tab = key; b.dataset.tip = label; b.setAttribute('aria-label', label);
    icon(key, b); el('span', 'ws-lb', label, b); var bd = el('span', 'ws-bd', '', b); bd.hidden = true; bd.setAttribute('aria-hidden', 'true');
    b.onclick = function () { if (o) o.click(); }; items[key] = { btn: b, bd: bd, label: label }; return b;
  }
  groups.forEach(function (g) { if (!g[1].length) return; var gr = el('div', 'ws-grp', null, scroll); el('span', 'ws-gl', g[0], gr); g[1].forEach(function (k) { item(k, gr); }); });
  var pal = el('button', 'ws-it', null, bot); pal.type = 'button'; pal.dataset.tip = 'Jump to... (Ctrl+K)'; pal.setAttribute('aria-label', 'Jump to a section, Ctrl+K'); icon('_search', pal); el('span', 'ws-lb', 'Jump to...', pal); el('kbd', 'ws-kbd', 'Ctrl K', pal);
  if (orig.settings) item('settings', bot);
  if (window.WGTheme) {
    var th = el('button', 'ws-it', null, bot); th.type = 'button'; var thIc = icon('_moon', th), thLb = el('span', 'ws-lb', '', th);
    var paintTheme = function () {
      var m = WGTheme.get(), t = { dark: 'Dark', light: 'Light', system: 'System' }[m];
      thIc.firstChild.setAttribute('d', ICON[m === 'light' ? '_sun' : m === 'system' ? '_system' : '_moon']); thLb.textContent = 'Theme: ' + t;
      th.dataset.tip = 'Theme: ' + t + ' (Ctrl+Shift+L)'; th.setAttribute('aria-label', 'Theme: ' + t + '. Click to change.');
    };
    th.onclick = function () { WGTheme.cycle(); }; WGTheme.onChange(paintTheme); paintTheme();
  }
  var lay = el('button', 'ws-it', null, bot); lay.type = 'button'; lay.dataset.tip = 'Use top tabs instead'; lay.setAttribute('aria-label', 'Use top tabs instead of the sidebar'); icon('_top', lay); el('span', 'ws-lb', 'Use top tabs', lay);
  var col = el('button', 'ws-it ws-col', null, bot); col.type = 'button'; var colIc = icon('_right', col), colLb = el('span', 'ws-lb', 'Collapse', col);

  function itemHidden(o) { return !o || o.hidden || o.style.display === 'none' || o.classList.contains('wg-hidden'); }
  function sync() {
    Object.keys(items).forEach(function (k) {
      var o = orig[k], it = items[k], on = o && (o.classList.contains('on') || o.getAttribute('aria-selected') === 'true');
      it.btn.classList.toggle('on', !!on); if (on) it.btn.setAttribute('aria-current', 'page'); else it.btn.removeAttribute('aria-current');
      it.btn.hidden = itemHidden(o);
    });
    var lb = orig.live && orig.live.querySelector('.lmi-tabbadge'); badge('live', lb ? lb.textContent : '', 'critical alerts waiting');
    var inc = document.getElementById('wbInc'), n = inc ? parseInt(inc.textContent, 10) : 0; badge('incidents', n > 0 ? String(n > 99 ? '99+' : n) : '', 'open incidents');
  }
  function badge(key, text, what) { var it = items[key]; if (!it) return; it.bd.hidden = !text; it.bd.textContent = text; it.btn.setAttribute('aria-label', it.label + (text ? ', ' + text + ' ' + what : '')); }
  new MutationObserver(sync).observe(tabs, { attributes: true, subtree: true, childList: true, characterData: true, attributeFilter: ['class', 'aria-selected', 'style', 'hidden'] });
  var inc0 = document.getElementById('wbInc'); if (inc0) new MutationObserver(sync).observe(inc0, { childList: true, characterData: true, subtree: true });

  function apply() {
    var side = prefs.layout === 'side' && WIDE.matches;
    document.body.classList.toggle('wg-side', side); document.body.classList.toggle('wg-side-open', side && prefs.open);
    nav.hidden = !side; col.setAttribute('aria-expanded', String(!!prefs.open));
    colIc.firstChild.setAttribute('d', prefs.open ? ICON._left : ICON._right); colLb.textContent = prefs.open ? 'Collapse' : 'Expand'; col.dataset.tip = prefs.open ? 'Collapse labels (Ctrl+B)' : 'Show labels (Ctrl+B)';
    sync();
  }
  col.onclick = function () { prefs.open = !prefs.open; save(); apply(); };
  lay.onclick = function () { prefs.layout = 'top'; save(); apply(); showRestore(); };
  var restore = el('button', 'ws-restore', 'Use sidebar', document.body); restore.type = 'button'; restore.hidden = true;
  restore.onclick = function () { prefs.layout = 'side'; save(); apply(); restore.hidden = true; };
  function showRestore() { restore.hidden = !(prefs.layout === 'top' && WIDE.matches); }
  if (WIDE.addEventListener) WIDE.addEventListener('change', function () { apply(); showRestore(); });

  /* keyboard: arrows move between items, Ctrl+B toggles labels, Ctrl+K opens quick jump */
  nav.addEventListener('keydown', function (e) {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    var list = [].slice.call(nav.querySelectorAll('.ws-it')).filter(function (b) { return !b.hidden; }), i = list.indexOf(document.activeElement);
    if (i < 0) return; e.preventDefault(); list[(i + (e.key === 'ArrowDown' ? 1 : list.length - 1)) % list.length].focus();
  });

  /* quick jump */
  var ov = el('div', 'ws-pal', null, document.body); ov.hidden = true;
  var box = el('div', 'ws-palbox', null, ov); box.setAttribute('role', 'dialog'); box.setAttribute('aria-modal', 'true'); box.setAttribute('aria-label', 'Jump to a section');
  var inp = el('input', null, null, box); inp.type = 'text'; inp.placeholder = 'Jump to a section...'; inp.setAttribute('aria-label', 'Search sections'); inp.autocomplete = 'off';
  var list = el('div', 'ws-pallist', null, box); list.setAttribute('role', 'listbox'); var sel = 0, shown = [], lastFocus = null;
  function groupOf(k) { for (var i = 0; i < groups.length; i++) if (groups[i][1].indexOf(k) >= 0) return groups[i][0]; return k === 'settings' ? 'Settings' : ''; }
  function paintPal() {
    var q = inp.value.trim().toLowerCase(); list.textContent = ''; shown = Object.keys(items).filter(function (k) { return !items[k].btn.hidden && (!q || (items[k].label + ' ' + groupOf(k)).toLowerCase().indexOf(q) >= 0); });
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    shown.forEach(function (k, i) {
      var r = el('div', 'ws-palrow' + (i === sel ? ' on' : ''), null, list); r.setAttribute('role', 'option'); r.setAttribute('aria-selected', String(i === sel)); icon(k, r); el('span', null, items[k].label, r); el('small', null, groupOf(k), r);
      r.onmousedown = function (e) { e.preventDefault(); go(k); };
    });
    if (!shown.length) el('p', 'ws-palempty', 'No section matches.', list);
  }
  function go(k) { closePal(); if (orig[k]) orig[k].click(); }
  function openPal() { lastFocus = document.activeElement; ov.hidden = false; inp.value = ''; sel = 0; paintPal(); inp.focus(); }
  function closePal() { ov.hidden = true; if (lastFocus && lastFocus.focus) lastFocus.focus(); }
  pal.onclick = openPal;
  inp.oninput = function () { sel = 0; paintPal(); };
  inp.onkeydown = function (e) {
    if (e.key === 'Escape') { e.preventDefault(); closePal(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(sel + 1, shown.length - 1); paintPal(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(sel - 1, 0); paintPal(); }
    else if (e.key === 'Enter' && shown[sel]) { e.preventDefault(); go(shown[sel]); }
    else if (e.key === 'Tab') e.preventDefault();
  };
  ov.onmousedown = function (e) { if (e.target === ov) closePal(); };
  document.addEventListener('keydown', function (e) {
    var mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); if (ov.hidden) openPal(); else closePal(); }
    else if (mod && e.key.toLowerCase() === 'b' && document.body.classList.contains('wg-side')) { e.preventDefault(); col.click(); }
  });
  apply(); showRestore();
})();

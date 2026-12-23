// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.18: block list (marking only). Nothing here blocks traffic.
   - Panel on the Incidents tab: add an IP, network or website, see how many attack-like requests came from listed sources, export.
   - Listed IPs/websites are highlighted ("LISTED") in every table on the dashboard.
   - Right-click (or press the Menu key / Shift+F10) on an IP or website in a table to add it; undo for a few seconds.
   All text is inserted with textContent. */
(function () {
  'use strict';
  var L = window.WGLogic, F = window.WGFresh, panel = document.getElementById('blockListPanel'), main = document.querySelector('main');
  if (!L || !F || !panel || !main) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function WG() { return window.WG || {}; }
  var data = null, failed = false, ui = {};

  /* ---------- api ---------- */
  function api(path, opt) {
    return fetch(path, opt).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); });
  }
  function load() {
    return api('/api/blocklist', { cache: 'no-store' }).then(function (d) { data = d; failed = false; }, function () { failed = true; })
      .then(function () { render(); document.dispatchEvent(new CustomEvent('wg:blocklist')); });
  }
  function add(value, reason) {
    return api('/api/blocklist', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ value: value, reason: reason || '' }) });
  }
  function remove(id) { return api('/api/blocklist/' + id, { method: 'DELETE' }); }

  /* ---------- panel ---------- */
  function build() {
    panel.textContent = '';
    var head = el('div', 'wg-bl-head', null, panel), t = el('div', null, null, head);
    el('h2', null, 'Block list', t).id = 'blTitle';
    el('p', 'muted', 'A marking list. WebGuard does not block anything: listed IPs and websites are highlighted in the tables and counted, and you can export them to apply yourself.', t);
    head.appendChild(F.makeBadge(['/api/blocklist'], 120, 'Block list'));

    var form = el('div', 'wg-bl-form', null, panel);
    ui.value = el('input', null, null, form); ui.value.placeholder = 'IP, network (203.0.113.0/24) or website (example.org)'; ui.value.setAttribute('aria-label', 'IP address, network or website to list'); ui.value.maxLength = 300;
    ui.reason = el('input', null, null, form); ui.reason.placeholder = 'Reason (optional)'; ui.reason.setAttribute('aria-label', 'Reason'); ui.reason.maxLength = 200;
    ui.addBtn = el('button', null, 'Add to list', form); ui.addBtn.type = 'button';
    ui.msg = el('p', 'wg-bl-msg', '', panel); ui.msg.setAttribute('role', 'status');
    function submit() {
      var v = ui.value.value.trim(); if (!v) { ui.msg.textContent = 'Enter an IP address, network or website first.'; ui.msg.dataset.state = 'bad'; ui.value.focus(); return; }
      ui.addBtn.disabled = true;
      add(v, ui.reason.value).then(function (d) { ui.msg.dataset.state = 'ok'; ui.msg.textContent = d.created ? 'Added ' + d.entry.value + '.' : d.entry.value + ' is already on the list.'; ui.value.value = ''; ui.reason.value = ''; return load(); },
        function (e) { ui.msg.dataset.state = 'bad'; ui.msg.textContent = e.message; }).then(function () { ui.addBtn.disabled = false; });
    }
    ui.addBtn.onclick = submit;
    [ui.value, ui.reason].forEach(function (i) { i.addEventListener('keydown', function (e) { if (e.key === 'Enter') submit(); }); });

    ui.counts = el('p', 'muted wg-bl-counts', 'Loading…', panel);
    ui.wrap = el('div', 'tablewrap wg-bl-table', null, panel);

    var exp = el('div', 'wg-bl-export', null, panel), lab = el('label', null, 'Export as ', exp);
    ui.format = el('select', null, null, lab); ui.format.setAttribute('aria-label', 'Export format');
    ui.dl = el('a', 'wg-bl-dl', 'Download', exp); ui.dl.setAttribute('download', '');
    ui.format.onchange = function () { ui.dl.href = '/api/blocklist/export?format=' + encodeURIComponent(ui.format.value); };
    ui.expNote = el('p', 'muted wg-bl-note', null, panel);
    el('p', 'muted wg-bl-note', 'Tip: right-click an IP address or website in any table to add it here. Exports contain public IP addresses and networks only; private, loopback and reserved addresses are always skipped so you cannot block yourself by accident. Review the file before using it: a wrong entry can lock out you or your visitors.', panel);
  }

  function render() {
    if (!ui.counts) return;
    if (failed && !data) { ui.counts.textContent = 'The block list could not be loaded. Check that the WebGuard server is running.'; ui.wrap.textContent = ''; return; }
    var c = data.counts, h = data.hits;
    ui.counts.textContent = c.total + ' entr' + (c.total === 1 ? 'y' : 'ies') + ' (' + c.ip + ' IP, ' + c.cidr + ' network, ' + c.domain + ' website). ' +
      (h.requests_1h ? h.requests_1h + ' attack-like request' + (h.requests_1h === 1 ? '' : 's') + ' from ' + h.sources_1h + ' listed source' + (h.sources_1h === 1 ? '' : 's') + ' in the last hour.' : 'No attack-like requests from listed sources in the last hour.');
    if (!ui.format.options.length) { data.formats.forEach(function (f) { var o = el('option', null, f.label, ui.format); o.value = f.key; }); ui.format.onchange(); }
    var ex = data.entries.filter(function (e) { return e.exportable; }).length;
    ui.expNote.textContent = c.total ? ex + ' of ' + c.total + ' entries can go into a firewall or server rule file; the rest (websites, private or reserved addresses) are skipped, or use the CSV or websites-only formats.' : '';
    ui.wrap.textContent = '';
    if (!data.entries.length) { el('p', 'muted', 'No entries yet. Nothing is marked, and nothing is blocked.', ui.wrap); return; }
    var t = el('table', null, null, ui.wrap), tr = el('tr', null, null, el('thead', null, null, t));
    ['Listed', 'Type', 'Reason', 'Added (UTC)', 'Requests, 1 h', ''].forEach(function (x) { el('th', null, x, tr); });
    var tb = el('tbody', null, null, t);
    data.entries.forEach(function (e) {
      var r = el('tr', e.hits_1h ? 'wg-bl-hot' : null, null, tb);
      el('td', 'wg-bl-value', e.value, r);       // not marked as "listed" itself: the cell below is its own panel
      el('td', null, e.kind === 'cidr' ? 'network' : e.kind === 'domain' ? 'website' : 'IP', r);
      el('td', null, e.reason || '—', r);
      el('td', null, e.created_utc.replace('T', ' ').replace('Z', ''), r);
      el('td', null, String(e.hits_1h), r);
      var act = el('td', 'wg-bl-act', null, r), host = e.kind === 'cidr' ? null : L.isPublicTarget(e.value);
      if (host) { var iv = el('button', 'secondary', 'Investigate', act); iv.type = 'button'; iv.setAttribute('aria-label', 'Investigate ' + e.value); iv.onclick = function () { WG().investigate && WG().investigate(host); }; }
      var rm = el('button', 'secondary', 'Remove', act); rm.type = 'button'; rm.setAttribute('aria-label', 'Remove ' + e.value + ' from the list');
      rm.onclick = function () { rm.disabled = true; remove(e.id).then(load, function (x) { ui.msg.dataset.state = 'bad'; ui.msg.textContent = x.message; rm.disabled = false; }); };
    });
  }

  /* ---------- summary card on the Overview ---------- */
  function renderSummary() {
    var box = document.getElementById('wgBlockSummary'); if (!box) return;
    box.textContent = '';
    var row = el('div', 'wg-bs-row', null, box);
    el('h2', null, 'Block list', row).id = 'wgBsTitle';
    el('span', 'wg-chip', 'marking only', row);
    if (!data) { el('p', 'muted', failed ? 'The block list could not be loaded.' : 'Loading…', box); return; }
    var c = data.counts, h = data.hits, p = el('p', h.requests_1h ? 'wg-bs-hot' : 'muted', null, box);
    p.textContent = !c.total ? 'No entries yet. Mark IP addresses or websites you do not trust: they are highlighted and counted, and nothing is blocked.' :
      c.total + ' listed (' + c.ip + ' IP, ' + c.cidr + ' network, ' + c.domain + ' website). ' + (h.requests_1h ? h.requests_1h + ' attack-like request' + (h.requests_1h === 1 ? '' : 's') + ' from ' + h.sources_1h + ' listed source' + (h.sources_1h === 1 ? '' : 's') + ' in the last hour.' : 'No attack-like requests from listed sources in the last hour.');
    var b = el('button', 'secondary', c.total ? 'Open block list' : 'Add the first entry', box); b.type = 'button';
    b.onclick = function () { WG().goTo && WG().goTo('blockListPanel'); };
  }

  /* ---------- highlight listed IPs and websites in tables ---------- */
  function markCells() {
    main.querySelectorAll('.wg-listed').forEach(function (n) { n.classList.remove('wg-listed'); if (n.dataset.blTitle != null) { n.title = n.dataset.blTitle; delete n.dataset.blTitle; } });
    if (!data || !data.entries.length) return;
    var skip = [panel, document.getElementById('wgReport'), document.getElementById('wgBlockSummary')];
    main.querySelectorAll('td, .tf-ip, .atk-ip').forEach(function (n) {
      if (n.children.length || skip.some(function (s) { return s && s.contains(n); })) return;
      var t = (n.textContent || '').trim(); if (!t || t.length > 300 || /\s/.test(t)) return;
      var e = L.matchBlock(t, data.entries); if (!e) return;
      n.classList.add('wg-listed'); n.dataset.blTitle = n.title || ''; n.title = 'On your block list' + (e.reason ? ': ' + e.reason : '') + ' (marking only)';
    });
  }
  /* Tables are redrawn every few seconds: re-mark in the next animation frame (before paint) so the highlight never flickers off. */
  var queued = false;
  new MutationObserver(function () { if (queued) return; queued = true; requestAnimationFrame(function () { queued = false; markCells(); }); }).observe(main, { childList: true, subtree: true });
  document.addEventListener('wg:blocklist', function () { renderSummary(); markCells(); });

  /* ---------- right-click menu and undo toast ---------- */
  var menu = null, toast = null, toastTimer = null;
  function closeMenu() { if (menu) { menu.remove(); menu = null; } }
  function showToast(text, undo) {
    clearTimeout(toastTimer); if (toast) toast.remove();
    toast = el('div', 'wg-toast', null, document.body); toast.setAttribute('role', 'status'); el('span', null, text, toast);
    if (undo) { var u = el('button', 'secondary', 'Undo', toast); u.type = 'button'; u.onclick = function () { undo(); toast.remove(); toast = null; }; }
    toastTimer = setTimeout(function () { if (toast) { toast.remove(); toast = null; } }, 7000);
  }
  function addFromCell(text) {
    add(text, 'Added from a table').then(function (d) {
      load();
      showToast(d.created ? 'Added ' + d.entry.value + ' to the block list (nothing is blocked).' : d.entry.value + ' is already on the block list.', d.created ? function () { remove(d.entry.id).then(load); } : null);
    }, function (e) { showToast('Could not add: ' + e.message); });
  }
  document.addEventListener('contextmenu', function (e) {
    var n = e.target.closest && e.target.closest('.wg-pivot, .wg-listed, .atk-ip'); if (!n || panel.contains(n)) return;
    var t = (n.textContent || '').trim(); if (!t) return;
    e.preventDefault(); closeMenu();
    menu = el('div', 'wg-menu', null, document.body); menu.setAttribute('role', 'menu');
    var x = e.clientX || n.getBoundingClientRect().left, y = e.clientY || n.getBoundingClientRect().bottom;
    menu.style.left = Math.min(x, window.innerWidth - 260) + 'px'; menu.style.top = Math.min(y, window.innerHeight - 160) + 'px';
    function item(label, fn) { var b = el('button', 'secondary', label, menu); b.type = 'button'; b.setAttribute('role', 'menuitem'); b.onclick = function () { closeMenu(); fn(); }; return b; }
    var host = L.isPublicTarget(t), first = null;
    if (host) first = item('Investigate ' + host, function () { WG().investigate && WG().investigate(host); });
    if (n.classList.contains('wg-listed')) item('On block list: open it', function () { WG().goTo && WG().goTo('blockListPanel'); });
    else { var a = item('Add to block list (marking only)', function () { addFromCell(t); }); first = first || a; }
    item('Copy', function () { try { navigator.clipboard.writeText(t); } catch (err) { } });
    if (first) first.focus();
  });
  document.addEventListener('click', function (e) { if (menu && !menu.contains(e.target)) closeMenu(); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeMenu(); });

  build(); renderSummary(); load();
  setInterval(function () { if (!document.hidden) load(); }, 30000);
  window.WGBlock = { data: function () { return data; }, reload: load };
})();

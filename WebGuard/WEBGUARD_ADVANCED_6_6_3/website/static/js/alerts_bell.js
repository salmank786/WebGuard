// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard alerts bell: lists the open items from the real incident queue and can show optional browser pop-ups while WebGuard is open.
   Nothing is installed. Pop-ups need the browser's permission (asked only when you switch them on) and stop when the tab is closed. */
(function () {
  'use strict';
  var KEY = 'wg-alerts', SEC_KEY = 'wgAlertsSec', timer = null;
  function pollMs() { var n = 60; try { n = parseInt(localStorage.getItem(SEC_KEY) || '60', 10); } catch (e) { } return [30, 60, 300].indexOf(n) >= 0 ? n * 1000 : 60000; }
  var nav = document.getElementById('wgTabs'), cmd = document.getElementById('wgCmdBtn');
  if (!nav || !cmd) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function load() { try { var s = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; return { seen: s.seen || {}, read: s.read || {}, notified: s.notified || {}, popups: !!s.popups }; } catch (e) { return { seen: {}, read: {}, notified: {}, popups: false }; } }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(st)); } catch (e) { } }
  var st = load(), items = [], failed = false, first = true;

  var bell = el('button', 'wg-cmdbtn secondary wg-bell', null);
  bell.type = 'button'; bell.id = 'wgBell'; bell.setAttribute('aria-haspopup', 'dialog'); bell.setAttribute('aria-expanded', 'false');
  bell.innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg><span class="wg-bell-label">Alerts</span><span class="wg-bell-badge" id="wgBellBadge" hidden>0</span>';
  nav.insertBefore(bell, cmd);

  var pn = el('section', 'wg-bell-panel', null, document.body);
  pn.id = 'wgBellPanel'; pn.hidden = true; pn.setAttribute('role', 'dialog'); pn.setAttribute('aria-label', 'Alerts');
  var hd = el('div', 'wg-bell-head', null, pn), ttl = el('b', null, 'Alerts', hd), cnt = el('span', 'wg-bell-count', '', hd);
  var list = el('ul', 'wg-bell-list', null, pn);
  var ft = el('div', 'wg-bell-foot', null, pn);
  var lab = el('label', 'wg-bell-opt', null, ft), cb = el('input', null, null, lab); cb.type = 'checkbox'; cb.checked = st.popups; el('span', null, 'Desktop pop-ups while WebGuard is open', lab);
  var msg = el('p', 'wg-bell-msg', '', ft); msg.setAttribute('role', 'status');
  var row = el('div', 'wg-bell-actions', null, ft);
  var mk = el('button', 'secondary', 'Mark all as read', row); mk.type = 'button';
  var go = el('button', 'secondary', 'Open incidents', row); go.type = 'button';

  function ago(ts) { var m = Math.max(0, Math.round((Date.now() - ts) / 60000)); return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : m < 1440 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' d ago'; }
  function sevColor(s) { s = String(s || '').toLowerCase(); return s === 'critical' || s === 'high' ? '#ff5d8f' : s === 'medium' ? '#ffc15a' : '#3dffb0'; }
  function unread() { return items.filter(function (i) { return !st.read[i.key]; }); }

  function paint() {
    var u = unread(), b = document.getElementById('wgBellBadge');
    b.hidden = !u.length; b.textContent = u.length > 9 ? '9+' : String(u.length);
    bell.setAttribute('aria-label', 'Alerts: ' + u.length + ' unread');
    cnt.textContent = failed ? 'Could not load' : items.length + ' open';
    list.textContent = '';
    if (failed && !items.length) el('li', 'wg-bell-empty', 'The incident queue could not be loaded.', list);
    else if (!items.length) el('li', 'wg-bell-empty', 'No open alerts right now.', list);
    items.slice(0, 10).forEach(function (i) {
      var li = el('li', st.read[i.key] ? 'read' : 'new', null, list), d = el('span', 'wg-bell-dot', null, li); d.style.background = sevColor(i.severity);
      var t = el('div', null, null, li); el('b', null, String(i.title || 'Alert'), t);
      el('small', null, [String(i.severity || '').toUpperCase(), i.site || '', ago(st.seen[i.key] || Date.now())].filter(Boolean).join(' · '), t);
    });
    if (items.length > 10) el('li', 'wg-bell-empty', (items.length - 10) + ' more in Incidents.', list);
  }

  function popups(fresh) {
    if (!st.popups || !('Notification' in window) || Notification.permission !== 'granted' || !fresh.length) return;
    fresh.slice(0, 3).forEach(function (i) { try { new Notification('WebGuard · ' + String(i.severity || 'alert').toUpperCase(), { body: String(i.title || '') + (i.site ? ' (' + i.site + ')' : ''), tag: String(i.key) }); } catch (e) { } });
    if (fresh.length > 3) { try { new Notification('WebGuard', { body: (fresh.length - 3) + ' more new alerts', tag: 'wg-more' }); } catch (e) { } }
  }

  function refresh() {
    return fetch('/api/incidents/queue', { cache: 'no-store' }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }).then(function (d) {
      failed = false; var seenKeys = {};
      items = (d && d.items || []).filter(function (i) { return i && i.key != null && String(i.status || 'open').toLowerCase() === 'open' && !seenKeys[i.key] && (seenKeys[i.key] = 1); });
      var fresh = [];
      items.forEach(function (i) { if (!st.seen[i.key]) st.seen[i.key] = Date.now(); if (!st.notified[i.key]) { st.notified[i.key] = 1; if (!first || st.popups) fresh.push(i); } });
      first = false;
      Object.keys(st.seen).forEach(function (k) { if (!seenKeys[k]) { delete st.seen[k]; delete st.read[k]; delete st.notified[k]; } });
      save(); popups(fresh);
    }, function () { failed = true; }).then(paint);
  }

  function open(on) { pn.hidden = !on; bell.setAttribute('aria-expanded', String(on)); if (on) paint(); }
  bell.onclick = function (e) { e.stopPropagation(); open(pn.hidden); };
  document.addEventListener('click', function (e) { if (!pn.hidden && !pn.contains(e.target) && e.target !== bell && !bell.contains(e.target)) open(false); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !pn.hidden) { open(false); bell.focus(); } });
  mk.onclick = function () { items.forEach(function (i) { st.read[i.key] = 1; }); save(); paint(); };
  go.onclick = function () { open(false); var t = document.querySelector('.wg-tab[data-tab="incidents"]'); if (t) t.click(); };
  function setPopups(on, say) {
    say = say || function () { };
    if (!on) { st.popups = false; cb.checked = false; save(); msg.textContent = 'Pop-ups are off.'; say('Pop-ups are off.'); return Promise.resolve(false); }
    if (!('Notification' in window)) { cb.checked = false; msg.textContent = 'This browser does not support pop-up notifications.'; say(msg.textContent); return Promise.resolve(false); }
    return Notification.requestPermission().then(function (p) {
      if (p === 'granted') { st.popups = true; cb.checked = true; items.forEach(function (i) { st.notified[i.key] = 1; }); save(); msg.textContent = 'Pop-ups are on. You will see new alerts while WebGuard is open.'; say(msg.textContent); return true; }
      cb.checked = false; st.popups = false; save(); msg.textContent = p === 'denied' ? 'The browser blocked pop-ups. Allow notifications for this site in the browser settings.' : 'Permission was not given.'; say(msg.textContent); return false;
    });
  }
  cb.onchange = function () { setPopups(cb.checked); };
  window.WGAlerts = { popups: function () { return st.popups; }, setPopups: setPopups };
  document.addEventListener('wg:queue', function () { refresh(); });
  function restart() { if (timer) clearInterval(timer); timer = setInterval(refresh, pollMs()); }
  document.addEventListener('wg:settings', restart);
  refresh(); restart();
})();

// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard Settings page. Everything here is stored in this browser only and uses the same saved values as the Display button and the alerts bell. */
(function () {
  'use strict';
  var host = document.getElementById('wgSettings'); if (!host) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function get(k, d) { try { var v = localStorage.getItem(k); return v == null ? d : v; } catch (e) { return d; } }
  function put(k, v) { try { if (v === '' || v == null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) { } }
  function go(tab) { var t = document.querySelector('.wg-tab[data-tab="' + tab + '"]'); if (t) t.click(); }
  function changed() { document.dispatchEvent(new CustomEvent('wg:settings')); }
  if (get('wgDensity', '') === 'compact') document.documentElement.setAttribute('data-density', 'compact');

  var head = el('div', 'wg-set-head', null, host);
  el('p', 'eyebrow', 'Settings', head); el('h1', null, 'Preferences', head);
  el('p', 'muted', 'Saved in this browser only. Nothing here is sent anywhere.', head);
  var status = el('p', 'wg-set-status', '', host); status.setAttribute('role', 'status');
  function say(t) { status.textContent = t; }

  function card(title) { var c = el('section', 'wg-set-card', null, host); el('h2', null, title, c); return c; }
  function row(c, title, desc, ctl) { var r = el('div', 'wg-set-row', null, c), t = el('div', null, null, r); el('b', null, title, t); el('small', null, desc, t); r.appendChild(ctl); ctl.setAttribute('aria-label', title); return r; }
  function sw(on, fn) { var l = el('label', 'wg-switch'), i = el('input', null, null, l); i.type = 'checkbox'; i.setAttribute('role', 'switch'); i.checked = !!on; el('span', null, null, l); i.onchange = function () { fn(i.checked, i); }; l.setAttribute('aria-label', ''); return Object.assign(l, { box: i }); }
  function sel(opts, val, fn) { var s = el('select'); opts.forEach(function (o) { var op = el('option', null, o[1], s); op.value = o[0]; }); s.value = val; s.onchange = function () { fn(s.value); }; return s; }
  function btn(label, fn, cls) { var b = el('button', cls || 'secondary', label); b.type = 'button'; b.onclick = fn; return b; }

  /* Display */
  var d = card('Display');
  var motion = sw(get('wgMotion', '') === 'reduced', function (on) { put('wgMotion', on ? 'reduced' : ''); say('Applying…'); setTimeout(function () { location.reload(); }, 250); });
  row(d, 'Reduce motion', (window.WGPrefs && window.WGPrefs.systemReduced()) ? 'Your device already asks for reduced motion, so animations are off whatever this is set to.' : 'Stops the moving map arcs and chart easing. The page reloads to apply it.', motion);
  row(d, 'Compact tables', 'Less spacing in tables and panels.', sw(get('wgDensity', '') === 'compact', function (on) { put('wgDensity', on ? 'compact' : ''); document.documentElement.toggleAttribute('data-density', on); if (on) document.documentElement.setAttribute('data-density', 'compact'); say(on ? 'Compact tables on.' : 'Compact tables off.'); }));
  row(d, 'Attack chart refresh', 'How often the per-minute chart asks for new data.', sel([['5', 'Every 5 s'], ['10', 'Every 10 s'], ['30', 'Every 30 s']], String(window.WGPrefs ? window.WGPrefs.trendSeconds() : 10), function (v) { put('wgTrendSec', v); changed(); say('Chart refresh set to every ' + v + ' s.'); }));

  /* Alerts */
  var a = card('Alerts');
  var pop = sw(window.WGAlerts ? window.WGAlerts.popups() : false, function (on, box) { if (!window.WGAlerts) { box.checked = false; say('The alerts bell is not available.'); return; } window.WGAlerts.setPopups(on, say).then(function (ok) { box.checked = ok; }); });
  row(a, 'Desktop pop-ups', 'Only while WebGuard is open in a browser tab. The browser asks permission when you switch this on.', pop);
  row(a, 'Check for new alerts', 'How often the bell looks for new incidents.', sel([['30', 'Every 30 seconds'], ['60', 'Every minute'], ['300', 'Every 5 minutes']], get('wgAlertsSec', '60'), function (v) { put('wgAlertsSec', v); changed(); say('The bell will check every ' + (v === '300' ? '5 minutes' : v + ' seconds') + '.'); }));

  /* Report */
  var r = card('Report');
  var sched = null; try { sched = JSON.parse(get('wg-report-schedule', 'null')); } catch (e) { }
  var dn = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  row(r, 'Reminder schedule', sched ? ({ daily: 'Every day', weekly: 'Every ' + dn[sched.day], monthly: '1st of each month' }[sched.freq] || '') + ' at ' + sched.time + '. Add it to your calendar from the Report page.' : 'No reminder saved. Set one on the Report page.', btn('Open Report', function () { go('view-report'); }));

  /* Data sources */
  var s = card('Data sources');
  row(s, 'Access logs', 'The folders WebGuard reads to find attacks.', btn('Open Live Attacks', function () { go('attacks'); }));
  row(s, 'Monitored sites', 'The sites checked for certificates and security headers.', btn('Open Sites', function () { go('sites'); }));

  /* This browser */
  var b = card('This browser');
  var vEl = document.querySelector('[title="WebGuard version"]');
  row(b, 'Version', 'The WebGuard build you are running.', el('span', 'wg-set-pill', vEl ? vEl.textContent : 'WebGuard'));
  var clr = btn('Clear saved settings', function () {
    if (!clr.dataset.sure) { clr.dataset.sure = '1'; clr.textContent = 'Press again to confirm'; say('This resets the settings above, read alerts, snoozes and the report reminder in this browser. Press the button again within 5 seconds to confirm.'); setTimeout(function () { delete clr.dataset.sure; clr.textContent = 'Clear saved settings'; }, 5000); return; }
    ['wgMotion', 'wgTrendSec', 'wgDensity', 'wgSnooze', 'wgTab', 'wg-alerts', 'wg-report-schedule', 'wgAlertsSec'].forEach(function (k) { put(k, ''); });
    say('Cleared. Reloading…'); setTimeout(function () { location.reload(); }, 400);
  });
  row(b, 'Saved settings', 'Read alerts, snoozes and the report reminder live in this browser only.', clr);
})();

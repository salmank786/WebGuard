// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.17: "Display" button (bottom of the sidebar) with a small settings panel: Reduce motion and chart refresh. */
(function () {
  'use strict';
  var P = window.WGPrefs, cmd = document.getElementById('wgCmdBtn');
  if (!P || !cmd) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }

  var btn = el('button', 'wg-cmdbtn secondary', 'Display', null); btn.type = 'button'; btn.id = 'wgDisplayBtn';
  btn.setAttribute('aria-haspopup', 'dialog'); btn.setAttribute('aria-expanded', 'false'); btn.setAttribute('aria-controls', 'wgDisplay');
  cmd.parentNode.insertBefore(btn, cmd);

  var box = el('div', 'wg-display', null, document.body); box.id = 'wgDisplay'; box.hidden = true;
  box.setAttribute('role', 'dialog'); box.setAttribute('aria-label', 'Display settings');
  el('h2', null, 'Display', box);

  var row1 = el('label', 'wg-disp-row', null, box), cb = el('input', null, null, row1); cb.type = 'checkbox'; cb.checked = P.reduced();
  var t1 = el('span', null, null, row1); el('strong', null, 'Reduce motion', t1);
  el('small', 'muted', P.systemReduced() ? 'Your device already asks for reduced motion, so animations are off whatever this is set to.' : 'Turns off animations and the chart easing. The page reloads to apply it.', t1);

  var row2 = el('label', 'wg-disp-row', null, box); var t2 = el('span', null, null, row2);
  el('strong', null, 'Attack chart refresh', t2); el('small', 'muted', 'How often the per-minute chart asks for new data.', t2);
  var sel = el('select', null, null, row2);
  [5, 10, 30].forEach(function (n) { var o = el('option', null, 'Every ' + n + ' s', sel); o.value = String(n); if (n === P.trendSeconds()) o.selected = true; });

  el('p', 'muted wg-disp-note', 'Saved in this browser only.', box);
  var status = el('p', 'wg-disp-status', '', box); status.setAttribute('role', 'status');
  var close = el('button', 'secondary', 'Close', box); close.type = 'button';

  function open() { box.hidden = false; btn.setAttribute('aria-expanded', 'true'); cb.focus(); }
  function shut() { if (box.hidden) return; box.hidden = true; btn.setAttribute('aria-expanded', 'false'); btn.focus(); }
  btn.onclick = function () { box.hidden ? open() : shut(); };
  close.onclick = shut;
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') shut(); });
  document.addEventListener('click', function (e) { if (!box.hidden && !box.contains(e.target) && e.target !== btn) shut(); });

  cb.onchange = function () { P.set('wgMotion', cb.checked ? 'reduced' : ''); status.textContent = 'Applying…'; setTimeout(function () { location.reload(); }, 250); };
  sel.onchange = function () { P.set('wgTrendSec', sel.value); document.dispatchEvent(new CustomEvent('wg:settings')); status.textContent = 'Chart refresh set to every ' + sel.value + ' s.'; };
})();

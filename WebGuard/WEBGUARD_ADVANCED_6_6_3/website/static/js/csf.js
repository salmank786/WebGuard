// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.22: NIST CSF 2.0 coverage panel (Overview). Shows which of the six functions WebGuard's own features support.
   Data comes from /api/csf-coverage (a list of real features per category). It is a description of WebGuard, not an assessment of
   your organisation. All text is inserted with textContent. */
(function () {
  'use strict';
  var box = document.getElementById('wgCsf');
  if (!box) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function WG() { return window.WG || {}; }
  var data = null, open = null, failed = false;
  var STATUS = { supported: 'Supported', partial: 'Partly', none: 'Not covered' };

  var ICON = { supported: '✓', partial: '½', none: '–' };
  var sel = null;

  function allCats() { var o = []; data.functions.forEach(function (f) { f.categories.forEach(function (c) { o.push(c); }); }); return o; }

  function render() {
    box.textContent = '';
    var head = el('div', 'wg-csf-head', null, box), t = el('div', null, null, head);
    el('h2', null, 'NIST CSF 2.0 coverage', t).id = 'wgCsfTitle';
    el('p', 'muted', 'Which of the 22 CSF categories WebGuard\'s own features help with. Select a category to see the features behind it.', t);
    if (data) { var dl = el('a', 'wg-bl-dl', 'Download as Markdown', head); dl.href = '/api/csf-coverage?format=md'; dl.setAttribute('download', ''); }
    if (!data) { el('p', 'muted', failed ? 'The coverage list could not be loaded.' : 'Loading…', box); return; }

    var cats = allCats();
    if (!sel || !cats.some(function (c) { return c.id === sel; })) { var first = cats.filter(function (c) { return c.status === 'partial'; })[0] || cats[0]; sel = first && first.id; }
    var n = { supported: 0, partial: 0, none: 0 };
    cats.forEach(function (c) { n[c.status] = (n[c.status] || 0) + 1; });

    var sum = el('div', 'wg-m-sum', null, box);
    var seg = el('div', 'wg-m-seg', null, sum); seg.setAttribute('role', 'img');
    seg.setAttribute('aria-label', n.supported + ' supported, ' + n.partial + ' partly supported, ' + n.none + ' not covered, of ' + cats.length + ' categories');
    ['supported', 'partial', 'none'].forEach(function (k) { if (n[k]) { var b = el('i', 'st-' + k, null, seg); b.style.flexGrow = String(n[k]); } });
    var lg = el('div', 'wg-m-legend', null, sum);
    [['supported', 'Supported'], ['partial', 'Partly'], ['none', 'Not covered']].forEach(function (x) {
      var it = el('span', 'wg-m-leg st-' + x[0], null, lg); el('b', null, ICON[x[0]], it); it.appendChild(document.createTextNode(' ' + n[x[0]] + ' ' + x[1].toLowerCase()));
    });

    var grid = el('div', 'wg-m-grid', null, box);
    data.functions.forEach(function (f) {
      var col = el('div', 'wg-m-col', null, grid);
      var h = el('div', 'wg-m-colhead', null, col);
      var top = el('div', 'wg-m-coltop', null, h); el('strong', null, f.name, top); el('span', 'wg-m-lvl lvl-' + f.label.toLowerCase(), f.label, top);
      el('small', 'muted', f.counts.supported + ' supported · ' + f.counts.partial + ' partly · ' + f.counts.none + ' not covered', h);
      f.categories.forEach(function (c) {
        var b = el('button', 'wg-m-cell st-' + c.status + (sel === c.id ? ' on' : ''), null, col); b.type = 'button';
        b.setAttribute('aria-pressed', String(sel === c.id)); b.setAttribute('aria-controls', 'wgCsfDetail');
        b.setAttribute('aria-label', c.id + ' ' + c.name + ': ' + STATUS[c.status]);
        el('b', 'wg-m-ic', ICON[c.status], b);
        var tx = el('span', 'wg-m-tx', null, b); el('em', null, c.id, tx); tx.appendChild(document.createTextNode(c.name));
        b.onclick = function () { sel = c.id; render(); var nb = box.querySelector('.wg-m-cell.on'); if (nb) nb.focus(); };
      });
    });

    var detail = el('div', 'wg-m-detail', null, box); detail.id = 'wgCsfDetail'; detail.setAttribute('aria-live', 'polite');
    var c = cats.filter(function (x) { return x.id === sel; })[0];
    if (c) {
      var dh = el('div', 'wg-m-dh', null, detail);
      el('span', 'wg-m-pill st-' + c.status, ICON[c.status] + ' ' + STATUS[c.status], dh);
      el('strong', null, c.id + ' ' + c.name, dh);
      el('p', 'muted', c.note, detail);
      if (c.features.length) {
        el('div', 'wg-m-fl', 'Features behind this rating', detail);
        var fl = el('div', 'wg-csf-feats', null, detail);
        c.features.forEach(function (ft) {
          var a = el('button', 'secondary', ft.label + ' · ' + ft.tab, fl); a.type = 'button'; a.disabled = !ft.available; a.title = 'Open in the dashboard';
          a.onclick = function () { WG().goTo && WG().goTo(ft.panel); };
        });
      } else el('p', 'muted', 'No WebGuard feature covers this category. It depends on your own policies, people or other tools.', detail);
    }
    el('p', 'muted wg-csf-note', data.disclaimer, box);
    document.dispatchEvent(new CustomEvent('wg:csf'));
  }
  fetch('/api/csf-coverage').then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }).then(function (d) { data = d; }, function () { failed = true; }).then(render);
  render();
  window.WGCsf = { data: function () { return data; } };
})();

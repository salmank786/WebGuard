// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.22: security header fix generator (Sites tab). Turns the headers your latest scan found missing into settings for your
   own web server. It only writes text for you to review and paste: nothing is sent to or changed on any server.
   Data: GET /api/header-fix/sites and GET /api/header-fix. All text is inserted with textContent. */
(function () {
  'use strict';
  var panel = document.getElementById('headerFixPanel');
  if (!panel) return;
  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  var info = null, ui = {};

  function build() {
    panel.textContent = '';
    var head = el('div', 'wg-hf-head', null, panel), t = el('div', null, null, head);
    el('h2', null, 'Security header fix generator', t).id = 'hfTitle';
    el('p', 'muted', 'Turns the security headers your latest scan found missing into settings for your web server. WebGuard only writes the text: nothing is sent to or changed on your server, so you review it and paste it in yourself.', t);
    var rf = el('button', 'secondary', 'Refresh sites', head); rf.type = 'button'; rf.onclick = load;
    var form = el('div', 'wg-hf-form', null, panel);
    var l1 = el('label', null, 'Site ', form); ui.site = el('select', null, null, l1);
    var l2 = el('label', null, 'Web server ', form); ui.server = el('select', null, null, l2);
    ui.go = el('button', null, 'Generate', form); ui.go.type = 'button';
    ui.hint = el('p', 'muted wg-hf-hint', '', panel); ui.hint.setAttribute('role', 'status');
    ui.out = el('div', 'wg-hf-out', null, panel);
    ui.site.onchange = pickGuess; ui.go.onclick = generate; ui.server.onchange = function () { ui.out.textContent = ''; };
  }

  function pickGuess() {
    var s = (info.sites || []).filter(function (x) { return x.site === ui.site.value; })[0];
    ui.out.textContent = '';
    if (s && s.server_guess) { ui.server.value = s.server_guess; ui.hint.textContent = 'Web server guessed from the saved Server header: ' + label(s.server_guess) + '. Change it if that is wrong.'; }
    else { ui.server.value = ''; ui.hint.textContent = 'WebGuard could not tell your web server from the saved headers. Choose it yourself.'; }
  }

  function render() {
    ui.site.textContent = ''; ui.server.textContent = '';
    var ph = el('option', null, 'Choose your web server…', ui.server); ph.value = '';
    info.servers.forEach(function (sv) { var o = el('option', null, sv.label, ui.server); o.value = sv.key; });
    if (!info.sites.length) { ui.go.disabled = true; ui.hint.textContent = 'No scanned sites yet. Run a scan in the Scanner tab, then come back.'; ui.out.textContent = ''; return; }
    info.sites.forEach(function (s) { var n = Object.keys(s.missing).length; var o = el('option', null, s.site + ' (' + (n ? n + ' header' + (n === 1 ? '' : 's') + ' missing' : 'nothing missing') + ')', ui.site); o.value = s.site; });
    ui.go.disabled = false; pickGuess();
  }

  function label(key) { var m = info.servers.filter(function (x) { return x.key === key; })[0]; return m ? m.label : key; }

  function generate() {
    if (!ui.server.value) { ui.hint.textContent = 'Choose your web server first.'; ui.server.focus(); return; }
    var q = '/api/header-fix?site=' + encodeURIComponent(ui.site.value) + '&server=' + encodeURIComponent(ui.server.value);
    ui.go.disabled = true;
    fetch(q).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); }).then(function (d) {
      ui.out.textContent = '';
      var s = (info.sites || []).filter(function (x) { return x.site === d.site; })[0];
      if (!d.headers.length && !d.skipped.length) { el('p', 'wg-attn-empty', 'Nothing to fix: the latest scan found all five security headers on every scanned page.', ui.out); return; }
      el('p', 'muted', 'From the scan of ' + d.pages + ' page' + (d.pages === 1 ? '' : 's') + ' on ' + (s ? s.scanned_utc : '') + '. ' + d.headers.length + ' header' + (d.headers.length === 1 ? '' : 's') + ' to add for ' + d.server_label + ':', ui.out);
      var ul = el('ul', 'wg-hf-list', null, ui.out);
      d.headers.forEach(function (h) {
        var li = el('li', null, null, ul); el('strong', null, h.name, li); el('code', null, h.value, li);
        el('p', 'muted', h.why + ' Missing on ' + d.missing[h.key] + ' of ' + d.pages + ' page(s).', li);
        if (h.caution) el('p', 'wg-hf-caution', 'Caution: ' + h.caution, li);
      });
      d.skipped.forEach(function (x) { el('p', 'wg-hf-caution', x.name + ' skipped: ' + x.reason, ui.out); });
      var bar = el('div', 'wg-hf-actions', null, ui.out);
      var cp = el('button', null, 'Copy', bar); cp.type = 'button';
      cp.onclick = function () { (navigator.clipboard ? navigator.clipboard.writeText(d.text) : Promise.reject()).then(function () { cp.textContent = 'Copied'; setTimeout(function () { cp.textContent = 'Copy'; }, 1800); }, function () { pre.focus(); var r = document.createRange(); r.selectNodeContents(pre); var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r); cp.textContent = 'Selected: press Ctrl+C'; }); };
      var dl = el('a', 'wg-bl-dl', 'Download ' + d.filename, bar); dl.href = q + '&download=1'; dl.setAttribute('download', '');
      var pre = el('pre', 'wg-hf-code', d.text, ui.out); pre.tabIndex = 0; pre.setAttribute('aria-label', 'Generated configuration');
      el('h3', null, 'How to apply it', ui.out);
      var nl = el('ul', 'wg-hf-notes', null, ui.out); d.notes.forEach(function (n) { el('li', null, n, nl); });
      el('p', 'muted wg-hf-note', 'Then scan the site again in WebGuard to confirm the headers are now present. Test on a copy first if you can: a header can change how a page behaves.', ui.out);
    }).catch(function (e) { ui.out.textContent = ''; ui.hint.textContent = 'Could not generate: ' + e.message; }).then(function () { ui.go.disabled = false; });
  }

  function load() {
    fetch('/api/header-fix/sites').then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }).then(function (d) { info = d; render(); }, function () { ui.hint.textContent = 'The site list could not be loaded. Check that the WebGuard server is running.'; });
  }
  build(); load();
})();

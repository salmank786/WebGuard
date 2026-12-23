// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 5.8.0 - NIST CSF 2.0 action plan (Global Threat Intelligence tab).
   Two separate pictures, never mixed: what WebGuard can see (from /api/csf-coverage) and what YOU confirm (owner, proof, review date).
   Your entries are saved in this browser only (localStorage). It is a tracker, not a compliance certificate.
   All text is inserted with textContent; the PDF window is built from escaped text. */
(function () {
  'use strict';
  var body = document.getElementById('gtCsfPlanBody');
  if (!body) return;
  var KEY = 'wg_csf_plan_v1';
  var STATES = [['todo', 'Not started'], ['doing', 'In progress'], ['done', 'Done']];
  var WG_LABEL = { supported: 'Supported', partial: 'Partly', none: 'Not covered' };
  var data = null, failed = false, sel = 'GV', plan = load(), saveTimer = 0;

  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function load() { try { var v = JSON.parse(localStorage.getItem(KEY) || '{}'); return v && typeof v === 'object' ? v : {}; } catch (e) { return {}; } }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(plan)); } catch (e) { /* storage may be blocked */ } }
  function entry(id) { return plan[id] || (plan[id] = { status: 'todo', owner: '', proof: '', review: '' }); }
  function today() { return new Date().toISOString().slice(0, 10); }
  function clip(v, n) { return String(v || '').slice(0, n); }
  function confirmed(id) { var e = plan[id]; return !!(e && e.status === 'done' && e.proof && e.proof.trim()); }
  function overdue(id) { var e = plan[id]; return !!(e && e.status !== 'done' && e.review && e.review < today()); }
  function cats(f) { return f.categories; }
  function allCats() { var o = []; data.functions.forEach(function (f) { f.categories.forEach(function (c) { o.push(c); }); }); return o; }

  /* ---------- templates (plain starting points, not legal or audit advice) ---------- */
  var TEMPLATES = {
    'GV.OC': ['Organisational context', '# Organisational context\n\n- What does the organisation do, and for whom?\n- Which websites and services are essential?\n- Who depends on them (customers, staff, partners)?\n- Which laws, contracts or rules apply (for example data protection)?\n- What would a long outage or a data leak cost us?\n'],
    'GV.RM': ['Risk register', '# Risk register\n\n| Risk | Likelihood (L/M/H) | Impact (L/M/H) | Owner | What we will do | Review date |\n|---|---|---|---|---|---|\n| Example: website is defaced | M | H | | Patch monthly, keep backups | |\n\nRisk appetite (one sentence): \n'],
    'GV.RR': ['Roles and responsibilities', '# Roles and responsibilities\n\n| Role | Name | Backup | Responsible for |\n|---|---|---|---|\n| Overall owner | | | Decisions and budget |\n| Website administrator | | | Updates, backups, access |\n| Incident lead | | | Runs the response |\n| Contact for staff | | | Where to report problems |\n'],
    'GV.PO': ['Policy list', '# Policy list\n\n| Policy | Owner | Approved on | Next review | Where it is kept |\n|---|---|---|---|---|\n| Acceptable use | | | | |\n| Passwords and sign-in | | | | |\n| Backups and recovery | | | | |\n| Incident reporting | | | | |\n| Software updates | | | | |\n'],
    'GV.SC': ['Supplier list', '# Supplier list\n\n| Supplier | What they provide | Data they can see | Contract end | Contact | Last reviewed |\n|---|---|---|---|---|---|\n| Hosting | | | | | |\n| Domain and DNS | | | | | |\n| Email | | | | | |\n| Third-party scripts | | | | | |\n'],
    'PR.AA': ['Access review', '# Access review\n\n| Person or account | System | Access level | Still needed? | Checked on |\n|---|---|---|---|---|\n| | Website admin | | | |\n| | Hosting panel | | | |\n| | Email | | | |\n\nRules: one account per person, strong sign-in with a second step, remove access when someone leaves.\n'],
    'PR.AT': ['Awareness plan', '# Awareness plan\n\n| Topic | Who | How | When | Done on |\n|---|---|---|---|---|\n| Spotting phishing emails | All staff | Short session | | |\n| Passwords and second step | All staff | Short session | | |\n| How to report a problem | All staff | Notice and walkthrough | | |\n'],
    'RC.RP': ['Recovery checklist', '# Recovery checklist\n\n1. Who decides that we are recovering, and who is told?\n2. Where are the backups, and who can reach them?\n3. Last restore test date and result: \n4. Order to bring things back: \n5. How do we check the site is clean before it goes live?\n6. Who records what happened and what we learned?\n'],
    'RC.CO': ['Recovery messages', '# Recovery messages\n\n- Who must be told during an outage (staff, customers, partners, authorities)?\n- Who speaks for the organisation?\n- Short holding message: "We know about the problem and are working on it. Next update at ..."\n- Message when service is back: \n']
  };

  function dialog(title, text) {
    var d = document.createElement('dialog'); d.className = 'gc-dialog';
    el('h4', null, title, d); var ta = el('textarea', 'gc-ta', null, d); ta.value = text; ta.readOnly = true; ta.rows = 14;
    var row = el('div', 'gc-row', null, d);
    var c = el('button', 'gc-btn', 'Copy', row); c.type = 'button'; c.onclick = function () { try { navigator.clipboard.writeText(text); c.textContent = 'Copied'; } catch (e) { ta.select(); } };
    var dl = el('button', 'gc-btn', 'Download .md', row); dl.type = 'button'; dl.onclick = function () { download(title.replace(/\W+/g, '-').toLowerCase() + '.md', text); };
    var x = el('button', 'gc-btn gc-ghost', 'Close', row); x.type = 'button'; x.onclick = function () { d.close(); };
    d.addEventListener('close', function () { d.remove(); });
    document.body.appendChild(d); if (d.showModal) d.showModal(); else d.setAttribute('open', '');
  }
  function download(name, text) {
    var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'text/markdown' })); a.download = name; document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  /* ---------- numbers ---------- */
  function fnStats(f) {
    var done = cats(f).filter(function (c) { return confirmed(c.id); }).length;
    return { wg: f.percent, you: Math.round(done / cats(f).length * 100), done: done, total: cats(f).length };
  }
  function nextActions() {
    var list = [];
    allCats().forEach(function (c, i) {
      var e = plan[c.id] || { status: 'todo' }; if (confirmed(c.id)) return;
      var rank = overdue(c.id) ? 0 : e.status === 'doing' ? 1 : c.status === 'none' ? 2 : 3;
      var why = rank === 0 ? 'Review is overdue' : rank === 1 ? 'Finish this one' : e.status === 'done' ? 'Add proof' : 'Not started';
      list.push({ rank: rank, i: i, c: c, why: e.status === 'done' ? 'Add proof so it counts' : why });
    });
    list.sort(function (a, b) { return a.rank - b.rank || a.i - b.i; });
    return list.slice(0, 3);
  }

  /* ---------- report ---------- */
  function rows() {
    var o = [];
    data.functions.forEach(function (f) { f.categories.forEach(function (c) {
      var e = plan[c.id] || { status: 'todo', owner: '', proof: '', review: '' };
      o.push({ fn: f.name, id: c.id, name: c.name, wg: WG_LABEL[c.status], status: (STATES.filter(function (s) { return s[0] === e.status; })[0] || STATES[0])[1], owner: e.owner || '', proof: e.proof || '', review: e.review || '', ok: confirmed(c.id) });
    }); });
    return o;
  }
  function markdown() {
    var L = ['# NIST CSF 2.0 action plan', '', '> A tracker made with WebGuard. "WebGuard sees" is what WebGuard can show for the websites it watches. "You confirmed" is what you recorded yourself. It is not an assessment by WebGuard and not a compliance statement.', '', 'Made: ' + today(), '', '| Function | WebGuard sees | You confirmed (with proof) |', '|---|---|---|'];
    data.functions.forEach(function (f) { var s = fnStats(f); L.push('| ' + f.name + ' | ' + s.wg + '% | ' + s.done + ' of ' + s.total + ' |'); });
    L.push('', '| Category | WebGuard | Your status | Owner | Proof | Review by |', '|---|---|---|---|---|---|');
    rows().forEach(function (r) { var q = function (v) { return String(v || '—').replace(/\|/g, '/').replace(/\n/g, ' '); }; L.push('| ' + r.id + ' ' + r.name + ' | ' + r.wg + ' | ' + r.status + ' | ' + q(r.owner) + ' | ' + q(r.proof) + ' | ' + q(r.review) + ' |'); });
    return L.join('\n') + '\n';
  }
  function esc(v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function printPdf() {
    var w = window.open('', '_blank'); if (!w) { alert('Allow pop-ups for WebGuard to save the PDF, or use Markdown.'); return; }
    var h = '<!doctype html><meta charset="utf-8"><title>NIST CSF 2.0 action plan</title><style>body{font:12px system-ui,Arial,sans-serif;margin:24px;color:#111}h1{font-size:20px;margin:0 0 4px}p{color:#444}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #bbb;padding:5px 7px;text-align:left;vertical-align:top}th{background:#eef}.ok{color:#0a6b2d;font-weight:700}@media print{button{display:none}}</style>';
    h += '<h1>NIST CSF 2.0 action plan</h1><p>A tracker made with WebGuard on ' + esc(today()) + '. "WebGuard sees" is what WebGuard can show for the websites it watches. "You confirmed" is what was recorded by a person, with proof. This is not a compliance statement.</p>';
    h += '<table><tr><th>Function</th><th>WebGuard sees</th><th>Confirmed with proof</th></tr>';
    data.functions.forEach(function (f) { var s = fnStats(f); h += '<tr><td>' + esc(f.name) + '</td><td>' + s.wg + '%</td><td>' + s.done + ' of ' + s.total + '</td></tr>'; });
    h += '</table><table><tr><th>Category</th><th>WebGuard</th><th>Status</th><th>Owner</th><th>Proof</th><th>Review by</th></tr>';
    rows().forEach(function (r) { h += '<tr><td>' + esc(r.id + ' ' + r.name) + '</td><td>' + esc(r.wg) + '</td><td' + (r.ok ? ' class="ok"' : '') + '>' + esc(r.status) + '</td><td>' + esc(r.owner || '—') + '</td><td>' + esc(r.proof || '—') + '</td><td>' + esc(r.review || '—') + '</td></tr>'; });
    h += '</table><button onclick="print()">Print or save as PDF</button>';
    w.document.open(); w.document.write(h); w.document.close(); setTimeout(function () { try { w.focus(); w.print(); } catch (e) { /* user can press the button */ } }, 300);
  }

  /* ---------- screen ---------- */
  function render() {
    body.textContent = '';
    if (!data) { el('p', 'gt-empty', failed ? 'The CSF list could not be loaded. Try again later.' : 'Loading…', body); return; }
    el('p', 'gc-lead', 'Blue is what WebGuard can really see. Green is what you confirm yourself, with proof. The two are never mixed. This is a tracker, not a compliance certificate. Your entries are saved in this browser only.', body);
    var wrap = el('div', 'gc-wrap', null, body);
    var left = el('div', 'gc-left', null, wrap);
    data.functions.forEach(function (f) {
      var s = fnStats(f), b = el('button', 'gc-fn' + (f.id === sel ? ' is-on' : ''), null, left); b.type = 'button';
      var top = el('div', 'gc-fntop', null, b); el('b', null, f.name, top); el('span', null, s.done + ' of ' + s.total + ' confirmed', top);
      var bar1 = el('div', 'gc-bar gc-you', null, b); bar1.appendChild(el('i')); bar1.firstChild.style.width = s.you + '%'; bar1.setAttribute('title', 'You confirmed: ' + s.you + '%');
      var bar2 = el('div', 'gc-bar gc-wg', null, b); bar2.appendChild(el('i')); bar2.firstChild.style.width = s.wg + '%'; bar2.setAttribute('title', 'WebGuard sees: ' + s.wg + '%');
      el('small', null, 'WebGuard sees ' + s.wg + '% · ' + f.label, b);
      b.onclick = function () { sel = f.id; render(); };
    });
    var right = el('div', 'gc-right', null, wrap), f = data.functions.filter(function (x) { return x.id === sel; })[0] || data.functions[0];
    var head = el('div', 'gc-head', null, right); el('b', null, f.name + ' (' + f.id + ')', head);
    el('small', null, 'WebGuard cannot write your policies. For each category, record who owns it, where the proof is, and when to review it.', head);
    var list = el('div', 'gc-list', null, right);
    f.categories.forEach(function (c) {
      var e = entry(c.id), card = el('div', 'gc-cat' + (confirmed(c.id) ? ' is-ok' : overdue(c.id) ? ' is-late' : ''), null, list);
      var t = el('div', 'gc-cattop', null, card); el('b', null, c.id + '  ' + c.name, t); el('span', 'gc-wgtag st-' + c.status, 'WebGuard: ' + WG_LABEL[c.status], t);
      el('p', 'gc-note', c.note, card);
      var g = el('div', 'gc-grid', null, card);
      function field(label, node) { var w = el('label', 'gc-f', null, g); el('span', null, label, w); w.appendChild(node); return node; }
      var st = el('select'); STATES.forEach(function (s) { var o = el('option', null, s[1], st); o.value = s[0]; }); st.value = e.status;
      field('Your status', st).onchange = function () { e.status = st.value; persist(); refreshTop(); };
      var ow = el('input'); ow.type = 'text'; ow.maxLength = 80; ow.placeholder = 'Who owns it'; ow.value = e.owner; field('Owner', ow).oninput = function () { e.owner = clip(ow.value, 80); persist(); };
      var pr = el('input'); pr.type = 'text'; pr.maxLength = 300; pr.placeholder = 'Link or short note'; pr.value = e.proof; field('Proof', pr).oninput = function () { e.proof = clip(pr.value, 300); persist(); };
      var rv = el('input'); rv.type = 'date'; rv.value = e.review; field('Review by', rv).onchange = function () { e.review = rv.value; persist(); refreshTop(); };
      var acts = el('div', 'gc-row', null, card);
      if (TEMPLATES[c.id]) { var tb = el('button', 'gc-btn', 'Open template', acts); tb.type = 'button'; tb.onclick = function () { dialog(TEMPLATES[c.id][0], TEMPLATES[c.id][1]); }; }
      if (c.features.length) el('small', 'gc-feat', 'WebGuard features: ' + c.features.map(function (x) { return x.label; }).slice(0, 2).join('; '), acts);
      if (e.status === 'done' && !(e.proof && e.proof.trim())) el('small', 'gc-warn', 'Add proof so this counts as confirmed.', acts);
      if (overdue(c.id)) el('small', 'gc-warn', 'Review date has passed.', acts);
    });
    var bottom = el('div', 'gc-bottom', null, body);
    var nx = el('div', 'gc-card', null, bottom); el('b', null, 'Next 3 actions', nx);
    var acts3 = nextActions();
    if (!acts3.length) el('p', 'gt-ok', '✓ Every category is confirmed with proof.', nx);
    acts3.forEach(function (a, i) { var r = el('div', 'gc-next', null, nx); el('i', null, String(i + 1), r); var m = el('div', null, null, r); el('b', null, a.c.id + '  ' + a.c.name, m); el('small', null, a.why + (a.c.status === 'none' ? ' · WebGuard does not cover this' : ''), m); r.onclick = function () { sel = a.c.id.split('.')[0]; render(); }; });
    var rp = el('div', 'gc-card', null, bottom); el('b', null, 'Report for a manager or auditor', rp);
    el('p', 'gt-note', 'One page: what WebGuard sees, what you confirmed, who owns it and when it is due.', rp);
    var rr = el('div', 'gc-row', null, rp);
    var pdf = el('button', 'gc-btn', 'Save as PDF', rr); pdf.type = 'button'; pdf.onclick = printPdf;
    var md = el('button', 'gc-btn gc-ghost', 'Markdown', rr); md.type = 'button'; md.onclick = function () { download('webguard-csf-action-plan.md', markdown()); };
    var cl = el('button', 'gc-btn gc-ghost', 'Clear my entries', rr); cl.type = 'button'; cl.onclick = function () { if (window.confirm('Clear every owner, proof and date you entered in this browser?')) { plan = {}; save(); render(); } };
  }
  function persist() { clearTimeout(saveTimer); saveTimer = setTimeout(save, 250); }
  function refreshTop() { save(); render(); }

  fetch('/api/csf-coverage', { cache: 'no-store' }).then(function (r) { if (!r.ok) throw new Error(); return r.json(); })
    .then(function (d) { data = d; render(); }).catch(function () { failed = true; render(); });
})();

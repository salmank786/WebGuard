// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 5.9.0 - Change Watch. Shows what changed on each website between two saved scans, as cards you can mark.
   Read-only: uses the saved-scan history WebGuard already keeps (/api/history and /api/history/compare). It runs no new scans and
   sends nothing to your sites. A change is an observation, not proof of an attack. Marks and baselines are saved in this browser only.
   All text is inserted with textContent. */
(function () {
  'use strict';
  var panel = document.getElementById('changeWatchPanel');
  if (!panel) return;
  var BASE_KEY = 'wg_cw_base_v1', ACK_KEY = 'wg_cw_ack_v1';
  var body = document.getElementById('cwBody');
  var scans = null, failed = false, sel = null, diffs = {}, loading = {};

  function el(tag, cls, text, parent) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.appendChild(n); return n; }
  function jget(k) { try { var v = JSON.parse(localStorage.getItem(k) || '{}'); return v && typeof v === 'object' ? v : {}; } catch (e) { return {}; } }
  function jset(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* storage may be blocked */ } }
  function host(u) { try { return new URL(u).hostname; } catch (e) { return String(u || '').replace(/^https?:\/\//, '').split('/')[0]; } }
  function when(s) { return s ? String(s).replace('T', ' ').slice(0, 16) + ' UTC' : '—'; }
  function getJson(url) { return fetch(url, { cache: 'no-store' }).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || 'Request failed'); return d; }); }); }

  /* ---------- group saved scans by site ---------- */
  function sites() {
    var by = {};
    (scans || []).forEach(function (s) { if (s.base_url) (by[s.base_url] = by[s.base_url] || []).push(s); });
    return Object.keys(by).map(function (u) {
      var list = by[u].sort(function (a, b) { return a.started_utc < b.started_utc ? 1 : -1; });
      var bases = jget(BASE_KEY), chosen = list.filter(function (s) { return s.scan_id === bases[u]; })[0];
      var latest = list[0], baseline = chosen && chosen.scan_id !== latest.scan_id ? chosen : (chosen ? null : list[1] || null);
      return { url: u, latest: latest, baseline: baseline, count: list.length, baseIsLatest: !!chosen && chosen.scan_id === latest.scan_id };
    }).sort(function (a, b) { return a.latest.started_utc < b.latest.started_utc ? 1 : -1; });
  }

  /* ---------- turn a scan comparison into plain change cards ---------- */
  var SEV_RANK = { high: 0, medium: 1, good: 2, info: 3 };
  function changes(site, d) {
    var o = [];
    function add(kind, sev, title, before, now, why, domain) { o.push({ key: site.url + '|' + kind + '|' + title + '|' + now, kind: kind, sev: sev, title: title, before: before, now: now, why: why, target: domain || host(site.url) }); }
    var tp = d.third_party || {};
    (tp.new_domains || []).forEach(function (x) { add('NEW SCRIPT OR SERVICE', 'high', 'A new third-party service is now used', 'none', x, 'Third-party code can see what visitors do on the page. Check that you added it.', x); });
    (tp.sri_regressions || []).forEach(function (x) { add('INTEGRITY CHECK', 'high', 'Scripts from ' + x + ' lost their integrity (SRI) protection', 'protected', 'not protected', 'Without it the browser cannot tell if the script was altered.', x); });
    (d.header_changes || []).forEach(function (h) {
      (h.now_missing || []).forEach(function (n) { add('SECURITY HEADER', /content-security|strict-transport/i.test(n) ? 'high' : 'medium', n + ' is now missing', 'present', '(missing)', 'This browser protection was there before and is gone. Page: ' + h.url, null); });
      (h.now_present || []).forEach(function (n) { add('SECURITY HEADER', 'good', n + ' is now present', '(missing)', 'present', 'A protection was added. Page: ' + h.url, null); });
    });
    (d.pages_added || []).forEach(function (u) { add('NEW PAGE', 'medium', 'A new page was found', '—', u, 'Check that this page was meant to be public.', null); });
    (d.orphans_added || []).forEach(function (u) { add('UNLINKED PAGE', 'medium', 'A page that nothing links to was found', '—', u, 'Old test or backup pages are often left like this. Check if it is needed.', null); });
    (d.findings_added || []).forEach(function (f) { add('NEW FINDING', f.severity === 'high' || f.severity === 'critical' ? 'high' : 'medium', 'New finding: ' + String(f.type || 'issue'), '—', f.url || '', 'The scanner reported this in the newer scan.', null); });
    (d.status_changes || []).forEach(function (s) { add('PAGE STATUS', 'medium', 'A page answers differently', String(s.before), String(s.after), 'Page: ' + s.url, null); });
    (d.findings_resolved || []).forEach(function (f) { add('FIXED', 'good', 'Finding no longer reported: ' + String(f.type || 'issue'), f.url || '', 'not reported', 'Looks fixed in the newer scan.', null); });
    (d.pages_removed || []).forEach(function (u) { add('PAGE REMOVED', 'info', 'A page is no longer found', u, '—', 'Normal if you removed it.', null); });
    (d.orphans_removed || []).forEach(function (u) { add('UNLINKED PAGE', 'good', 'An unlinked page is gone', u, '—', 'Good clean-up.', null); });
    (tp.removed_domains || []).forEach(function (x) { add('NEW SCRIPT OR SERVICE', 'info', 'A third-party service is no longer used', x, 'none', 'Normal if you removed it.', x); });
    return o.sort(function (a, b) { return SEV_RANK[a.sev] - SEV_RANK[b.sev]; });
  }
  function open(site) { var acks = jget(ACK_KEY); return changes(site, diffs[site.url] || {}).filter(function (c) { return !acks[c.key]; }); }

  /* ---------- screen ---------- */
  function loadDiff(site) {
    if (diffs[site.url] || loading[site.url] || !site.baseline) return;
    loading[site.url] = true;
    getJson('/api/history/compare?old=' + encodeURIComponent(site.baseline.scan_id) + '&new=' + encodeURIComponent(site.latest.scan_id))
      .then(function (d) { diffs[site.url] = d; }).catch(function (e) { diffs[site.url] = { error: e.message }; })
      .then(function () { loading[site.url] = false; render(); });
  }
  function render() {
    body.textContent = '';
    if (!scans) { el('p', 'cw-empty', failed ? 'Saved scans could not be loaded. Try again later.' : 'Loading…', body); return; }
    var list = sites();
    if (!list.length) { el('p', 'cw-empty', 'No saved scans yet. Run a scan in the Scanner tab. Change Watch compares your saved scans.', body); return; }
    if (!sel || !list.some(function (s) { return s.url === sel; })) sel = list[0].url;
    list.forEach(loadDiff);
    var wrap = el('div', 'cw-wrap', null, body), left = el('div', 'cw-left', null, wrap), main = el('div', 'cw-main', null, wrap);
    el('b', 'cw-lh', 'Your sites', left); el('small', 'cw-sub', 'Changes since the baseline scan', left);
    list.forEach(function (s) {
      var n = s.baseline && diffs[s.url] && !diffs[s.url].error ? open(s).filter(function (c) { return c.sev !== 'info' && c.sev !== 'good'; }).length : null;
      var b = el('button', 'cw-site' + (s.url === sel ? ' is-on' : ''), null, left); b.type = 'button';
      el('b', null, host(s.url), b);
      el('span', n ? 'cw-n is-bad' : n == null ? 'cw-n is-mute' : 'cw-n', n == null ? (s.baseline ? 'Checking…' : 'Needs 2 scans') : n ? '● ' + n + (n === 1 ? ' change to review' : ' changes to review') : '● No changes', b);
      b.onclick = function () { sel = s.url; render(); };
    });
    var site = list.filter(function (s) { return s.url === sel; })[0];
    var h = el('div', 'cw-head', null, main); el('b', null, host(site.url) + ': what changed', h);
    el('small', null, 'A change is not an attack. Most changes are things you or your host did. Mark each one so you can see what is new next time.', h);
    var meta = el('div', 'cw-meta', null, main);
    el('span', null, site.baseline ? 'Baseline scan: ' + when(site.baseline.started_utc) : 'No baseline yet', meta);
    el('span', null, 'Latest scan: ' + when(site.latest.started_utc), meta);
    var bb = el('button', 'cw-btn cw-ghost', 'Set baseline to the latest scan', meta); bb.type = 'button';
    bb.onclick = function () { var m = jget(BASE_KEY); m[site.url] = site.latest.scan_id; jset(BASE_KEY, m); diffs[site.url] = null; render(); };
    if (!site.baseline) { el('p', 'cw-empty', site.baseIsLatest ? 'The baseline is your latest scan. Run another scan in the Scanner tab to see what changes.' : 'Only one saved scan for this site. Run another scan in the Scanner tab to compare.', main); return; }
    var d = diffs[site.url];
    if (!d) { el('p', 'cw-empty', 'Comparing the two scans…', main); return; }
    if (d.error) { el('p', 'cw-empty', 'The comparison failed: ' + d.error, main); return; }
    if (d.crawl_complete && d.crawl_complete.before !== d.crawl_complete.after) el('p', 'cw-warn', 'One of the two scans did not finish crawling, so some pages may look added or removed. Confirm before acting.', main);
    var all = changes(site, d), acks = jget(ACK_KEY), todo = all.filter(function (c) { return !acks[c.key]; }), done = all.filter(function (c) { return acks[c.key]; });
    if (!todo.length) el('p', 'cw-ok', all.length ? '✓ Every change is marked. Nothing new to review.' : '✓ No differences between the two scans.', main);
    todo.forEach(function (c) { card(main, c, false); });
    if (done.length) {
      var det = el('details', 'cw-done', null, main); el('summary', null, 'Marked as expected (' + done.length + ')', det);
      done.forEach(function (c) { card(det, c, true); });
    }
  }
  function card(parent, c, marked) {
    var k = el('div', 'cw-card sev-' + c.sev, null, parent), top = el('div', 'cw-ctop', null, k);
    el('span', 'cw-tag', c.kind, top); el('b', null, c.title, top);
    var g = el('div', 'cw-diff', null, k);
    el('span', 'cw-l', 'BEFORE', g); el('code', null, c.before, g); el('span', 'cw-l', 'NOW', g); el('code', 'cw-now', c.now, g);
    el('p', 'cw-why', c.why, k);
    var row = el('div', 'cw-row', null, k);
    var yes = el('button', 'cw-btn cw-yes', marked ? 'Undo' : 'Yes, expected', row); yes.type = 'button';
    yes.onclick = function () { var a = jget(ACK_KEY); if (marked) delete a[c.key]; else a[c.key] = Date.now(); jset(ACK_KEY, a); render(); };
    if (!marked && c.sev !== 'good' && c.sev !== 'info') {
      var no = el('button', 'cw-btn' + (c.sev === 'high' ? ' cw-no' : ' cw-ghost'), 'No, investigate', row); no.type = 'button';
      no.onclick = function () { if (window.WG && window.WG.investigate) window.WG.investigate(c.target); };
    }
  }

  getJson('/api/history').then(function (d) { scans = d.scans || []; render(); }).catch(function () { failed = true; render(); });
  var rf = document.getElementById('cwRefresh');
  if (rf) rf.addEventListener('click', function () { diffs = {}; scans = null; render(); getJson('/api/history').then(function (d) { scans = d.scans || []; render(); }).catch(function () { failed = true; render(); }); });
})();

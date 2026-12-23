// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 5.5 - Global Threat Intelligence & Fusion Centre (feeds, IOC workspace, analytics).
   Reads /api/threat-intel/fusion only. Every number shown is derived from that response. */
(() => {
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '—').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const SOURCES = {
    'Feodo Tracker': {what: 'Botnet command-and-control IP indicators', url: 'https://feodotracker.abuse.ch/'},
    'URLhaus': {what: 'Recently reported malicious URLs', url: 'https://urlhaus.abuse.ch/'},
    'CISA KEV': {what: 'Known exploited vulnerability catalogue', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'}
  };
  const ROW_LIMIT = 250, HISTORY_KEY = 'wg_gti_history', HISTORY_MAX = 20;
  let records = [], feeds = [], updated = '', busy = false, history = readHistory();

  function readHistory() { try { const v = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; } }
  function saveHistory() { try { localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(-HISTORY_MAX))); } catch (e) { /* storage may be blocked */ } }
  const firstUrl = text => { const m = /https?:\/\/[^\s;,]+/i.exec(String(text || '')); return m ? m[0] : ''; };
  const num = n => (n || 0).toLocaleString();

  function bars(el, items, emptyText) {
    if (!items.length) { el.innerHTML = `<p class="gt-empty">${esc(emptyText)}</p>`; return; }
    const max = Math.max(...items.map(i => i[1]), 1);
    el.innerHTML = items.map(([label, n]) => `<div class="gt-bar"><div><span title="${esc(label)}">${esc(label)}</span><b>${num(n)}</b></div><i></i></div>`).join('');
    [...el.querySelectorAll('.gt-bar i')].forEach((bar, i) => { bar.style.width = (items[i][1] / max * 100) + '%'; });
  }
  function count(list, key) { const m = new Map(); list.forEach(r => { const k = key(r); if (k) m.set(k, (m.get(k) || 0) + 1); }); return [...m].sort((a, b) => b[1] - a[1]); }

  function renderRows() {
    const q = ($('fusionSearch').value || '').trim().toLowerCase();
    const type = $('fusionType').value, source = $('gtSource').value;
    const hit = records.filter(r => (type === 'all' || r.type === type) && (source === 'all' || r.source === source)
      && [r.indicator, r.source, r.category, r.first_seen, r.last_seen].join(' ').toLowerCase().includes(q));
    $('fusionInventoryCount').textContent = `${hit.length.toLocaleString()} RECORDS`;
    $('gtLimitNote').textContent = hit.length > ROW_LIMIT ? `Showing the first ${ROW_LIMIT} of ${hit.length.toLocaleString()} matching records. Narrow the search to see others.` : '';
    $('fusionRows').innerHTML = hit.slice(0, ROW_LIMIT).map(r => {
      const ref = firstUrl(r.reference) || (r.type === 'CVE' ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.indicator)}` : '');
      return `<tr><td class="gt-ioc">${esc(r.indicator)}</td><td><span class="gt-type t-${esc(r.type)}">${esc(r.type)}</span></td><td>${esc(r.category)}</td><td>${esc(r.source)}</td><td>${esc(r.first_seen)}</td><td>${esc(r.last_seen)}</td><td>${ref ? `<a href="${esc(ref)}" target="_blank" rel="noopener noreferrer">Source ↗</a>` : '—'}</td><td><button type="button" class="gt-link" data-copy="${esc(r.indicator)}">Copy</button></td></tr>`;
    }).join('') || '<tr><td colspan="8">No indicators match these filters.</td></tr>';
  }

  function renderFeeds() {
    const byName = new Map(feeds.map(f => [f.name, f]));
    const names = [...new Set([...Object.keys(SOURCES), ...feeds.map(f => f.name)])];
    $('fusionFeeds').innerHTML = names.map(name => {
      const f = byName.get(name), info = SOURCES[name] || {what: f?.description || '', url: ''};
      const state = !f ? 'wait' : f.status === 'online' ? 'online' : 'error';
      const runs = history.filter(h => h.feeds && name in h.feeds);
      const ok = runs.filter(h => h.feeds[name] === 'online').length;
      return `<article class="gt-src ${state === 'online' ? 'is-online' : state === 'error' ? 'is-error' : 'is-wait'}"><header><b>${esc(name)}</b><span class="gt-state-tag">${state === 'wait' ? 'waiting' : esc(f.status)}</span></header>
        <p>${esc(f?.description || info.what)}</p>
        <dl><div><dt>Records</dt><dd>${f ? num(f.records) : '—'}</dd></div><div><dt>Latency</dt><dd>${f && f.latency_ms != null ? f.latency_ms + ' ms' : '—'}</dd></div>
        <div><dt>Last collected</dt><dd class="gt-small">${esc(updated || '—')}</dd></div><div><dt>Online in recent runs</dt><dd class="gt-small">${runs.length ? `${ok} of ${runs.length} collections` : '—'}</dd></div></dl>
        ${f?.error ? `<p class="gt-err">${esc(f.error)}</p>` : ''}${info.url ? `<a href="${esc(info.url)}" target="_blank" rel="noopener noreferrer">${esc(name)} website ↗</a>` : ''}</article>`;
    }).join('');
  }

  function renderAnalytics(types) {
    const typeItems = [['IPv4', types.IPv4], ['IPv6', types.IPv6], ['URL', types.URL], ['CVE', types.CVE]].filter(i => i[1]);
    bars($('gtAnType'), typeItems, 'No data yet.');
    bars($('gtAnSource'), count(records, r => r.source), 'No data yet.');
    bars($('gtCategories'), count(records.filter(r => r.type !== 'CVE'), r => r.category).slice(0, 6), 'Collect feeds to see categories.');
    // first-seen trend: last 14 days (UTC), counted from the records' own first_seen date
    const days = [], today = new Date();
    for (let i = 13; i >= 0; i--) { const d = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - i)); days.push(d.toISOString().slice(0, 10)); }
    const perDay = new Map(days.map(d => [d, 0]));
    records.forEach(r => { const d = String(r.first_seen || '').slice(0, 10); if (perDay.has(d)) perDay.set(d, perDay.get(d) + 1); });
    const peak = Math.max(...perDay.values());
    $('gtAnTrend').innerHTML = peak ? days.map(d => `<div title="${d}: ${perDay.get(d)} new"><i></i><span>${d.slice(8)}</span></div>`).join('') : '<p class="gt-empty">No records were first seen in the last 14 days.</p>';
    if (peak) [...$('gtAnTrend').querySelectorAll('i')].forEach((bar, i) => { bar.style.height = (perDay.get(days[i]) / peak * 100) + '%'; });
    renderHistory();
  }
  function renderHistory() {
    if (!history.length) { $('gtAnHistory').innerHTML = '<p class="gt-empty">No collections yet.</p>'; return; }
    $('gtAnHistory').innerHTML = `<table class="gt-table gt-table-tight"><thead><tr><th>Time</th><th>Records</th><th>Feeds online</th></tr></thead><tbody>${history.slice(-6).reverse().map(h => `<tr><td>${esc(String(h.t).slice(11, 19))} UTC</td><td>${num(h.total)}</td><td>${esc(h.online)} of ${esc(h.of)}</td></tr>`).join('')}</tbody></table>`;
  }

  function setHealth(online, of) {
    const pill = $('gtiHealth');
    const cls = online && online === of ? ['HEALTHY', 'is-ok'] : online ? ['DEGRADED', 'is-warn'] : ['UNAVAILABLE', 'is-bad'];
    pill.textContent = cls[0]; pill.className = 'gt-pill ' + cls[1];
    $('gtiFeedsOnline').textContent = `${online} / ${of}`;
    $('fusionFeedSummary').textContent = `${online}/${of} ONLINE`;
  }

  async function load() {
    if (busy) return; busy = true; $('threatRefresh').disabled = true;
    $('fusionNotice').textContent = 'Querying public intelligence feeds. Each source reports its own availability, and a failed feed is never counted as online.';
    try {
      const response = await fetch('/api/threat-intel/fusion', {cache: 'no-store'});
      const data = await response.json();
      records = data.records || []; feeds = data.feeds || []; updated = data.updated_utc || '';
      const types = data.types || {};
      const online = feeds.filter(f => f.status === 'online').length, of = feeds.length || Object.keys(SOURCES).length;
      $('fusionTotal').textContent = num(data.total);
      $('fusionIPs').textContent = num((types.IPv4 || 0) + (types.IPv6 || 0));
      $('fusionURLs').textContent = num(types.URL);
      $('fusionCVEs').textContent = num(types.CVE);
      $('fusionUpdated').textContent = updated || '—';
      setHealth(online, of);
      history.push({t: new Date().toISOString(), total: data.total || 0, online, of, feeds: Object.fromEntries(feeds.map(f => [f.name, f.status]))});
      history = history.slice(-HISTORY_MAX); saveHistory();
      renderFeeds(); renderRows(); renderAnalytics(types);
      $('fusionNotice').textContent = `${data.notice || ''} ${data.synthetic ? 'WARNING: synthetic dataset.' : 'Live external feed data. No synthetic records.'}${response.ok ? '' : ' No feed returned records. Check network access and the feed errors above.'}`;
    } catch (error) {
      $('fusionNotice').textContent = `Collection error: ${error.message}`;
      $('gtiHealth').textContent = 'UNAVAILABLE'; $('gtiHealth').className = 'gt-pill is-bad';
      $('fusionFeedSummary').textContent = 'UNAVAILABLE';
    } finally { busy = false; $('threatRefresh').disabled = false; }
  }


  async function loadCorr() {
    const body = $('gtCorrBody'), pill = $('gtCorrState');
    const setPill = (text, cls) => { pill.textContent = text; pill.className = 'gt-pill ' + cls; };
    try {
      const response = await fetch('/api/threat-intel/correlations', {cache: 'no-store'});
      const d = await response.json();
      if (!response.ok) throw new Error(d.error || 'Correlation request failed');
      const head = `${num(d.monitored_targets)} monitored ${d.monitored_targets === 1 ? 'target' : 'targets'} checked against ${num(d.feed_indicators)} feed indicators · ${esc(d.checked_utc || '')}`;
      if (!d.feed_indicators) {
        setPill('NOT CHECKED', 'is-warn');
        body.innerHTML = `<p class="gt-note">${head}</p><p class="gt-empty">The feed returned no indicators, so no check could be made. This is not a clean result. ${esc((d.notes || []).join(' | ').slice(0, 160))}</p>`;
      } else if (!d.matches.length) {
        setPill('NO MATCHES', 'is-ok');
        body.innerHTML = `<p class="gt-note">${head}</p><p class="gt-empty">None of the monitored targets currently resolve to a listed indicator.</p><p class="gt-note">${esc(d.disclaimer || '')}</p>`;
      } else {
        setPill(`${d.matches.length} ${d.matches.length === 1 ? 'MATCH' : 'MATCHES'}`, 'is-bad');
        const rows = d.matches.map(m => `<tr><td>${esc(m.url)}</td><td>${esc(m.ip)}</td><td>${esc((m.indicators || []).map(i => i.category).join(', '))}</td><td>${esc(m.monitor_state || '—')}</td></tr>`).join('');
        body.innerHTML = `<p class="gt-note">${head}</p><div class="gt-scroll"><table class="gt-table"><thead><tr><th>Monitored site</th><th>Matched IP</th><th>Feed category</th><th>Monitor state</th></tr></thead><tbody>${rows}</tbody></table></div><p class="gt-note">${esc(d.disclaimer || '')}</p>`;
      }
    } catch (error) {
      setPill('UNAVAILABLE', 'is-bad');
      body.innerHTML = `<p class="gt-empty">Could not check monitored sites: ${esc(error.message)}</p>`;
    }
  }

  $('fusionRows').addEventListener('click', event => {
    const btn = event.target.closest('button[data-copy]'); if (!btn) return;
    const done = ok => { btn.textContent = ok ? 'Copied' : 'Select + copy'; setTimeout(() => { btn.textContent = 'Copy'; }, 1400); };
    try { navigator.clipboard.writeText(btn.dataset.copy).then(() => done(true), () => done(false)); } catch (e) { done(false); }
  });
  $('threatRefresh').addEventListener('click', () => { load(); loadCorr(); });
  $('fusionSearch').addEventListener('input', renderRows);
  $('fusionType').addEventListener('change', renderRows);
  $('gtSource').addEventListener('change', renderRows);
  renderFeeds(); renderHistory();
  load(); loadCorr(); setInterval(() => { load(); loadCorr(); }, 300000);
})();

// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.28: the Overview home screen, laid out like the approved design:
   setup banner, four key numbers, live chart + one "Needs attention" list, then Since your last visit / Block list / Sites,
   then NIST coverage / Certificate expiry / the other tabs. Everything is computed from endpoints and panels that already exist;
   there is no sample data. Cards are links, so each one jumps to the panel that owns the number. The full original panels
   (incident queue with its buttons, full NIST panel, posture details) continue below as the detail.
   All text is inserted with textContent. */
(() => {
  const root = document.getElementById('commandView');
  if (!root) return;
  const L = window.WGLogic;
  const NS = 'http://www.w3.org/2000/svg';
  const mk = (tag, cls, text, parent) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.append(n); return n; };
  const svgEl = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v); return n; };
  const get = u => fetch(u, { cache: 'no-store' }).then(r => r.ok ? r.json() : null).catch(() => null);
  const link = (id, cls, parent) => { const a = mk('a', cls, null, parent); a.href = '#' + id; return a; };   // modern.js turns #id links into tab-aware jumps
  const isLocal = x => /^127\.|^localhost|^\[?::1/.test(x.site);

  root.textContent = '';

  /* ---------- header ---------- */
  const head = mk('div', 'cmd-head', null, root);
  const t = mk('div', null, null, head);
  mk('p', 'cmd-eyebrow', 'Security operations', t);
  const h = mk('h2', null, 'Overview', t); h.id = 'cmdTitle';
  mk('span', 'cmd-tag', ' · one home screen', h);
  const acts = mk('div', 'cmd-acts', null, head);
  const scan = mk('button', 'secondary', 'Start website scan', acts); scan.type = 'button'; scan.dataset.go = 'scannerPanel';
  const mon = mk('button', 'secondary', 'Add monitor', acts); mon.type = 'button'; mon.dataset.go = 'monitorPanel';

  /* ---------- setup banner: a summary of the existing checklist, which stays in the page (hidden) and keeps updating ---------- */
  const banner = mk('div', 'cmd-banner', null, root); banner.hidden = true; banner.setAttribute('role', 'status');
  const bText = mk('p', null, null, banner), bBtn = mk('button', 'secondary', 'Continue setup', banner); bBtn.type = 'button';
  const checklist = document.getElementById('setupChecklistPanel');
  if (checklist) { checklist.classList.add('cmd-hidden-src'); root.append(checklist); }
  function syncBanner() {
    const steps = [...document.querySelectorAll('#ckList .ox-step')];
    if (!steps.length) { banner.hidden = true; return; }
    const open = steps.filter(s => !s.classList.contains('done'));
    banner.hidden = open.length === 0;
    if (!open.length) return;
    const title = (open[0].querySelector('b') || {}).textContent || 'the next step';
    bText.textContent = '';
    mk('b', null, 'Setup checklist · ' + (steps.length - open.length) + ' of ' + steps.length + ' done. ', bText);
    bText.append('Next: ' + title.charAt(0).toLowerCase() + title.slice(1) + '.');
    mk('span', 'cmd-note', 'hides itself when finished', bText);
    bBtn.onclick = () => { const b = open[0].querySelector('button'); if (b) b.click(); };
  }
  const ck = document.getElementById('ckList');
  if (ck) new MutationObserver(syncBanner).observe(ck, { childList: true, subtree: true });
  syncBanner();

  /* ---------- layout rows ---------- */
  const kpis = mk('div', 'cmd-kpis', null, root);
  const mid = mk('div', 'cmd-mid', null, root);
  const lower = mk('div', 'cmd-row3', null, root);
  const bottom = mk('div', 'cmd-row3', null, root);
  const card = (parent, cls) => mk('div', 'cmd-card ' + (cls || ''), null, parent);

  /* cards that are links */
  const kpi = (key, value, small, sub, tone, id) => {
    const a = link(id, 'cmd-card cmd-kpi', kpis);
    mk('p', 'cmd-k', key, a);
    const big = mk('p', 'cmd-big', value, a); if (small) mk('span', 'cmd-small', ' ' + small, big);
    mk('p', 'cmd-sub' + (tone ? ' t-' + tone : ''), sub, a);
  };

  /* ---------- static cards (built once, filled on refresh) ---------- */
  const chart = card(mid, 'cmd-chart');
  const chTop = mk('div', 'cmd-row', null, chart);
  mk('p', 'cmd-k', 'Suspicious IIS requests · last hour', chTop);
  const chOpen = link('nemesiisPanel', 'cmd-open', chTop); chOpen.textContent = 'Open →';
  const chBig = mk('p', 'cmd-big', '—', chart);
  const chBody = mk('div', null, null, chart);

  const att = card(mid, 'cmd-att');
  const attTop = mk('div', 'cmd-row', null, att);
  mk('p', 'cmd-k', 'Needs attention', attTop);
  const attBody = mk('div', null, null, att);

  const adopt = (id, parent) => { const n = document.getElementById(id); if (n) parent.append(n); return n; };
  adopt('wgChanges', lower); adopt('wgBlockSummary', lower);
  const sitesCard = card(lower);

  const csfCard = card(bottom);
  const certCard = card(bottom);
  const more = card(bottom, 'cmd-more');
  mk('p', 'cmd-k', 'Everything else', more);
  mk('p', 'cmd-sub', 'Live Attacks, Investigate, Threat Intel, Incidents, Sites and Scanner stay as separate tabs. The full panels for what you see above continue below.', more);

  /* ---------- chart ---------- */
  function drawChart(d) {
    chBody.textContent = '';
    if (!d || !d.enabled) {
      chBig.textContent = '—';
      mk('p', 'muted', 'No IIS log is set up yet, so there is nothing to chart. Add your IIS log folder under Live Attacks and this fills in by itself.', chBody);
      const a = link('atkPanel', 'cmd-open', chBody); a.textContent = 'Set up logs →'; return;
    }
    const b = d.buckets, max = Math.max(1, d.peak);
    const pts = b.map((x, i) => [i * 600 / Math.max(1, b.length - 1), 116 - (x.total / max) * 104]);
    const path = L ? L.smoothPath(pts) : 'M' + pts.map(p => p.join(',')).join(' L');
    const svg = svgEl('svg', { viewBox: '0 0 600 120', preserveAspectRatio: 'none', role: 'img', 'aria-label': d.total + ' suspicious of ' + d.requests + ' requests in the last hour, ' + d.high + ' high severity' });
    svg.style.cssText = 'width:100%;height:170px';
    const n = Math.max(1, b.length), bw = 600 / n, pk = b.reduce((m, x, i) => (x.total > b[m].total ? i : m), 0);
    b.forEach((x, i) => {
      const h = Math.max(x.total ? 3 : 1, (x.total / max) * 104);
      svg.append(svgEl('rect', { x: (i * bw + bw * 0.12).toFixed(1), y: (118 - h).toFixed(1), width: (bw * 0.76).toFixed(1), height: h.toFixed(1), rx: 2, fill: x.high ? '#ff5d8f' : (i === pk && x.total ? '#22e1ff' : '#2a5a78') }));
    });
    chBody.append(svg);
    chBig.textContent = String((b[b.length - 1] || { total: 0 }).total);
    mk('span', 'cmd-small', d.live ? ' this minute · ● live' : ' this minute · logs end ' + (d.latest_utc || '').replace('T', ' ').slice(0, 16) + ' UTC', chBig);
    mk('p', 'cmd-sub', d.total + ' suspicious of ' + d.requests + ' requests in the last hour (' + d.high + ' high severity).', chBody);
  }

  /* ---------- refresh ---------- */
  async function refresh() {
    if (document.hidden || root.offsetParent === null) return;
    const [q, ex, cal, csf, pulse] = await Promise.all([get('/api/incidents/queue'), get('/api/nemesiis/exposure'), get('/api/expiry-calendar'), get('/api/csf-coverage'), get('/api/nemesiis/pulse?minutes=60')]);

    const pool = ex ? (ex.sites.some(x => !isLocal(x)) ? ex.sites.filter(x => !isLocal(x)) : ex.sites) : [];
    const nLikely = pool.filter(x => x.verdict === 'likely').length, nPossible = pool.filter(x => x.verdict === 'possible').length;
    const soon = cal ? (cal.items || []).filter(i => i.days_left <= 30) : null;

    /* key numbers */
    kpis.textContent = '';
    const sc = document.getElementById('wbScore'), gr = document.getElementById('wbGrade');
    const score = parseInt(sc && sc.textContent, 10);
    kpi('Posture', isNaN(score) ? '—' : String(score), isNaN(score) ? '' : ((gr && gr.textContent) || ''), isNaN(score) ? 'No score yet · why?' : 'Why this score →', '', 'wgBento');
    const s = q && q.summary;
    kpi('Open incidents', s ? String(s.total) : '—', '', s ? (s.high ? s.high + ' high' + (s.medium ? ', ' + s.medium + ' medium' : '') : (s.medium ? s.medium + ' medium' : s.total ? 'all low' : 'nothing open')) : 'could not load', s && s.high ? 'bad' : '', 'incidentQueuePanel');
    kpi('Sites likely on IIS', ex ? nLikely + ' of ' + pool.length : '—', '', ex ? (nLikely ? 'Need the .NET update' : nPossible ? nPossible + ' possibly IIS' : pool.length ? 'none found by headers' : 'no sites yet') : 'could not load', nLikely ? 'bad' : '', 'nemesiisPanel');
    kpi('Certs ≤ 30 days', soon ? String(soon.length) : '—', '', soon ? (soon.length ? (soon[0].days_left < 0 ? 'expired' : soon[0].days_left + ' days left') + ' · ' + soon[0].url : 'none close to expiry') : 'could not load', soon && soon.length ? 'warn' : '', 'certificatePanel');

    drawChart(pulse);

    /* one Needs-attention list: IIS sites, certificates, then the top open incidents */
    attBody.textContent = '';
    const list = [];
    pool.filter(x => x.verdict === 'likely').slice(0, 2).forEach(x => list.push({ title: x.site + ' looks like IIS', sub: 'Check the .NET update', id: 'nemesiisPanel', tone: 'bad' }));
    (soon || []).slice(0, 2).forEach(x => list.push({ title: x.days_left < 0 ? 'Certificate expired' : 'Certificate expires in ' + x.days_left + ' days', sub: x.url, id: 'certificatePanel', tone: x.days_left <= 14 ? 'bad' : 'warn' }));
    (q ? q.items : []).filter(i => ['open', 'assigned'].includes(i.status)).slice(0, 3).forEach(i => list.push({ title: i.title, sub: (i.site || '') + ' · open incident', id: 'incidentQueuePanel', tone: /high|crit/i.test(i.severity) ? 'bad' : /med/i.test(i.severity) ? 'warn' : '' }));
    if (!list.length) mk('p', 'muted', q || ex ? 'Nothing needs you right now.' : 'Could not load. Check that the WebGuard server is running.', attBody);
    list.slice(0, 5).forEach(i => { const a = link(i.id, 'cmd-item' + (i.tone ? ' t-' + i.tone : ''), attBody); mk('span', 'cmd-it', i.title, a); mk('span', 'cmd-sub', i.sub, a); });
    if (q && q.items.length) { const a = link('wgAttention', 'cmd-open', attBody); a.textContent = 'All open items, with actions →'; }

    /* sites and web servers */
    sitesCard.textContent = '';
    mk('p', 'cmd-k', 'Sites and web servers', sitesCard);
    if (!pool.length) mk('p', 'muted', ex ? 'No sites yet. Scan or monitor a site first.' : 'Could not load.', sitesCard);
    pool.slice(0, 6).forEach(x => { const r = mk('p', 'cmd-line', x.site + ' · ', sitesCard); mk('b', 'v-' + x.verdict, x.label, r); });
    if (pool.length && pool.every(isLocal)) mk('p', 'cmd-sub', 'Only local test sites so far. Scan or monitor a real site.', sitesCard);
    if (pool.length) { const a = link('nemesiisPanel', 'cmd-open', sitesCard); a.textContent = 'All sites →'; }

    /* NIST: the strongest and the weakest function; the full panel is below */
    csfCard.textContent = '';
    mk('p', 'cmd-k', 'NIST CSF 2.0 coverage', csfCard);
    if (csf && csf.functions.length) {
      const fs = csf.functions.slice().sort((a, b) => b.percent - a.percent);
      [fs[0], fs[fs.length - 1]].forEach(f => {
        mk('p', 'cmd-line', f.name + ' · ' + f.label, csfCard);
        const bar = mk('div', 'cmd-bar', null, csfCard), i = mk('i', null, null, bar);
        i.style.width = Math.max(3, f.percent) + '%'; i.style.background = f.percent >= 60 ? '#34d399' : f.percent >= 30 ? '#f59e0b' : '#ff6b6b';
      });
      const a = link('wgCsf', 'cmd-open', csfCard); a.textContent = 'All six functions →';
    } else mk('p', 'muted', 'Could not load.', csfCard);

    /* certificate expiry */
    certCard.textContent = '';
    mk('p', 'cmd-k', 'Certificate expiry · 90 days', certCard);
    if (cal && cal.items.length) cal.items.slice(0, 4).forEach(x => {
      mk('p', 'cmd-line', x.url.replace(/^https?:\/\//, '').replace(/\/$/, '') + ' · ' + (x.days_left < 0 ? 'expired' : x.days_left + ' days'), certCard);
      const bar = mk('div', 'cmd-bar', null, certCard), i = mk('i', null, null, bar);
      i.style.width = Math.max(4, Math.min(100, Math.round(100 * (90 - Math.max(x.days_left, 0)) / 90))) + '%';
      i.style.background = x.days_left <= 14 ? '#ff6b6b' : x.days_left <= 30 ? '#f59e0b' : '#34d399';
    });
    else mk('p', 'muted', cal ? 'No certificate expires in the next 90 days.' : 'Could not load.', certCard);
    if (cal && cal.items.length) mk('p', 'cmd-sub', 'Longer bar = sooner.', certCard);
  }

  /* "Since your last visit" fills in on the app's next data update; if that update came before the incident queue was ready it stays on
     "Loading…" until the following one. Ask for one more update shortly after load so it never sits there. */
  const unstick = () => { const c = document.getElementById('wgChanges'); if (c && /Loading/.test(c.textContent)) document.dispatchEvent(new CustomEvent('wg:data')); };
  setTimeout(unstick, 3000); setTimeout(unstick, 9000);
  refresh();
  setInterval(refresh, 15000);
  document.addEventListener('visibilitychange', refresh);
  document.addEventListener('click', e => { if (e.target.closest && e.target.closest('[data-tab="overview"]')) setTimeout(refresh, 60); });
})();

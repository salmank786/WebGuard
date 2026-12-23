// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.24: live chart of NemesIIS suspicious requests over time (Incidents tab, NemesIIS panel).
   Built like the Overview "attack-like requests per minute" chart: a gliding line, red dots where a bucket has high-severity
   requests, refresh every 5/10/30 s (Display setting), a freshness badge, and a 5-row table for screen readers and detail.
   Data: /api/nemesiis/pulse, which reads only new IIS log lines each time. Pauses while the tab is hidden. textContent only. */
(() => {
  const panel = document.getElementById('nemesiisPanel');
  if (!panel) return;
  const L = window.WGLogic, F = window.WGFresh;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const NS = 'http://www.w3.org/2000/svg';
  const set = (n, o) => { for (const [k, v] of Object.entries(o)) n.setAttribute(k, v); return n; };
  const mk = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

  const box = mk('div', 'nm-live');
  const head = mk('div', 'nm-live-head');
  const title = mk('h3', null, 'Suspicious requests over time');
  if (F) title.append(F.makeBadge(['/api/nemesiis/pulse'], 60, 'IIS logs'));
  const win = mk('select'); win.setAttribute('aria-label', 'Time window');
  [['60', 'Last hour'], ['360', 'Last 6 hours'], ['1440', 'Last 24 hours']].forEach(([v, t]) => { const o = mk('option', null, t); o.value = v; win.append(o); });
  head.append(title, win);
  const rate = mk('strong', 'nm-live-rate', '—');
  const svg = set(document.createElementNS(NS, 'svg'), { viewBox: '0 0 600 100', preserveAspectRatio: 'none', role: 'img' });
  svg.style.cssText = 'width:100%;height:120px';
  const area = set(document.createElementNS(NS, 'path'), { fill: '#f59e0b', 'fill-opacity': 0.12 });
  const line = set(document.createElementNS(NS, 'path'), { fill: 'none', stroke: '#f59e0b', 'stroke-width': 2, 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' });
  const dots = document.createElementNS(NS, 'g');
  svg.append(area, line, dots);
  const axis = mk('div', 'nm-live-axis'); const ax0 = mk('span'), ax1 = mk('span'); axis.append(ax0, ax1);
  const note = mk('p', 'muted', 'Loading…');
  const stamp = mk('small', 'muted');
  const table = mk('table'); table.style.cssText = 'width:100%;margin-top:12px';
  const hr = table.createTHead().insertRow();
  for (const t of ['From', 'Suspicious', 'Activity', 'High', 'All requests']) hr.append(mk('th', null, t));
  const body = table.createTBody();
  box.append(head, rate, svg, axis, note, stamp, table);

  /* place it right after the "Your sites" block, before the IIS log check */
  const anchor = [...panel.querySelectorAll('h3')].find(h => h.textContent === 'IIS logs');
  if (anchor) panel.insertBefore(box, anchor); else panel.append(box);

  let starts = [], shown = [], target = [], shownMax = 1, targetMax = 1, frame = 0, updated = '';
  const X = i => (i * 600 / Math.max(1, shown.length - 1));
  const Y = v => 96 - Math.min(1, v / shownMax) * 92;
  const draw = () => {
    const pts = shown.map((v, i) => [X(i), Y(v)]);
    const d = L ? L.smoothPath(pts) : 'M' + pts.map(p => p.join(',')).join(' L');
    line.setAttribute('d', d);
    area.setAttribute('d', pts.length ? d + ' L600,96 L0,96 Z' : '');
    dots.querySelectorAll('path').forEach(p => { const i = +p.dataset.i; p.setAttribute('d', `M${X(i).toFixed(1)},${Y(shown[i]).toFixed(1)}h0`); });
  };
  const tick = () => {
    frame = 0;
    const a = L.easeTowards(shown, target, 0.18, 0.02), m = L.easeTowards([shownMax], [targetMax], 0.18, 0.005);
    shown = a.vals; shownMax = m.vals[0]; draw();
    if (!(a.done && m.done)) frame = requestAnimationFrame(tick);
  };
  const go = () => { if (!L || reduce) { shown = target.slice(); shownMax = targetMax; draw(); return; } if (!frame) frame = requestAnimationFrame(tick); };
  const clear = () => { cancelAnimationFrame(frame); frame = 0; starts = []; shown = []; target = []; line.setAttribute('d', ''); area.setAttribute('d', ''); dots.replaceChildren(); body.replaceChildren(); rate.textContent = '—'; ax0.textContent = ax1.textContent = ''; };
  const hm = t => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const per = s => s === 60 ? 'minute' : (s / 60) + ' minutes';

  const fill = (buckets, step) => {           // 5 groups, newest first
    const size = Math.max(1, Math.ceil(buckets.length / 5)), groups = [];
    for (let i = 0; i < buckets.length; i += size) {
      const part = buckets.slice(i, i + size);
      groups.push({ t: part[0].t, total: part.reduce((n, x) => n + x.total, 0), high: part.reduce((n, x) => n + x.high, 0), req: part.reduce((n, x) => n + x.requests, 0) });
    }
    const max = Math.max(1, ...groups.map(g => g.total));
    body.replaceChildren();
    for (const g of groups.reverse()) {
      const r = body.insertRow();
      r.insertCell().textContent = hm(g.t);
      r.insertCell().textContent = g.total;
      const bar = mk('div'); bar.style.cssText = `height:8px;background:#f59e0b;width:${g.total / max * 100}%`; r.insertCell().append(bar);
      const h = r.insertCell(); h.textContent = g.high ? `! ${g.high}` : '0'; if (g.high) h.style.color = '#ff4d4d';
      r.insertCell().textContent = g.req;
    }
  };

  async function refresh() {
    if (document.hidden || panel.offsetParent === null) return;      // tab not visible: do nothing
    const th = panel.querySelector('select[aria-label="Alert threshold"]');
    try {
      const r = await fetch(`/api/nemesiis/pulse?minutes=${win.value}&threshold=${th ? th.value : 3}`, { cache: 'no-store' });
      if (!r.ok) throw new Error(r.status);
      const d = await r.json();
      if (!d.enabled) { clear(); stamp.textContent = ''; note.textContent = d.message; return; }
      const nextStarts = d.buckets.map(x => x.t);
      shown = L ? L.alignByStart(starts, shown, nextStarts) : nextStarts.map(() => 0);
      if (shown.length !== nextStarts.length) shown = nextStarts.map(() => 0);
      if (!starts.length) shownMax = Math.max(1, d.peak);
      starts = nextStarts;
      target = d.buckets.map(x => x.total);
      targetMax = Math.max(1, d.peak);
      dots.replaceChildren(...d.buckets.flatMap((x, i) => {
        if (!x.high) return [];
        const dot = set(document.createElementNS(NS, 'path'), { stroke: '#ff4d4d', 'stroke-width': 9, 'stroke-linecap': 'round', 'vector-effect': 'non-scaling-stroke', 'data-i': i });
        const tip = document.createElementNS(NS, 'title');
        tip.textContent = `${hm(x.t)}: ${x.total} suspicious of ${x.requests} requests, ${x.high} high`;
        dot.append(tip); return [dot];
      }));
      go();
      const cur = d.buckets[d.buckets.length - 1] || { total: 0 };
      rate.textContent = d.live ? `${cur.total} this ${per(d.bucket_seconds)}` : `${d.total} in the newest log data`;
      ax0.textContent = hm(d.buckets[0].t); ax1.textContent = d.live ? 'now' : hm(d.buckets[d.buckets.length - 1].t + d.bucket_seconds);
      fill(d.buckets, d.bucket_seconds);
      updated = new Date().toLocaleTimeString();
      stamp.textContent = `Red dots: high severity. One point per ${per(d.bucket_seconds)}. Last updated ${updated}.`;
      note.textContent = `${d.total} suspicious of ${d.requests} requests in this window (${d.high} high). Peak ${d.peak} per ${per(d.bucket_seconds)}.` +
        (d.live ? '' : ` Your logs are not live: they end at ${d.latest_utc.replace('T', ' ').replace('Z', ' UTC')}, so the chart shows their newest part.`);
      svg.setAttribute('aria-label', note.textContent);
    } catch (e) {
      clear();
      stamp.textContent = updated ? `Warning: not refreshing since ${updated}.` : '';
      note.textContent = 'NemesIIS chart data could not be loaded.';
    }
  }
  win.addEventListener('change', () => { clear(); refresh(); });
  panel.addEventListener('change', e => { if (e.target.getAttribute('aria-label') === 'Alert threshold') refresh(); });
  let timer;
  const arm = () => { clearInterval(timer); timer = setInterval(refresh, (window.WGPrefs ? WGPrefs.trendSeconds() : 10) * 1000); };
  arm();
  refresh();
  document.addEventListener('wg:settings', arm);
  document.addEventListener('visibilitychange', refresh);
  document.addEventListener('click', e => { if (e.target.closest && e.target.closest('[data-tab="incidents"]')) setTimeout(refresh, 50); });
})();

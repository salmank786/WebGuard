// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* Overview line chart: attack-like requests per minute, last hour, from /api/attack-map/pulse.
   3.16: the line now glides up and down to each new value (instead of jumping), the window slides left as minutes pass,
   the refresh interval is a Display setting (5, 10 or 30 s; default 10), and it shows a freshness badge. Reduced motion: values are drawn at once. */
(() => {
  const kpi = document.getElementById('wbSites');
  if (!kpi) return;
  const L = window.WGLogic, F = window.WGFresh;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let card = kpi.parentElement;
  while (card.parentElement && !card.parentElement.contains(document.getElementById('wbAtk'))) card = card.parentElement;
  const box = document.createElement('div');
  box.className = card.className;
  box.style.margin = '14px 0';
  box.id = 'wgAtkTrend';
  { const on = document.querySelector('.wg-tab.on'); if (on && on.dataset.tab === 'settings') box.classList.add('wg-hidden'); }
  const title = document.createElement('h3');
  title.textContent = 'Attack-like requests per minute, last hour';
  if (F) title.append(F.makeBadge(['/api/attack-map/pulse'], 60, 'Access logs'));
  const note = document.createElement('p');
  note.className = 'muted';
  note.textContent = 'Loading…';
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 600 100');
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('role', 'img');
  svg.style.cssText = 'width:100%;height:120px';
  const set = (n, o) => { for (const [k, v] of Object.entries(o)) n.setAttribute(k, v); return n; };
  const area = set(document.createElementNS(NS, 'path'), { fill: '#38bdf8', 'fill-opacity': 0.12 });
  const line = set(document.createElementNS(NS, 'path'), { fill: 'none', stroke: '#38bdf8', 'stroke-width': 2, 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' });
  const dots = document.createElementNS(NS, 'g');
  svg.append(area, line, dots);
  const rate = document.createElement('strong');
  rate.style.cssText = 'display:block;font-size:32px';
  const stamp = document.createElement('small');
  stamp.className = 'muted';
  let updated = '';

  /* animated state: `shown` eases toward `target`; the y-scale eases too */
  let starts = [], shown = [], target = [], highs = [], shownMax = 1, targetMax = 1, frame = 0;
  const X = i => (i * 600 / Math.max(1, shown.length - 1));
  const Y = v => 96 - Math.min(1, v / shownMax) * 92;
  const draw = () => {
    const pts = shown.map((v, i) => [X(i), Y(v)]);
    const d = L ? L.smoothPath(pts) : 'M' + pts.map(p => p.join(',')).join(' L');
    line.setAttribute('d', d);
    area.setAttribute('d', pts.length ? d + ` L600,96 L0,96 Z` : '');
    dots.querySelectorAll('path').forEach(p => { const i = +p.dataset.i; p.setAttribute('d', `M${X(i).toFixed(1)},${Y(shown[i]).toFixed(1)}h0`); });
  };
  const tick = () => {
    frame = 0;
    const a = L.easeTowards(shown, target, 0.18, 0.02), m = L.easeTowards([shownMax], [targetMax], 0.18, 0.005);
    shown = a.vals; shownMax = m.vals[0]; draw();
    if (!(a.done && m.done)) frame = requestAnimationFrame(tick);
  };
  const go = () => {
    if (!L || reduce) { shown = target.slice(); shownMax = targetMax; draw(); return; }
    if (!frame) frame = requestAnimationFrame(tick);
  };
  const clear = () => { cancelAnimationFrame(frame); frame = 0; starts = []; shown = []; target = []; line.setAttribute('d', ''); area.setAttribute('d', ''); dots.replaceChildren(); body.replaceChildren(); rate.textContent = '—'; };
  const table = document.createElement('table');
  table.style.cssText = 'width:100%;margin-top:12px';
  const head = table.createTHead().insertRow();
  for (const t of ['From', 'Requests', 'Activity', 'High severity']) head.append(Object.assign(document.createElement('th'), { textContent: t }));
  const body = table.createTBody();
  /* 5-minute groups of the same per-minute data, newest first */
  const fill = buckets => {
    const groups = [];
    for (let i = 0; i < buckets.length; i += 5) {
      const part = buckets.slice(i, i + 5);
      groups.push({ t: part[0].t, total: part.reduce((n, x) => n + x.total, 0), high: part.reduce((n, x) => n + (x.high || 0), 0) });
    }
    const max = Math.max(1, ...groups.map(g => g.total));
    body.replaceChildren();
    for (const g of groups.reverse()) {
      const row = body.insertRow();
      row.insertCell().textContent = new Date(g.t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      row.insertCell().textContent = g.total;
      const bar = document.createElement('div');
      bar.style.cssText = `height:8px;background:#38bdf8;width:${g.total / max * 100}%`;
      row.insertCell().append(bar);
      const high = row.insertCell();
      high.textContent = g.high ? `! ${g.high}` : '0';
      if (g.high) high.style.color = '#ff4d4d';
    }
  };
  box.append(title, rate, svg, note, stamp, table);
  card.parentElement.after(box);

  async function refresh() {
    if (document.hidden) return;
    try {
      const r = await fetch('/api/attack-map/pulse?minutes=60', { cache: 'no-store' });
      if (!r.ok) throw new Error(r.status);
      const d = await r.json();
      if (!d.enabled) {
        clear();
        stamp.textContent = '';
        note.textContent = 'Off. Add an access log in Live Attacks.';
        return;
      }
      /* keep the values already on screen for minutes that are still in the window; a new minute starts at 0 and grows */
      const nextStarts = d.buckets.map(x => x.t);
      shown = L ? L.alignByStart(starts, shown, nextStarts) : nextStarts.map(() => 0);
      if (shown.length !== nextStarts.length) shown = nextStarts.map(() => 0);
      if (!starts.length) shownMax = Math.max(1, d.peak);
      starts = nextStarts;
      target = d.buckets.map(x => x.total);
      highs = d.buckets.map(x => x.high || 0);
      targetMax = Math.max(1, d.peak);
      dots.replaceChildren(...d.buckets.flatMap((x, i) => {
        if (!x.high) return [];
        const dot = set(document.createElementNS(NS, 'path'), { stroke: '#ff4d4d', 'stroke-width': 9, 'stroke-linecap': 'round', 'vector-effect': 'non-scaling-stroke', 'data-i': i });
        const tip = document.createElementNS(NS, 'title');
        tip.textContent = `${new Date(x.t * 1000).toLocaleTimeString()}: ${x.total} requests, ${x.high} high severity`;
        dot.append(tip);
        return [dot];
      }));
      go();
      rate.textContent = `${d.buckets[d.buckets.length - 2].total} / min (last full minute)`;
      fill(d.buckets);
      updated = new Date().toLocaleTimeString();
      stamp.textContent = ` Red dots: high severity. Last updated ${updated}.`;
      note.textContent = `${d.total} in the last hour. Peak ${d.peak} per minute.`;
      svg.setAttribute('aria-label', note.textContent);
    } catch (e) {
      clear();
      stamp.textContent = updated ? ` Warning: not refreshing since ${updated}.` : '';
      note.textContent = 'Attack data could not be loaded.';
    }
  }
  refresh();
  let timer;
  const arm = () => { clearInterval(timer); timer = setInterval(refresh, (window.WGPrefs ? WGPrefs.trendSeconds() : 10) * 1000); };
  arm();
  document.addEventListener('wg:settings', arm);
  document.addEventListener('visibilitychange', refresh);
})();

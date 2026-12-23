// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
(() => {
  const inc = document.getElementById('wbInc');
  if (inc) {
    let last = null, timer = 0;
    const tag = document.createElement('span');
    tag.setAttribute('role', 'status');
    inc.after(tag);
    inc.style.display = 'inline-block';
    new MutationObserver(() => {
      const text = inc.textContent.trim();
      if (!/^\d+$/.test(text)) return;
      const now = Number(text);
      if (last !== null && now !== last) {
        clearTimeout(timer);
        tag.className = 'wg-delta ' + (now > last ? 'up' : 'down');
        tag.textContent = (now > last ? '+' : '−') + Math.abs(now - last);
        timer = setTimeout(() => { tag.textContent = ''; }, 6000);
      }
      last = now;
    }).observe(inc, { childList: true, characterData: true, subtree: true });
  }
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const watch = (node, fn) => new MutationObserver(fn).observe(node, { childList: true, characterData: true, subtree: true });
  const once = (el, cls) => {
    el.classList.add(cls);
    el.addEventListener('animationend', e => { if (e.target === el) el.classList.remove(cls); }, { once: true });
  };

  document.querySelectorAll('.wg31-card').forEach((c, i) => { c.style.setProperty('--wg-i', i); once(c, 'wg-enter'); });

  [/* 6.2.0: these seven numbers now roll digit by digit (lmi.js) instead of counting up */].forEach(id => {
    const el = document.getElementById(id);
    if (!el) return;
    let shown = 0, written = null, frame = 0;
    const update = () => {
      const text = el.textContent.trim();
      if (text === written) return;
      cancelAnimationFrame(frame);
      if (!/^\d+$/.test(text)) { written = null; return; }
      const from = shown, to = Number(text), start = performance.now();
      const step = now => {
        const k = Math.max(0, Math.min((now - start) / 700, 1));
        shown = Math.round(from + (to - from) * (1 - Math.pow(1 - k, 3)));
        written = String(shown);
        el.textContent = written;
        if (k < 1) frame = requestAnimationFrame(step);
      };
      step(start);
    };
    watch(el, update);
    update();
  });

  ['wg31Posture', 'wg31IncidentList', 'wg31ScanList'].forEach(id => {
    const box = document.getElementById(id);
    if (!box) return;
    const mark = () => box.querySelectorAll('.muted').forEach(m =>
      m.classList.toggle('wg-skeleton', m.textContent.trim().startsWith('Loading')));
    watch(box, mark);
    mark();
  });

  const feed = document.getElementById('atkFeedRows');
  if (feed) {
    let seen = null;
    watch(feed, () => {
      const rows = [...feed.rows].filter(r => r.cells.length > 1);
      if (seen) rows.forEach(r => { if (!seen.has(r.textContent)) r.classList.add('wg-new'); });
      seen = new Set(rows.map(r => r.textContent));
    });
  }

  document.querySelectorAll('.wg-tab').forEach(tab => tab.addEventListener('click', () =>
    requestAnimationFrame(() => document.querySelectorAll('section.panel, section.wg31-deck').forEach(s => {
      if (s.offsetParent) once(s, 'wg-fade');
    }))));
})();

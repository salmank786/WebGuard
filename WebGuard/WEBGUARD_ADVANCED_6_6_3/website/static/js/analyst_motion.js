// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* New analyst insights highlight, high severity shows "!", report links confirm a click. */
(() => {
  const list = document.getElementById('analystInsightsList');
  if (list) {
    const badge = document.createElement('strong');
    badge.setAttribute('role', 'status');
    badge.style.cssText = 'display:block;color:#ff6b6b';
    list.before(badge);
    let seen = null;
    new MutationObserver(() => {
      const cards = [...list.querySelectorAll('article')];
      const key = c => c.textContent;
      if (seen) cards.forEach(c => { if (!seen.has(key(c))) c.classList.add('wg-enter'); });
      seen = new Set(cards.map(key));
      const high = cards.filter(c => /^\s*(high|critical)\b/i.test(c.querySelector('span')?.textContent || '')).length;
      badge.textContent = high ? `! ${high} high-severity insight(s)` : '';
    }).observe(list, { childList: true });
  }
  document.addEventListener('click', e => {
    const t = e.target.closest('#jsonBtn, #lmExportJson, #lmExportSvg, #siWkOpen, a[href*="/report?format="]');
    if (!t || t.dataset.clicked) return;
    const label = t.textContent;
    t.dataset.clicked = '1';
    t.textContent = label + ' ✓ clicked';
    setTimeout(() => { t.textContent = label; delete t.dataset.clicked; }, 2000);
  });
})();

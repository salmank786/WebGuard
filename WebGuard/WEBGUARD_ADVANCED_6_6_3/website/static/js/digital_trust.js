// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const list = (items, empty) => items?.length ? items.map(x => `<li>${esc(x)}</li>`).join('') : `<li class="dt-empty">${esc(empty)}</li>`;
  async function refresh() {
    const status = $('dtStatus');
    if (!status) return;
    status.textContent = 'Reading saved scan evidence…';
    try {
      const response = await fetch('/api/digital-trust', {cache:'no-store'});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      const m = data.metrics || {};
      $('dtSites').textContent = m.sites_assessed ?? '—';
      $('dtDomains').textContent = m.third_party_domains ?? '—';
      $('dtScripts').textContent = m.scripts_without_sri ?? '—';
      $('dtDrift').textContent = m.new_references ?? '—';
      $('dtDomainsBody').innerHTML = data.domains?.length ? data.domains.map(d => `<tr><td>${esc(d.domain)}</td><td>${d.page_count}</td><td>${d.scripts}</td><td>${d.stylesheets}</td><td>${d.scripts_without_sri}</td><td><span class="dt-pill">${esc(d.status)}</span></td></tr>`).join('') : '<tr><td colspan="6" class="dt-empty">NO DATA — run a website scan to build a dependency inventory.</td></tr>';
      $('dtDriftBody').innerHTML = data.sites?.length ? data.sites.map(s => `<article class="dt-card"><h4>${esc(s.site)}</h4><small>${esc(s.started_utc || 'Scan time unavailable')}</small><div class="dt-inline"><span>New refs <b>${s.drift.new_references}</b></span><span>Removed refs <b>${s.drift.removed_references}</b></span><span>New domains <b>${s.drift.new_domains.length}</b></span></div><p>${esc(s.drift.note)}</p>${s.drift.new_domains.length ? `<p class="dt-warn">New domains: ${esc(s.drift.new_domains.join(', '))}</p>` : ''}</article>`).join('') : '<p class="dt-empty">NO DATA — no saved scans found.</p>';
      $('dtBlastBody').innerHTML = data.blast_radius?.length ? data.blast_radius.map(b => `<article class="dt-card"><h4>${esc(b.domain)} <span class="dt-pill">${b.page_count} affected page(s)</span></h4><ul>${list(b.affected_pages, 'No page relationships observed.')}</ul><p>Controls to review: ${esc(b.controls_to_review.join('; ') || 'No missing controls observed by this inventory.')}</p></article>`).join('') : '<p class="dt-empty">No dependency relationships available.</p>';
      if (window.WGTrustGraph) window.WGTrustGraph.render($('dtGraphBody'), data); else $('dtGraphBody').textContent = 'The graph script did not load.';
      $('dtLimitations').innerHTML = list(data.limitations, 'No limitations reported.');
      status.textContent = `Updated ${new Date(data.generated_utc).toLocaleString()} · Source: saved WebGuard scans · ${data.available ? 'Evidence available' : 'NO DATA'}`;
    } catch (error) {
      status.textContent = `Could not load Digital Trust Intelligence: ${error.message}`;
    }
  }
  document.addEventListener('DOMContentLoaded', () => {
    $('dtRefresh')?.addEventListener('click', refresh);
    if ($('dtStatus')) refresh();
  });
})();

// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 4.3.0: clickable Dependency Trust Graph.
   Combines the scanner's internal-link graph (pages, links between them) with Digital Trust Intelligence (outside scripts and
   stylesheets each page loads). Click an outside service to see every page that loads it (blast radius) and the controls to review;
   click a page to see what it loads and open it. Observed saved-scan data only: no simulated vendors, no scores, no fetching of
   third-party code. Review leads, not verdicts. All text is inserted with textContent; links open only http(s) pages. */
(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const MAX_PAGES = 40, MAX_DOMAINS = 25, ROW = 34, PX = 150, DX = 590, W = 760;
  const mk = (tag, cls, text, parent) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; if (parent) parent.append(n); return n; };
  const sv = (tag, attrs, parent) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v); if (parent) parent.append(n); return n; };
  const clip = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;
  const safeHttp = u => { try { const x = new URL(u); return (x.protocol === 'http:' || x.protocol === 'https:') ? x.href : null; } catch (e) { return null; } };
  const pagePath = u => { try { const x = new URL(u); return (x.pathname + x.search) || '/'; } catch (e) { return u; } };

  function render(host, data) {
    host.textContent = '';
    const g = data && data.graph;
    if (!g || !g.nodes || !g.nodes.length) { mk('p', 'dt-empty', 'NO DATA — no dependency graph can be built yet. Run a website scan first.', host); return; }

    const domainInfo = {}; (data.domains || []).forEach(d => { domainInfo[d.domain] = d; });
    const blast = {}; (data.blast_radius || []).forEach(b => { blast[b.domain] = b; });
    const nodeById = {}; g.nodes.forEach(n => { nodeById[n.id] = n; });
    const pageSite = {}; g.nodes.forEach(n => { if (n.kind === 'site-page') pageSite[n.id] = n.site; });
    const depsBySite = {}; g.edges.forEach(e => { const st = pageSite[e.source]; if (st) depsBySite[st] = (depsBySite[st] || 0) + 1; });
    // sites with the most observed dependencies first, so the graph opens on the site that has something to show
    const sites = [...new Set(Object.values(pageSite))].sort((a, b) => (depsBySite[b] || 0) - (depsBySite[a] || 0) || String(a).localeCompare(String(b)));
    const state = { site: sites[0], only: false, internal: true, sel: null };

    const bar = mk('div', 'dtg-bar', null, host);
    let siteSel = null;
    if (sites.length > 1) { siteSel = mk('select', null, null, bar); siteSel.setAttribute('aria-label', 'Site'); sites.forEach(s => { const o = mk('option', null, String(s).replace(/^https?:\/\//, '').replace(/\/$/, '') + ' · ' + (depsBySite[s] || 0) + ' relationship' + ((depsBySite[s] || 0) === 1 ? '' : 's'), siteSel); o.value = s; }); }
    else mk('span', 'dt-meta', sites[0] || '', bar);
    const onlyLab = mk('label', 'dtg-check', null, bar), onlyBox = mk('input', null, null, onlyLab); onlyBox.type = 'checkbox'; mk('span', null, ' Only items to review', onlyLab);
    const intLab = mk('label', 'dtg-check', null, bar), intBox = mk('input', null, null, intLab); intBox.type = 'checkbox'; mk('span', null, ' Internal links', intLab);
    const summary = mk('span', 'dt-meta dtg-sum', '', bar);
    const wrap = mk('div', 'dtg-wrap', null, host);
    const stage = mk('div', 'dtg-stage', null, wrap), detail = mk('div', 'dtg-detail', null, wrap);
    const legend = mk('p', 'dt-meta', 'Red outline: outside script without SRI. Amber outline: page without a CSP. Dashed lines: observed internal links. Select a node for evidence; double-click a page to open it.', host);
    legend.className = 'dt-meta dtg-legend';

    function draw() {
      stage.textContent = '';
      const pagesAll = g.nodes.filter(n => n.kind === 'site-page' && n.site === state.site);
      const pageIds = new Set(pagesAll.map(n => n.id));
      const edgesAll = g.edges.filter(e => pageIds.has(e.source));
      const depCount = {}; edgesAll.forEach(e => { depCount[e.source] = (depCount[e.source] || 0) + 1; });
      const risky = host_ => { const d = domainInfo[host_.replace(/^domain:/, '')]; return !!(d && (d.scripts_without_sri || d.references_without_csp)); };
      let domIds = [...new Set(edgesAll.map(e => e.target))];
      if (state.only) domIds = domIds.filter(risky);
      domIds.sort((a, b) => (domainInfo[b.slice(7)]?.page_count || 0) - (domainInfo[a.slice(7)]?.page_count || 0) || a.localeCompare(b));
      const domCut = domIds.length - Math.min(domIds.length, MAX_DOMAINS); domIds = domIds.slice(0, MAX_DOMAINS);
      const domSet = new Set(domIds);
      let pages = pagesAll.slice().sort((a, b) => (depCount[b.id] || 0) - (depCount[a.id] || 0) || a.label.localeCompare(b.label));
      if (state.only) pages = pages.filter(p => edgesAll.some(e => e.source === p.id && domSet.has(e.target)));
      const pageCut = pages.length - Math.min(pages.length, MAX_PAGES); pages = pages.slice(0, MAX_PAGES);
      const shown = new Set(pages.map(p => p.id));
      const H = Math.max(120, Math.max(pages.length, domIds.length) * ROW + 30);
      const pos = {}; pages.forEach((p, i) => { pos[p.id] = { x: PX, y: 24 + i * ROW }; });
      const dStep = domIds.length > 1 ? Math.max(ROW + 6, (H - 60) / (domIds.length - 1)) : 0;
      domIds.forEach((d, i) => { pos[d] = { x: DX, y: 30 + i * dStep }; });
      const svg = sv('svg', { viewBox: `0 0 ${W} ${Math.max(H, domIds.length ? 30 + (domIds.length - 1) * dStep + 40 : H)}`, role: 'img' }, stage);
      svg.style.cssText = 'width:100%;height:auto;display:block';
      sv('title', {}, svg).textContent = 'Pages and the outside services they load';

      const intEls = [], edgeEls = [];
      if (state.internal) (g.internal_edges || []).forEach(e => {
        if (!shown.has(e.source) || !shown.has(e.target)) return;
        const a = pos[e.source], b = pos[e.target], bow = Math.min(90, 18 + Math.abs(a.y - b.y) * 0.35);
        const p = sv('path', { d: `M${a.x - 56},${a.y} C${a.x - 56 - bow},${a.y} ${b.x - 56 - bow},${b.y} ${b.x - 56},${b.y}`, fill: 'none', stroke: 'currentColor', 'stroke-opacity': .35, 'stroke-dasharray': '3 3' }, svg);
        p.dataset.s = e.source; p.dataset.t = e.target; intEls.push(p);
      });
      edgesAll.forEach(e => {
        if (!shown.has(e.source) || !domSet.has(e.target)) return;
        const a = pos[e.source], b = pos[e.target];
        const p = sv('path', { d: `M${a.x + 56},${a.y} C${a.x + 190},${a.y} ${b.x - 210},${b.y} ${b.x - 84},${b.y}`, fill: 'none', stroke: 'currentColor', 'stroke-opacity': .3, 'stroke-width': 1.2 }, svg);
        p.dataset.s = e.source; p.dataset.t = e.target; edgeEls.push(p);
      });

      const nodeEls = {};
      const mkNode = (id, label, sub, x, y, w, stroke, strokeW, fill) => {
        const grp = sv('g', { class: 'dtg-node', tabindex: 0, role: 'button', 'aria-label': label + (sub ? ', ' + sub : '') }, svg);
        sv('rect', { x: x - w / 2, y: y - 14, width: w, height: 28, rx: 7, fill, stroke, 'stroke-width': strokeW }, grp);
        sv('text', { x, y: y + (sub ? -1 : 4), 'text-anchor': 'middle', 'font-size': 12 }, grp).textContent = clip(label, w > 150 ? 30 : 20);
        if (sub) sv('text', { x, y: y + 11, 'text-anchor': 'middle', 'font-size': 10, 'fill-opacity': .7 }, grp).textContent = sub;
        grp.addEventListener('click', () => select(id));
        // Double-click a discovered page to open its validated URL directly.
        // Single-click remains a selection action so the evidence panel stays usable.
        const pageNode = nodeById[id];
        const openPage = () => { if (pageNode && pageNode.kind === 'site-page') { const href = safeHttp(pageNode.label); if (href) window.open(href, '_blank', 'noopener,noreferrer'); } };
        grp.addEventListener('dblclick', openPage);
        grp.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); select(id); } else if (ev.key === 'o' || ev.key === 'O') { ev.preventDefault(); openPage(); } });
        nodeEls[id] = grp; return grp;
      };
      pages.forEach(p => {
        // CSP status belongs to the page itself: show an amber outline even when the page
        // currently has no observed third-party dependency edges.
        const missingCsp = !p.csp_present;
        mkNode(p.id, pagePath(p.label), null, pos[p.id].x, pos[p.id].y, 112, missingCsp ? '#BA7517' : 'currentColor', missingCsp ? 2.4 : 1, 'none')
          .querySelector('rect').setAttribute('stroke-opacity', missingCsp ? 1 : .45);
      });
      domIds.forEach(d => { const info = domainInfo[d.slice(7)] || {}; const g2 = mkNode(d, d.slice(7), (info.page_count || 0) + ' page' + (info.page_count === 1 ? '' : 's'), pos[d].x, pos[d].y, 168, info.scripts_without_sri ? '#E24B4A' : 'currentColor', info.scripts_without_sri ? 2.4 : 1, 'rgba(88,197,207,.10)'); if (!info.scripts_without_sri) g2.querySelector('rect').setAttribute('stroke-opacity', .5); });

      const notes = [];
      if (pageCut > 0) notes.push(pageCut + ' more page' + (pageCut === 1 ? '' : 's') + ' not drawn');
      if (domCut > 0) notes.push(domCut + ' more service' + (domCut === 1 ? '' : 's') + ' not drawn (see the table)');
      summary.textContent = domIds.length + ' outside service' + (domIds.length === 1 ? '' : 's') + ' · ' + pages.length + ' page' + (pages.length === 1 ? '' : 's') + ' · ' + edgeEls.length + ' relationship' + (edgeEls.length === 1 ? '' : 's') + (notes.length ? ' · ' + notes.join(' · ') : '');

      function highlight(id) {
        const lit = new Set([id]);
        if (id) { [...edgeEls, ...intEls].forEach(p => { if (p.dataset.s === id || p.dataset.t === id) { lit.add(p.dataset.s); lit.add(p.dataset.t); } }); }
        edgeEls.forEach(p => { const on = id && (p.dataset.s === id || p.dataset.t === id); p.setAttribute('stroke', on ? '#58c5cf' : 'currentColor'); p.setAttribute('stroke-opacity', on ? 1 : (id ? .08 : .3)); p.setAttribute('stroke-width', on ? 2.2 : 1.2); });
        intEls.forEach(p => { const on = id && (p.dataset.s === id || p.dataset.t === id); p.setAttribute('stroke-opacity', on ? .9 : (id ? .08 : .35)); });
        Object.entries(nodeEls).forEach(([k, el]) => { el.style.opacity = !id || lit.has(k) ? 1 : .28; });
      }
      draw.highlight = highlight; draw.shown = shown; draw.depCount = depCount; draw.edgesAll = edgesAll;
      if (state.sel && nodeEls[state.sel]) select(state.sel); else { detail.textContent = ''; mk('p', 'dt-meta', 'Select a page or an outside service to see what it connects to.', detail); highlight(null); }
    }

    function chip(text, tone, parent) { return mk('span', 'dtg-chip dtg-' + tone, text, parent); }
    function drow(a, b, parent) { const r = mk('div', 'dtg-row', null, parent); mk('span', null, a, r); mk('span', 'dt-meta', b, r); }
    function linkBtn(label, id, parent) { const b = mk('button', 'dtg-link', label, parent); b.type = 'button'; b.addEventListener('click', () => select(id)); return b; }

    function select(id) {
      state.sel = id; detail.textContent = '';
      const n = nodeById[id]; if (!n) { draw.highlight(null); return; }
      if (n.kind === 'third-party-domain') {
        const dom = n.label, info = domainInfo[dom] || {}, b = blast[dom];
        mk('h4', null, dom, detail);
        mk('p', 'dt-meta', 'Outside service · blast radius ' + (info.page_count || 0) + ' page' + (info.page_count === 1 ? '' : 's') + (info.sites && info.sites.length > 1 ? ' across ' + info.sites.length + ' sites' : ''), detail);
        drow('Scripts / stylesheets', (info.scripts || 0) + ' / ' + (info.stylesheets || 0), detail);
        drow('Scripts without SRI', String(info.scripts_without_sri || 0), detail);
        drow('References on pages without CSP', String(info.references_without_csp || 0), detail);
        mk('p', 'dtg-h', 'Controls to review', detail);
        const ctl = (b && b.controls_to_review) || [];
        if (ctl.length) ctl.forEach(c => chip(c, 'warn', detail)); else chip('No missing controls observed', 'ok', detail);
        mk('p', 'dtg-h', 'Pages that load it', detail);
        const ul = mk('div', 'dtg-list', null, detail);
        (info.pages || []).slice(0, 12).forEach(pg => { const pid = 'page:' + pg; if (draw.shown && draw.shown.has(pid)) linkBtn(pagePath(pg), pid, ul); else mk('span', 'dt-meta', pagePath(pg), ul); });
        if ((info.pages || []).length > 12) mk('p', 'dt-meta', '+ ' + (info.pages.length - 12) + ' more', detail);
        mk('p', 'dt-meta', 'Review leads, not a verdict on the vendor. WebGuard never fetches or runs this service\u2019s code.', detail);
      } else {
        mk('h4', null, pagePath(n.label), detail);
        mk('p', 'dt-meta', n.label, detail);
        drow('Content-Security-Policy', n.csp_present ? 'present' : 'not seen', detail);
        const deps = (draw.edgesAll || []).filter(e => e.source === id);
        mk('p', 'dtg-h', 'Loads from ' + deps.length + ' outside service' + (deps.length === 1 ? '' : 's'), detail);
        const ul = mk('div', 'dtg-list', null, detail);
        [...new Set(deps.map(e => e.target))].forEach(t => { if (nodeById[t]) linkBtn(nodeById[t].label, t, ul); });
        if (!deps.length) mk('p', 'dt-meta', 'No outside scripts or stylesheets seen on this page.', detail);
        const outs = (g.internal_edges || []).filter(e => e.source === id && draw.shown.has(e.target));
        if (outs.length) { mk('p', 'dtg-h', 'Links to ' + outs.length + ' page' + (outs.length === 1 ? '' : 's'), detail); const l2 = mk('div', 'dtg-list', null, detail); outs.slice(0, 10).forEach(e => linkBtn(pagePath(nodeById[e.target].label), e.target, l2)); }
        const href = safeHttp(n.label);
        if (href) { const a = mk('a', 'dtg-open', 'Open page ↗', detail); a.href = href; a.target = '_blank'; a.rel = 'noopener noreferrer'; }
      }
      draw.highlight(id);
    }

    onlyBox.addEventListener('change', () => { state.only = onlyBox.checked; draw(); });
    intBox.addEventListener('change', () => { state.internal = intBox.checked; draw(); });
    if (siteSel) siteSel.addEventListener('change', () => { state.site = siteSel.value; state.sel = null; draw(); });
    const pageCount = g.nodes.filter(n => n.kind === 'site-page' && n.site === state.site).length;
    state.internal = true; intBox.checked = true;
    draw();
  }

  window.WGTrustGraph = { render };
})();

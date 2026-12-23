# WebGuard 5.5.0 - Global Threat Intelligence & Fusion Centre redesign

## Changed
- Replaced the two separate intelligence experiences (5.3 geographic dashboard and 5.4 fusion console) with one module in five sections: overview, global threat landscape, intelligence sources, IOC investigation workspace and analytics.
- One KPI strip and one Refresh button. The map's own counts are now labelled as map coverage, so the same figures are no longer repeated in two places.
- Map is smaller (560 px) and sits beside the country table, threat categories and map options.
- Feed health is now one card per source with status, record count, latency, last collection time and how often it was online in recent runs.
- IOC workspace: search plus type and source filters, classification, first seen, last seen or due, a source reference link (CVE rows link to NVD) and a Copy button.
- Analytics: indicator type mix, source contribution, new indicators by first-seen date for 14 days and a collection history kept in this browser only.
- A feed error no longer hides the other feeds: per-feed status is shown even when no feed returns records.
- One stylesheet (global-intel-pro.css). intel_fusion.css is retired.

## Unchanged
- Python backend, API routes and feed integrations (Feodo Tracker, URLhaus, CISA KEV, Blocklist.de option).
- No synthetic indicators, no automatic blocking, no contact with listed indicators.

## Not included
- Investigation status per indicator: WebGuard has no data source for it, so no column was added.

## Built-in world map (replaces Plotly for this module)
- New `wg_worldmap.js` and `wg_world_data.js` draw the country map as SVG: no Plotly, no CDN, works offline.
- Full-width map with country shading, markers for small countries, hover tooltips with malware families, zoom, drag and reset.
- Top countries are listed with names and bars. Plotly is still loaded for other panels.

## Match against your monitored sites
- New card in Intelligence Sources shows the existing `/api/threat-intel/correlations` check (monitored targets' public IPs against Feodo Tracker indicators).
- If the feed returns nothing it says "NOT CHECKED" and never reports a clean result.
- Map labels for the top countries (and Ukraine when listed) plus pulsing markers.
- The animated "Live threat flow" is visible again as its own card under the map (it was hidden in the first 5.5.0 build).
- `dashboard.js`, `threat_flow.js` and `wg_freshness.js` now carry `?v=5.5.0` so browsers cannot keep serving the old cached copies. If the map is blank, hard refresh once (Ctrl+F5).
- Restyled to WebGuard's own theme tokens (neutral dark glass cards, site accent). The custom blue palette is gone.

## NIST CSF 2.0 coverage panel redesign
- Replaced the six summary cards with a matrix: one column per function, one button per category (22 in total), with an icon and label for supported / partly / not covered, never colour alone.
- A summary bar shows the overall split. Selecting a category shows its note and the WebGuard features behind it. The Markdown download and the Overview card are unchanged.
- `csf.js` and `decision.css` carry `?v=5.5.1` so cached copies are replaced.

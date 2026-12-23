# WebGuard 3.9 - Incident view polish

## Fixed
- **Dynamic colours and bar widths were lost** in the modular frontend. When inline `style` attributes were moved into
  `components.css`, 18 styles that depend on data (`width:${...}%`, `color:${...}`) were written to the stylesheet as literal
  text, so they never applied. Risk-aging bars, severity colours, grade colours, attack-type colours, calibration/mix/timeline
  bars and the Overview "Incident priorities" severity labels now take their real values again (`dashboard.js`).

## Changed (Modern theme only; Cyber and Classic are untouched)
- Incident Queue restyled: pill severity badges instead of hexagons, ring score badge coloured by severity, neutral cards,
  softer gauges and lifecycle nodes, smaller gauges, theme-coloured aging bars, a quieter notice box.
- "Still detected" rows are no longer dimmed (the most urgent item looked disabled).

## Added: Grade history chart
- New read-only endpoint `GET /api/health-grades/history?days=30` (1-365) returns the stored hourly grade points per site
  from the existing `grade_history` table. No new tables; nothing is written by this endpoint.
- Incident Queue now shows a **Grade history** line chart (plain SVG, no libraries) with A-D bands, one line per site,
  hover tooltips per point and a legend showing the change over the period. Empty state explains how history fills in.
- Files: `static/js/grade_history.js`, small additions to `components.css`, `modern-theme.css`, `index.html`, `server.py`.
- Chart background is banded by grade (A green to F red) and the axis shows the score ranges (A 90+, B 80+, C 70+, D 60+, F <60).
- Incident Queue gauge 'Items still active' now shows counts (for example '4 of 6') instead of a percentage.

## Added: Site detail page
- Click "View" on any row in Sites > Live Website Monitoring to open a full page for that site: its grade,
  a 30-day grade-history chart, certificate/DNS/headers/uptime tiles, a "Fix first" ranked action list, its
  open incidents, and the attacker IPs seen against it in the live attack log.
- No new scan, check or network request is triggered by opening it; everything is assembled from monitors,
  scans, the incident queue and the live attack log that WebGuard already holds (new read-only endpoint:
  `GET /api/site/<site>`).
- Each attacker IP shows copy-paste examples (nginx, iptables, Cloudflare WAF, ufw) for blocking it on your
  own infrastructure. WebGuard never blocks, contacts, or "fights back" against anything itself.
- Files: `static/js/site_detail.js`, the `#siteDetailOverlay` markup and a "View" button in `index.html`,
  styles in `components.css`/`modern-theme.css`, and `server.py`.

## Added: Site detail page
- Click "View" on any row in Sites > Live Website Monitoring to open a full page for that site: its grade,
  a 30-day grade-history chart, certificate/DNS/headers/uptime tiles, a "Fix first" ranked action list, its
  open incidents, and the attacker IPs seen against it in the live attack log.
- No new scan, check or network request is triggered by opening it; everything is assembled from monitors,
  scans, the incident queue and the live attack log that WebGuard already holds (new read-only endpoint:
  `GET /api/site/<site>`).
- Each attacker IP shows copy-paste examples (nginx, iptables, Cloudflare WAF, ufw) for blocking it on your
  own infrastructure. WebGuard never blocks, contacts, or "fights back" against anything itself.
- Files: `static/js/site_detail.js`, the `#siteDetailOverlay` markup and a "View" button in `index.html`,
  styles in `components.css`/`modern-theme.css`, and `server.py`.

## Fixed: "Fix first" looked like it never changed the grade
- On the site detail page, the three "Fix first" items each compared against the SAME current score, so a deeply
  F-graded site could show "F -> F" on all three even though doing them together does move the grade. The panel
  now shows them applied in order (1st, then 2nd, then 3rd), so the badges read like "F 25 -> F 49", "F 49 -> D 64",
  "D 64 -> C 70" and turn green once a line actually crosses a grade boundary. The underlying scoring and the
  Overview card are unchanged; this is a display-only fix in `site_detail.js`.

## Added: Animated CyberDog mascot
- The CyberDog badge (header and Investigate panel) now has a short "boot" animation on page load, gentle idle
  breathing, independent left/right ear twitches, and a softly pulsing nose, on top of the existing mood-coloured,
  blinking eyes. Pure CSS, no new network or JS logic; disabled automatically for `prefers-reduced-motion`.
- The single `.lg-ear` path (both ears in one `d`) was split into `.lg-ear-l`/`.lg-ear-r` so each ear can animate
  on its own timing. Purely cosmetic; colours and theme behaviour are unchanged.


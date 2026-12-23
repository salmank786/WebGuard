# WebGuard 3.10 - Template UI + operations extras

## Changed
- **Template UI** (default theme, shown as "Template" in the theme button): left sidebar layout, CyberDog logo, flat cards and
  teal accents from the WebGuard Website Template. Cyber and Classic themes keep their original top-bar layout.
  Files: `static/css/template-theme.css`, one `<link>` in `index.html`, label in `static/js/theme.js`.

## Added (all read-only, real data only, nothing simulated)
- **Attack heatmap by hour** (Live Attacks): day x hour grid (UTC) of attack-like requests from the in-memory attack events.
  `GET /api/attack-heatmap?days=7` (1-30). Files: `attack_heatmap.py`, `test_attack_heatmap.py`, `static/js/ops_extras.js`.
- **Setup checklist** (Overview): ticks off connected log source, first website monitor and first scan from existing endpoints.
- **Copy handover note** button on each Incident Queue item: builds a plain-text summary (title, site, priority, status, evidence,
  reasons) ready to paste into an email or ticket. Nothing is written or sent anywhere.
- Styles for the above: `static/css/extras.css` (theme variables, works in every theme).
- **Dark maps** (Template theme): Live attack map, server-location map and threat map use dark tiles, rounded bordered frames and dark
  popups/zoom buttons (`template-theme.css`). The attack map shows a "Waiting for verified events" overlay while no events are mapped.
- **2030 skin** (new default; theme button cycles 2030 -> Template -> Cyber -> Classic): floating glass icon rail that expands on hover,
  aurora background, glass bento cards, neon gradient buttons and headings. Files: `static/css/theme-2030.css`, `static/js/theme.js`,
  head script in `index.html`. Colours/layout only; honours reduced-motion; mobile falls back to the top bar.

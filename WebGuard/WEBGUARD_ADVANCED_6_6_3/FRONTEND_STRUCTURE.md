# WebGuard 3.5 modular frontend

The dashboard frontend has been separated without changing the Flask API routes or backend modules.

- `website/static/index.html` — page structure and external library references.
- `website/static/css/dashboard.css` — original dashboard style blocks.
- `website/static/css/components.css` — generated classes replacing inline style attributes.
- `website/static/js/dashboard.js` — original inline scripts, preserved in their original order.

The Flask app serves these files from its existing `/static/` route. Third-party Plotly and Leaflet CDN references remain unchanged.

3.7 additions:
- `website/static/js/investigation_links.js` - attacker profile, attacker networks and the source self-test (DOM built with `textContent`, no `innerHTML`).
- `website/static/css/investigation_links.css` - styles for those panels, using the existing colour tokens of every theme.

3.8 additions:
- `website/static/js/flags.js` - country flag helper (loaded first), `website/static/flags/` - bundled 3x2 SVG flags with licence.
- `website/static/js/link_map.js`, `website/static/css/link_map.css` - link map renderer (SVG, no libraries), exports and audit table.

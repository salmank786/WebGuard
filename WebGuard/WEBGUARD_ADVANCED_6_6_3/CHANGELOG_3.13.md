# WebGuard 3.13 - Live threat flow map

An animated world map inside **Global Threat Intelligence** (Threat Intel tab), above the existing choropleth. Flat, professional
styling: no glow or shadow, muted colours, theme variables, respects "reduce motion".

## Added
- `website/threat_flow.py` - reshapes the records the panel already fetches (Feodo Tracker, optional Blocklist.de) into map data:
  a balanced sample (max 10 per regional hub, 60 in total), one dot per IP, stable between refreshes.
- `GET /api/threat-intel/flow` - shares the 5-minute feed cache with `/api/threat-intel/overview`, so the feeds are fetched once.
- `static/js/threat_flow.js`, `static/js/world_land.js` (bundled Natural Earth outline, public domain, no map download) and
  styles at the end of `static/css/extras.css`. The DOM is built with `textContent`, so feed text is never parsed as HTML.
- `website/test_threat_flow.py` (9 tests, no network).

## Differences from the standalone script
- No Shodan key and no `ip-api.com` call: it uses the feeds and country centres WebGuard already has.
- Output is an inline panel that refreshes every 5 minutes, not a generated `threat-map.svg`.

## Honest limits
- Arcs are illustrative (hosting location to a regional hub), not observed attacks on your websites. Country-centre positions are
  approximate and marked so in the tooltip. Hosting country is not attacker nationality.

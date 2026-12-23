# WebGuard Advanced 5.3.0

## Global Threat Intelligence — professional redesign

- Rebuilt the Global Threat Intelligence panel with a clear SOC-style information hierarchy, responsive layout, restrained colour system and dedicated collection status.
- Added prominent KPI cards for ingested indicators, represented countries, queried feeds and last update.
- Reframed the map as infrastructure distribution, explicitly distinguishing feed observations from live attack telemetry.
- Added feed provenance and optional enrichment disclosure panels.
- Preserved existing API endpoints, refresh control, feed selection, country aggregation and Plotly map integration.
- Added a compact map layout and collection-state feedback.
- Preserved the analyst caveat: hosting/geolocation is not attacker attribution; feed matches are not proof of compromise.

## Validation

- Python source compilation checked.
- JavaScript syntax checked where Node.js is available.
- HTML IDs checked for duplicates.
- This release changes presentation and status handling; it does not add new threat feeds or claim new telemetry.

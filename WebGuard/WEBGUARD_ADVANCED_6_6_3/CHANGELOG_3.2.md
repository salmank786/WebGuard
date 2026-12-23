# WebGuard Advanced 3.2 — Global Threat Analytics

## Added
- Attack-category filter for the Live Attack Map.
- Independent toggles for animated attack routes and source points.
- Approximate source-concentration overlay based only on recent geolocated access-log events.
- Fit-to-observed-locations and clear-map-effects controls.
- Map summary counters and update timestamp.

## Preserved
- Existing 3.1 Command Deck and Unified Platform overview.
- Existing attack-log watcher, access-log classification, geolocation cache, incident queue, scanner, monitor, threat-intelligence and reporting modules.
- Existing event feed and statistics remain unfiltered when map filters are changed.

## Data and safety notes
- No synthetic events or map points are created.
- Live lines require configured log sources, a public source IP with available geolocation and a monitored destination with a resolved location.
- IP geolocation is approximate and may represent network infrastructure rather than an end user.
- The source-concentration overlay is an approximate coordinate grouping, not a statistically validated heatmap.

## Verification performed
- JavaScript syntax check: 17 inline script blocks inspected; PASS.
- Focused Python tests: 29 passed (`test_attack_logs.py`, `test_attack_insights.py`, `test_integration_core.py`, `test_geolocation.py`).
- Full test discovery could not complete in the build environment because Flask is not installed; server-route and end-to-end runtime tests therefore remain unverified here.

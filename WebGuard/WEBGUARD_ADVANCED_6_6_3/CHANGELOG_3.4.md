# WebGuard Advanced 3.4 — Advanced Threat Intelligence

## Added
- New read-only `GET /api/threat-intel/source-correlations` endpoint.
- Correlates public source IPs observed in configured access logs with exact IP indicators from the existing Feodo Tracker threat feed.
- Groups observed public source events by IP, count, attack categories, site, severity and last-seen time.
- Shows country/city only when the existing background geolocation cache already has a result; it does not initiate extra geolocation requests.
- Displays feed category, country code and ASN/network label when the feed supplies one.
- Feed data is cached for five minutes; event correlation is recalculated from current in-memory log events on each dashboard refresh.
- New Source IP Threat Intelligence panel with exact matches, most-active public sources, manual refresh and 60-second refresh.
- Added the supplied `4444.zip` sample log generator and fixture under `website/demo_data/4444/`, plus a regression test covering all eight attack categories.

## Preserved
- WebGuard 3.3 Security Analyst and its deterministic evidence-led analysis.
- WebGuard 3.2 Global Threat Analytics and coloured Live Attack Map.
- Existing scanner, monitoring, SSL/TLS, DNS, threat intelligence map, incident workflow, history and reports.
- One Flask application, one existing access-log watcher and existing in-memory event store; no duplicate watcher or new database.

## Data and safety notes
- Feed matches are exact-IP investigation leads, not proof of compromise, attacker identity or successful exploitation.
- IP ownership, VPNs, proxies, CDNs and shared hosting can complicate attribution.
- Only globally routable IPs are considered; private, loopback, reserved and invalid addresses are ignored.
- Replay events and events older than 24 hours are excluded from source correlation.
- No source IP is contacted, scanned, blocked or automatically remediated.
- The supplied 4444 sample log is synthetic demonstration data. Its public IPs are map-placement examples, not malicious actors. The fixed file is historical and should appear as replay, not live activity. The generator creates local log lines only and sends no traffic.

## Verification
- Focused regression suite: 21 passed, including 3 source-intelligence tests, the 4444 sample-log test, and existing threat-correlation, attack-log and Security Analyst tests.
- The 4444 sample-log regression verifies all eight attack categories; the fixed historical fixture is correctly marked as replay.
- Python compilation: passed for 49 top-level Python files.
- JavaScript syntax: passed for all 19 inline script blocks.
- Full-suite discovery was attempted, but Flask-dependent route/API tests could not run because Flask is not installed in this build environment. Full endpoint/browser runtime remains to be verified on Windows after the launcher installs `requirements.txt`.

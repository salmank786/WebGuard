# WebGuard 5.4.0 — Global Threat Intelligence Fusion

## New
- Added a read-only multi-source intelligence collector for Feodo Tracker, URLhaus and the CISA Known Exploited Vulnerabilities catalogue.
- Added per-feed health, record counts, collection latency and explicit error states.
- Added a searchable, type-filtered IOC inventory for public IP indicators, URLs and CVE records.
- Added five-minute server-side caching and five-minute browser refresh.
- Added clear provenance and interpretation notices; no synthetic indicators are inserted.

## Data integrity
- Feed counts reflect records returned by each source during collection.
- CISA KEV entries are vulnerability catalogue records, not IP/domain reputation indicators.
- Hosting/geolocation context is not attacker attribution.
- Collection failures remain visible and are not represented as successful feeds.
- The collector is read-only and does not block, scan or contact listed indicators.

## Sources
- Feodo Tracker: https://feodotracker.abuse.ch/
- URLhaus: https://urlhaus.abuse.ch/
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

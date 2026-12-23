# WebGuard Advanced 6.0.0

## Threat Intelligence Engine 1.0 (new "Threat Engine" tab)
- Finds indicators in YOUR data: source IPs of attack-like requests in your access logs (last 24 hours) and third-party domains found by your scans. It never contacts a flagged address.
- Checks each indicator against the public feeds WebGuard already collects (Feodo Tracker for IPs, URLhaus for hosts) and, only if you add a key, AbuseIPDB, VirusTotal and AlienVault OTX.
- Four labels, always with each source and when it was last updated: Confirmed (an authoritative feed lists it, or two strong provider signals agree), Suspicious, Clear (checked, nothing reported), Unverified (no data or not checked yet). The 0-100 score is a documented guide: feed listing 80, strong provider signal +25, weak +10, capped at 100.
- Tabs: Detections, live OSINT map (public feed listings, refreshes every 60 s while open, approximate positions marked), MITRE ATT&CK map (six techniques WebGuard can recognise, with evidence and what to do), Providers.
- Providers are opt-in: paste a free key into abuseipdb_key.txt, virustotal_key.txt or otx_key.txt (or set ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY, OTX_API_KEY) and restart. Lookups send the IP or domain to that provider; private addresses are never sent. Lookups run slowly in the background, are cached for 6 hours and stop at a daily cap (AbuseIPDB 900, VirusTotal 400, OTX 1000).
- Not in 1.0: CVE matching to software, detection history, automatic alerts and reports. Provider calls could not be tested against the live services here; they are tested with fake responses. Your first run with a key is the real test.
- New routes (read-only): /api/ti/detections, /api/ti/attack-matrix. New files: ti_engine.py, static/js/threat_engine.js, static/css/threat_engine.css, key files, tests.
- The Global Threat Intelligence tab is kept as it was.

## Carried from earlier 5.x versions
- Change Watch, CSF action plan, Global Threat Intelligence tabs, URLhaus key file.

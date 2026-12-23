# WebGuard Advanced 5.7.0

## Global Threat Intelligence: tabs, attacks on your sites and scanner
- The panel is now five tabs instead of one long scroll: Overview map, Your sites, IOC search, Analytics, Sources. The last tab is remembered for the browser session.
- New "Attacks on your sites (last hour)" number in the top strip, from your own access logs.
- New "Your sites" tab: seen-attacking-you (feed IPs that also appear in your logs), monitored sites against the Feodo list, scanner grade per site, attack countries, and a live attack feed whose IPs open in Investigate.
- Honest empty states: attack-log monitoring off, feeds offline, no monitors, or nothing located. Nothing is simulated.
- Read-only. No new endpoints. Uses /api/attack-logs/live, /api/health-grades, /api/threat-intel/fusion and /api/threat-intel/correlations. WebGuard still never contacts or blocks an attacker or a listed indicator.
- Limits: feed matching covers the newest 2,000 records per source kept by the fusion feed; attack data is held in memory and is lost on restart; locations are approximate.
- New files: static/js/gti_live.js, static/css/gti_live.css, test_gti_live.py.
- The Overview tab keeps its original feed map. There is no live attacks map.

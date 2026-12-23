# WebGuard Advanced 6.1.0

## Live OSINT (replaces the OSINT map in the Threat Engine tab)
- New "Live OSINT" tab: the newest indicators from open sources, newest first, with how long ago each was first seen: Feodo Tracker (botnet C2 IPs), URLhaus (malware URLs) and ThreatFox (recent IOCs).
- The screen refreshes every 30 seconds with a countdown and a "Refresh now" button. New indicators since the last refresh pulse on the map (a still ring for people who prefer reduced motion). Items first seen in the last 15 minutes are drawn larger and brighter.
- Each source shows its state, record count, how many were first seen in the last hour, and when it was last collected. Filter by source.
- Honest about "real time": these open feeds are regenerated about every five minutes and WebGuard asks them no more often than that, so this is near real time, not instant. No open feed shows every threat on the internet. The screen says so.
- ThreatFox needs your free abuse.ch Auth-Key, the same one as URLhaus (urlhaus_key.txt). Without it the source shows "needs your free key" and the rest still works.
- ThreatFox indicators with confidence 50 or more also count as a feed listing in Detections (Confirmed); lower-confidence ones appear on the stream marked "Low confidence" and are not used for labels.
- Only IP addresses can be placed on the map (approximate location from the IP; the lookup sends only the listed IP, never your data). URLs are shown as hxxp so they cannot be clicked by accident. WebGuard never contacts a listed address.
- New route (read-only): /api/ti/osint-live. New files: osint_live.py, test_osint_live.py.

## Carried from 6.0.0 and earlier
- Threat Intelligence Engine (Detections, ATT&CK map, Providers), Change Watch, CSF action plan, Global Threat Intelligence tabs.

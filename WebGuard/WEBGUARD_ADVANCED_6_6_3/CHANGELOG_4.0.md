# WebGuard Sentinel Intelligence 4.0

## Delivered in this build
- **3.29 – Real telemetry integration:** Sentinel reads the existing AttackMonitor event stream; it does not create a second watcher or event store.
- **3.30 – Attack Behaviour Intelligence:** groups observed public source IPs by recorded techniques, sites, paths and first/last observation.
- **3.31 – Attack Relationship Graph:** links source IP, site label and requested path using shared observed attributes. These are correlations, not attribution.
- **3.32 – Real-Time Attack Storyboard:** chronological view of actual classified access-log events.
- **3.33 – Adaptive Threat Intelligence foundation:** historical behaviour profiles within the current in-memory observation window. Profiles reset when WebGuard restarts; no external reputation is invented.
- **3.34 – Evidence-Based Incident Investigation:** exposes source evidence alongside existing saved scan and incident queue counts.
- **4.0 – Unified Sentinel Intelligence Centre:** new dashboard panel, API, explicit NO DATA states and 15-second refresh.

## Data integrity and limitations
- Uses configured Apache/Nginx, IIS W3C, Cloudflare Logpush NDJSON or supported custom JSONL access logs through the existing adapter.
- Replay events, private/reserved IPs and invalid IPs are excluded from public-source behaviour profiles.
- No simulated attacks, random IPs, fabricated locations, automatic blocking, active exploitation or attacker attribution.
- The current AttackMonitor event stream is in memory and is lost on restart. Historical persistence is not claimed.
- Empty telemetry means no evidence currently available, not that the website is safe.
- Graph relationships are shared observed attributes, not proof of common control.

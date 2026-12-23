# WebGuard 3.12 - Campaign correlator (OSINT on your own logs)

Turns "8 attacker IPs" into "2 likely campaigns", with the evidence shown. Read-only: it uses only the attack events already in
memory plus network lookups you already cached; it makes **no network request** and never contacts any IP.

## Added
- **Campaign correlator** panel under the Live attack map. Sources are linked by named, weighted signals: same network range (/24, /48),
  same network owner (only if cached), same scanning tool, same user-agent, the same *uncommon* path, active at the same time.
  A link needs score >= 3 and at least one signal about what was done (tool, user-agent or uncommon path), so network + timing alone never groups sources.
  Paths or user-agents seen from more than 6 sources are treated as background noise, not a fingerprint.
- Each campaign shows confidence (high / medium), evidence with pair counts, countries, networks, attack types, sites and its source IPs
  (click one to open the attacker profile).
- **Export** for your own tools: Copy IP list, CSV and plain blocklist (txt), with a warning header. Exports are written to the audit log.
- **Show on map** flies to the campaign's located sources (works with the 3.11 command layer).
- Endpoint `GET /api/campaigns` (`?format=csv|txt&id=...`). Files: `campaigns.py`, `test_campaigns.py`, `static/js/campaigns.js`, additions in `extras.css`.

## Honest limits
- A campaign is a lead, not attribution. Shared hosting, VPNs, carrier-grade NAT and popular scanners put unrelated parties together;
  review before blocking anything. Nothing here identifies a person.
- Events live in memory and are lost on restart; user-agents are stored truncated to 80 characters.

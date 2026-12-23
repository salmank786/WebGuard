# WebGuard Investigation Engine

A new, separate component: investigate one domain or public IP and get structured, evidence-backed leads plus a saved, exportable case.
Lives in `website/investigation/`; UI is the **Investigation Engine** panel on the dashboard.

## Modules (development priority order)

| # | id | What it does | Data source | Contacts target? |
|---|---|---|---|---|
| 1 | `search` | robots.txt, sitemaps, noindex directives, Internet Archive history, exposure-query pack, optional search-API provider | target + web.archive.org | **yes** |
| 2 | `dns` | A/AAAA/NS/MX/TXT/CAA/SOA, DNSSEC state (signed / unsigned / bogus) | Cloudflare DoH | no |
| 3 | `whois` | Registrar, dates, status, nameservers, DNSSEC delegation, expiry/new-domain/lock findings | RDAP (rdap.org) | no |
| 4 | `ip_asn` | Origin ASN + prefix, network owner, reverse DNS, CDN/cloud labelling | Team Cymru DNS via DoH, RDAP | no |
| 5 | `geo` | Location/timezone per IP | WebGuard's existing `ipwho.is` provider and **shared cache** | no |
| 6 | `subdomains` | Passive CT-log discovery, resolution state, dangling-CNAME takeover candidates | crt.sh + DoH | no |
| 7 | `tls` | Certificate/chain/key/protocol/cipher (existing `cert_intel`) + HSTS | target:443 | **yes** |
| 8 | `email` | SPF + DMARC (existing `email_auth`), DKIM selector probing, MTA-STS, TLS-RPT | DoH | no |
| 9 | `threat` | Feodo feed match, **read-only** sightings in the Live Attack Monitor, monitored-site state and DNS drift | existing feed collector + monitor views | no |
| 10 | `reports` | JSON / Markdown / standalone HTML export of any saved case | stored case | n/a |

Active modules (`search`, `tls`) are skipped unless the request has `"authorized": true` (the literal boolean).

## API (all under `/api/investigation/`)

- `GET modules` — registry
- `POST run` `{target, modules?: [ids], authorized?: true}` — runs, stores and returns a case
- `GET cases`, `GET cases/<id>`, `DELETE cases/<id>`
- `GET cases/<id>/report?format=html|md|json`

Targets are validated: URLs/hosts/IPs accepted; credentials, private/loopback/link-local/reserved IPs, single-label and internal names rejected.
At most two investigations run at once (HTTP 429 otherwise).

## How it integrates with existing WebGuard code (and what it does not touch)

- **Live Attack Monitoring is unchanged**: `attack_logs.py`, `monitor.py`, `threat_intel.py`, `source_intel.py` have zero edits (verified by file diff).
- `server.py` gained one block appended before `__main__` that registers the routes and builds the bridges. Nothing else in it changed.
- `investigation/shared.py` is the only place the engine reaches other subsystems, and every bridge is one-way and fail-safe:
  - attack events: `AttackMonitor.recent_events()` (a copy; the engine never writes events, config or tailers, and never starts the watcher)
  - geolocation: `monitor.geolocate_public_ip` (shares its 24 h cache, public IPs only; no extra lookups for already-seen addresses)
  - monitor view: `Monitor.overview()` (read-only)
  - threat feed: `threat_intel.collect` behind a 5-minute cache; failed/empty downloads are not cached
- Storage: one **new** table `investigation_cases` in the existing history DB (so existing backup/restore covers it). Existing tables are never altered. Keeps the latest 200 cases.
- `integration_core.py` lists the engine as a 14th module in the platform overview (status "ready"; no checks are triggered by that view).

## Honest limits

- No search engine is scraped (terms of service). `search` gives you ready-made queries and uses a provider only if you plug one into `Context(search_provider=...)`.
- Subdomain discovery is passive (CT logs and the target's own DNS). No brute forcing, no zone-transfer attempts.
- DKIM selectors are arbitrary, so "none found" means none of 17 common names matched, not that DKIM is absent.
- A lookup that fails is reported as a failure (status `partial`), never as "nothing found".
- IP geolocation is approximate and often describes a CDN edge; the engine says so when ASN data shows shared infrastructure.
- Findings are leads for a human analyst, not verdicts. Only investigate systems you own or are authorised to assess.
- Passive modules send the investigated name to third parties (Cloudflare DoH, rdap.org, crt.sh, Team Cymru via DoH, Internet Archive).

## Tests

`website/test_investigation.py` (44 tests, no real network: DNS/HTTP/TLS/geo/feeds are injected fakes). Run: `cd website && python -m pytest test_investigation.py`.

## Not yet verified

All network sources were exercised only through fakes in this build environment. Please do one live smoke test on your machine
(for example `example.org` with all modules) to confirm Cloudflare DoH, RDAP, crt.sh and Cymru responses parse as expected.


## Links to the rest of the dashboard (3.7)

- **Queue:** `investigation/queue_bridge.py` turns findings of saved domain cases into Incident Queue items (per domain and module the newest clean result wins; a partial result never erases a finding). `evaluate_rerun` judges a single-module re-run for Verify fix: a missing finding after a failed or partial lookup is *inconclusive*, never *fixed*.
- **Attackers:** `website/attacker_profile.py` runs only the passive `ip_asn`, `geo` and `threat` modules against an observed attacker IP and caches the result in the `attacker_networks` table (separate from `investigation_cases`).
- **Self-test:** `investigation/selftest.py` probes each public source with `example.org` and `8.8.8.8`. The engine itself is unchanged: no module, route or table of the original engine was altered.

## Link map and audit (3.8)

- `investigation/graph.py` turns saved cases of one domain into nodes and edges with evidence and a confidence class; it only reads cases (no network). `investigation/country_names.py` maps ISO codes to names for the flag labels.
- `website/audit_log.py` keeps an append-only local audit trail; the actor is the OS login running WebGuard (WebGuard has no user accounts).

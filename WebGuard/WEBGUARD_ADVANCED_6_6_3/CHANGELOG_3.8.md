# WebGuard Advanced 3.8 - OSINT link map, country flags, audit log

Builds on 3.7. Nothing in the Investigation Engine, the attack-event store or the scanner was changed; the link map reads saved cases only.

## Added
- **OSINT link map** (`investigation/graph.py`; `GET /api/link-map/targets`, `GET /api/link-map`, `POST /api/link-map/networks`; Investigate tab).
  Draws the assets of one investigated domain: the domain, hostnames (subdomains, mail hosts, nameservers, external CNAME targets), IP addresses,
  networks (ASN), registrar, certificate and SPF/DMARC records. Built only from saved investigation cases (per module the newest clean result wins;
  a newer partial result never replaces an earlier clean one) plus cached network lookups. Nothing is fetched when the map is drawn.
  - Every link carries a **confidence class** and its **evidence** (source, module, case, time, detail): *confirmed by a record* (DNS, RDAP, certificate
    logs, Team Cymru, TLS handshake), *inferred* (derived from two or more records, currently "two hosts in the same network with no shared IP", at most 12), and
    *similarity only* (reserved; nothing in the current evidence produces it, so no look-alike links are drawn).
  - Subdomain takeover candidates, a missing or `p=none` DMARC policy, missing SPF and certificates expiring within 30 days are flagged with a red outline as
    leads to confirm. The map shows the 40 most relevant hosts and says how many are hidden.
  - Click an asset or a link for its evidence (with a link to the saved case report); drag assets to rearrange; toggle link labels and inferred links;
    **Export JSON** (full graph with evidence) and **Export SVG** (standalone, flags embedded, no scripts).
  - **Look up networks for this map** (confirmation first) finds the network owner and country of up to 12 IPs without a record, passively
    (`ip_asn`, `geo`), cached in the existing `attacker_networks` table. Only organisation assets are drawn: no people, usernames or profiles.
- **Country flags.** 254 flag images are bundled in `static/flags/` (MIT licence, from the `country-flag-icons` package), so they work offline and on Windows, where flag emoji are not drawn.
  Shown on IP and network nodes of the link map, in the attacker profile and attacker networks, and in the live feed, top sources and top countries.
  A flag shows the registry country of an IP block or the approximate location of an IP (the map says which); it never identifies a person. Missing flag files fall back to the two-letter code.
- **Audit log** (`audit_log.py`; `GET /api/audit`, CSV with `?format=csv`; Investigate tab). Records investigation runs (target, modules, whether authorisation was ticked), deleted cases,
  Verify fix re-checks, queue status changes, attacker and link-map network lookups and source self-tests. WebGuard has no user accounts, so the actor is the operating-system login and computer
  name that runs WebGuard. Entries cannot be edited or deleted from the dashboard; the newest 5,000 are kept; CSV export neutralises spreadsheet formulas. Auditing can never break the action it records.

## Frontend
- New: `static/js/flags.js` (loaded first), `static/js/link_map.js`, `static/css/link_map.css`. All server text is inserted with `textContent` or `setAttribute`, never `innerHTML` (the flag helper builds markup only from a validated two-letter code).
- A small change in `dashboard.js` adds flags to the live feed, top sources and top countries; `investigation_links.js` adds flags to profiles and network groups.

## Tests
- New: `test_link_map.py` (13), `test_link_map_routes.py` (8), `test_audit_log.py` (4).
- Checked in headless Chromium with a saved investigation of a sample domain: 24 assets and 25 links drawn, 8 then 12 flags on the map after a confirmed network lookup, evidence panel with confirmed chip and case link,
  JSON and SVG exports (12 flags embedded, no script tag), audit table, flags in the attack tables, no JavaScript errors. Sample data and faked lookups only.

## Not verified here
- The live sources were not reachable from the build environment, so a map from your own real investigation is the real test: run an investigation with the DNS, Subdomains, IP/ASN and Email modules, then open the Link map.
- Layout is a fixed radial arrangement: very large maps (many hosts) can have overlapping labels; drag assets to separate them.

# WebGuard 4.2.0 — Digital Trust Intelligence

This release builds on the supplied WebGuard Sentinel Intelligence 4.0 package and preserves the existing website scanner, real-log Live Attack Monitor, SOC dashboard, Sentinel Intelligence, Investigation Engine, incident workflow, link map, scan history and exports.

## Release progression: 4.1.0 → 4.2.0

- **4.1.0 — Dependency Trust Graph:** unified view of saved-scan pages and observed external script/stylesheet domains.
- **4.1.1 — Script Integrity Review:** highlights external scripts without Subresource Integrity (SRI). Existing scans do not contain downloaded script bytes, so this release does not claim to hash remote JavaScript content.
- **4.1.2 — Third-party Trust Assessment:** surfaces observed SRI and Content-Security-Policy presence as review signals, not vendor reputation or a trust verdict.
- **4.1.3 — Website Exposure Drift:** compares current and previous saved scans for newly observed and removed resource references/domains.
- **4.1.4 — Hidden Dependency Visibility:** presents all external script/stylesheet references that the existing static scanner captured. Runtime-injected scripts, iframe internals, API calls and browser-only imports remain outside this inventory.
- **4.1.5 — Attack Surface Blast Radius:** maps each observed external dependency to pages that loaded it and lists controls to review.
- **4.2.0 — Digital Trust Intelligence Centre:** adds the integrated dashboard, API endpoint, evidence limitations and automated tests.

## New API

`GET /api/digital-trust` returns saved-scan dependency inventory, drift, page/domain relationships, blast-radius context, metrics and limitations. It does not make external requests.

## Evidence and safety guarantees

- No generated/demo attack events, fake vendors, fabricated IPs, locations, scores or statistics.
- Empty evidence is shown as **NO DATA**.
- A changed dependency is a review lead, not proof of compromise.
- SHA-256 fingerprints in this release cover observed reference metadata only, not remote JavaScript/CSS bytes.
- No third-party code is fetched or executed by this module.
- Existing scanner authorization, same-site bounds and crawl limits remain unchanged.

## Verification

Run `python -m pytest website/test_digital_trust.py` from the project root. The tests cover inventory, drift, graph/blast-radius output and the no-data state. Full browser/live-log operation still depends on the local machine's configured dependencies and real log source.

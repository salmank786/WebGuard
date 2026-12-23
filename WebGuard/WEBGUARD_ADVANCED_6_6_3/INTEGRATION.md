# WebGuard integration record

## Final application

The two supplied projects are combined into one WebGuard application. The first project provides the Flask dashboard, browser crawler, passive security review, exports, and the initial archive-assisted orphan pipeline. The second project provides the research workflow and evaluation scripts for historical-page discovery.

## Runtime flow (one dashboard and one scan)

1. Validate the submitted HTTP(S) URL and public host.
2. Crawl same-origin pages with a maximum of 100 unique target page URL attempts.
3. Build the internal-link graph and collect passive security observations.
4. Query Internet Archive CDX for historical URLs on the same origin.
5. Remove URLs already found or linked by the crawl and non-page resources.
6. Apply DUDe dynamic-URL filtering.
7. Probe candidate pages for live HTTP 200 HTML responses.
8. Apply the page-size filter.
9. Compare current and archived page content using 64-bit FNV-1a SimHash over word 8-grams.
10. Calculate orphan scores and apply the configured cutoff.
11. Classify error, copyright, boilerplate, redirect, and frame pages; follow same-origin targets within the hop limit.
12. Return the crawl graph, security findings, orphan candidates, attempt accounting, and pipeline funnel in the same JSON response for the same dashboard and export workflow.

## Where the two projects meet

| Research project capability | Integrated WebGuard implementation |
|---|---|
| Archive history / last-seen candidates | `website/server.py` — `archive_candidates()` |
| Non-page resource filtering | `website/orphan_steps.py` — `filter_resources()`; runtime extension filtering in `server.py` |
| DUDe | `website/orphan_steps.py` — `dynamic_url_detection()` |
| Live-page check | `website/server.py` — bounded `get_page()` |
| Size-based filter | `website/orphan_steps.py` — `size_filter()` |
| SimHash and similarity | `website/orphan_steps.py` — `simhash()` and `similarity()` |
| Orphan scoring | `website/orphan_steps.py` — `orphan_score()` |
| Page labelling / redirect and frame follow | `website/orphan_steps.py` — `classify_page()` and `classify_with_follow()` |
| Pipeline funnel | `website/server.py` — `pipeline_funnel` response |
| Local research fixtures and accuracy scripts | `research_reference/`, run from the dashboard's **Research evaluation** tab through `website/research.py` and `POST /api/research/run` (local test site only, never a real website) |

## One implementation (merged)

`research_reference/score_pages.py` no longer has its own fingerprint and scoring code. It imports `simhash`, `similarity` and `orphan_score` from `website/orphan_steps.py`, so the **Research evaluation** tab tests the same methods that scan real websites. (The original research script used 8-character pieces and age scaled by the oldest page; the scanner uses word 8-grams and the paper's formula. The merged version uses the scanner's.)

## Anomaly signal

`website/anomaly.py` ranks crawled pages with a robust z-score (median and MAD, cut-off 3.5) on page size, outgoing links, inbound links, missing security headers and indicator count. It needs at least 5 pages. It is a prioritisation signal, not a vulnerability or risk label.

## Important interpretation

A result is a **potential orphan candidate**, not proof. If the crawl hits its page-attempt limit, archive leads are explicitly marked as uncertain because unvisited pages may link to them. Internet Archive coverage can be incomplete. Security indicators and missing headers are observations requiring manual review, not confirmed vulnerabilities.


## Global Threat Intelligence (2.3 integration)

A separate dashboard panel retrieves the uploaded threatmap project's Feodo Tracker feed. Optional Blocklist.de sampling is disabled by default; when enabled, up to 100 public IPs are sent to ip-api.com's free HTTP-only, non-commercial geolocation service, as described by the supplied threatmap project. The panel refreshes no faster than every five minutes and is independent of the website monitoring engine. It shows known-bad infrastructure hosting locations, not attacker nationality. Requires `plotly` and `pycountry` from requirements.txt and Internet access to the feeds/CDN. No synthetic demo data is used in the integrated live panel.

### 2.4 Threat Correlation API

`GET /api/threat-intel/correlations` compares current public DNS IP observations from `MONITOR.overview()` with Feodo Tracker indicators. Results are cached for five minutes and correlation observations are stored in the local SQLite history database. The endpoint is read-only with respect to monitored targets.


## WebGuard Advanced 3.0 — Unified SOC Command Centre preview

The platform now has a single operational registry in `website/integration_core.py`. The registry describes the fourteen feature modules (including the Investigation Engine, see `INVESTIGATION_ENGINE.md`) and builds a read-only status snapshot from the existing monitor overview, access-log watcher, saved scan count and active monitor alerts. `GET /api/platform/overview` is the stable API contract used by the new Unified Platform Status dashboard panel.

This is deliberate orchestration, not a monolithic rewrite: `server.py` remains the single Flask application entry point, `webguard_history.sqlite3` remains the shared history store, and feature logic stays in its own module (for example `monitor.py`, `attack_logs.py`, `cert_intel.py`, `threat_intel.py`, `incident_queue.py` and `site_insights.py`). Each module can be tested independently and can be upgraded without duplicating the application.

The status API does not initiate scans, network checks, feed downloads or geolocation lookups. It reads existing local state only. `ready` means a capability is available; it does not claim that a fresh check has been performed. Attack counts remain sourced from configured web-server access logs and are not generated by WebGuard.

Tests for the registry are in `website/test_integration_core.py`. The browser panel refreshes every 15 seconds and can also be refreshed manually.


## WebGuard Advanced 3.4 — observed source-IP threat correlation (preserved in 3.5)

`website/source_intel.py` provides pure, testable aggregation and exact-IP matching for public source addresses already observed by the existing `ATTACK` access-log watcher. `GET /api/threat-intel/source-correlations` obtains Feodo Tracker indicators through the existing `threat_intel.py` collector (cached for five minutes), then correlates them with the current in-memory event set. The endpoint recalculates event matches without starting a second watcher, adding a second event store, or writing a duplicate database.

Only globally routable addresses are eligible. Replay events and events older than 24 hours are excluded. Country/city is read only from the existing geolocation cache; feed-provided ASN/network labels are shown only when present. A match is an investigation lead, not proof of compromise or attribution. No source IP is contacted, scanned, blocked or remediated.

WebGuard 3.5 removes the previously bundled `website/demo_data/4444/` sample-log generator and fixture. No synthetic request events are included or loaded by the live monitoring path. See `UNIVERSAL_LOG_INTEGRATIONS.md` for supported real log formats and setup requirements.

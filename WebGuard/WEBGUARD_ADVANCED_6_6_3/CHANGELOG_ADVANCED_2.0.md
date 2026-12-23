# WebGuard Advanced 2.16 — SOC Command Dashboard

## 2.16 dashboard update
- Added a SOC Command Snapshot directly below the dashboard welcome panel.
- Added rolling five-minute and one-hour attack-indicator counters, unique source IP count, observed category count and process request count.
- Added a six-bucket, last-hour activity chart based on actual event timestamps.
- Added an observed attack-category mix using the existing eight category colours.
- Added a compact latest-events panel and direct navigation to the full Live Attack Map.
- The new panel polls the existing local `/api/attack-logs/live` endpoint every five seconds; no new backend routes or simulated events were introduced.
- Responsive layout for desktop, tablet and mobile widths.

## Evidence and limitations
- The dashboard displays only events classified from configured web-server access logs.
- It does not generate synthetic traffic or claim that an attack succeeded.
- The activity chart uses the event history returned by the in-memory monitor (up to its configured retention); it is not a complete historical log analytics store.
- Geolocation, country attribution and animated routes remain approximate and depend on public-IP lookup availability and a resolved monitored-site destination.

# WebGuard Advanced 2.0 – implementation notes

## Implemented in this build

1. **Fast scan mode** – retains the same-origin crawl and page-attempt limits, uses a fixed one-second inter-page delay, and skips the optional `networkidle` wait. This can improve completion time on sites with persistent background requests, with the trade-off that some late-loaded content may be missed.
2. **Advanced scan mode** – retains the optional bounded `networkidle` wait and configurable 1–5 second delay for pages that may load content after DOM readiness.
3. **SQLite scan history** – stores completed scan JSON and a compact summary locally in `website/webguard_history.sqlite3`. The dashboard lists the latest 25 scans. The API also provides a saved result by scan ID.
4. **Performance reporting** – reports elapsed scan time and successful pages per second. This is an observed run metric, not a claim of benchmarked speedup.
5. **Dashboard additions** – mode selector, run performance display, and Scan history tab.

## Preserved safeguards

- User must confirm ownership or explicit authorization.
- Maximum of 100 unique target page URLs attempted per scan.
- Public-IP validation and same-origin navigation restriction remain in place.
- Passive checks only; no form submission or exploit payloads were added.
- Orphan results remain candidates requiring manual verification.

## Verification performed in the build environment

- Python bytecode compilation: **PASS** for all website and research Python modules.
- Browser JavaScript syntax check (`node --check`): **PASS**.
- Anomaly and orphan-step unit tests: **18 PASS**.
- Full Flask integration/end-to-end tests: **NOT RUN** because Flask and the other third-party packages are not installed in this isolated build environment and package installation could not reach the package index. Run the full suite on Windows after installing `requirements.txt` and Playwright Chromium.

## Important performance interpretation

Fast mode is an alternate collection strategy, not a promise that every target will scan faster. Actual throughput depends on server response times, JavaScript rendering, network latency, and the number of archive candidates. Compare the performance metrics across repeated scans of the same authorized test site before drawing conclusions.

## Live Operations Centre update

- Added `/api/live-stats`, a read-only endpoint that exposes the current scan's real counters.
- Added a Live Operations Centre to the dashboard with discovered/attempted/remaining pages, active requests, successful and failed responses, orphan candidates, security findings, elapsed time, request rate, links discovered, and a progress bar.
- Dashboard polls the endpoint once per second while a scan is running; it does not refresh the page.
- Scan progress is updated during the crawler and archive-candidate probing stages. Counters are observations from this run, not simulated values.
- A second simultaneous scan is rejected with HTTP 409 so the single live-stat stream cannot be overwritten by another scan.
- `progress_percent` is an approximate attempt-budget indicator while work is in progress; it reaches 100% only after final analysis completes. It is not a percentage of all possible URLs on the target website.

## Additional verification for this update

- Python compilation: **PASS**.
- Dashboard JavaScript syntax (`node --check`): **PASS**.
- Anomaly and orphan-step unit tests: **18 PASS**.
- Flask route/integration tests: **NOT RUN** in this build environment because Flask is not installed here. The Windows environment must run the full application and endpoint checks after installing `requirements.txt` and Playwright Chromium.

## Continuous monitoring and scheduled scans

- Added an opt-in recurring scan scheduler with 5, 15, 30, 60, 360-minute and daily intervals.
- Added dashboard controls to save/enable a schedule and stop future scheduled runs.
- Scheduler settings are stored in the local SQLite history database and resume when WebGuard is started again.
- Scheduled scans use the same `/api/crawl` validation and bounded crawl limits as manual scans.
- Live Operations Centre now polls continuously so it can display counters during scheduled scans as well as manually started scans.
- Scheduled scans require an explicit authorisation confirmation and a publicly resolvable HTTP(S) target.
- The WebGuard process must remain running; scans do not execute while the computer is shut down or WebGuard is closed. An in-progress scan is allowed to finish when a schedule is stopped; no later scans are queued.

## Live monitoring module and test fix

- Added `website/monitor.py`, API routes under `/api/monitor/*`, and a "Live Website Monitoring" dashboard panel: uptime, HTTP status, response time, TLS expiry/trust, DNS, security-header and content-change detection, with incident history (opened / changed / recovered).
- Added `website/test_monitor.py` (19 tests; local HTTP and self-signed HTTPS servers, no real site).
- Fixed `test_website.py`: the `server.time` stub lacked `perf_counter`/`localtime`, so all 8 end-to-end tests crashed after the Live Operations Centre update. The stub is now a proxy of the real `time` module with only `sleep` recorded.
- Verified in the build environment: 30 existing unit tests, 19 monitor tests, 8 end-to-end tests (146 s, real Chromium) and a browser run of the new panel all pass.

## Advanced 2.3 — Global Threat Intelligence
- Added a separate Global Threat Intelligence dashboard panel using the supplied threatmap feed parsing and Plotly map implementation.
- Live panel uses Feodo Tracker by default; optional Blocklist.de sampling/geolocation is opt-in and discloses its third-party HTTP IP lookup.
- Added five-minute server-side feed caching and top-country indicator summary.
- Kept the existing website monitoring engine and its Global Live Operations map separate and unchanged.

## WebGuard Advanced 2.4 – Threat Correlation & Incident Centre

- Added exact public-IP correlation between monitored website DNS observations and Feodo Tracker indicators.
- Added a dashboard panel showing current matches, feed coverage, timestamps and historical observations.
- Added local SQLite persistence with first-seen/last-seen timestamps and open/cleared status.
- Correlation is read-only; no IP blocking, website modification or automated response is performed.
- A match is an investigation lead, not proof of compromise. Shared hosting and CDN infrastructure may cause false positives.
- Correlation uses the Feodo feed already configured for Global Threat Intelligence and refreshes on a five-minute cache.

## WebGuard Advanced 2.4.1 – SOC Dashboard Navigation
- Added a responsive sticky navigation bar linking the scanner, live statistics, website monitoring, operations map, threat intelligence, incident centre and scan analysis.
- Added a Security Dashboard welcome panel with quick links to start a scan or add a website monitor.
- Added section scroll offsets for the sticky navigation and mobile-friendly navigation styling.
- Existing scanner, monitoring APIs, threat feeds, correlation logic and data storage are unchanged.

## WebGuard Advanced 2.5 – Scan diff
- Added `website/scan_diff.py`, a standard-library comparison of two saved scan results.
- Added `GET /api/history/compare` and a **Scan diff** tab with two scan selectors and a results view.
- Added `website/test_scan_diff.py` (4 tests). Verified in the build environment: new unit tests pass, Python compiles, dashboard JavaScript syntax checks pass, and the endpoint was exercised with the Flask test client (200, 400, 404 cases).
- Not re-run here: the browser end-to-end suite (`test_website.py`). Run it on Windows after updating.
- No changes to the scanner, monitoring, threat feeds or stored data format.

## WebGuard Advanced 2.6 – Incident queue
- Added `website/incident_queue.py`: explainable ranking of monitor incidents, stored threat correlations and latest-scan findings (standard library only).
- Added `GET /api/incidents/queue`, an Incident Queue dashboard panel with score reasons, and a navigation link. The panel refreshes every 30 seconds.
- Added `website/test_incident_queue.py` (6 tests). Verified in the build environment: unit tests pass, Python compiles, dashboard JavaScript syntax checks pass, and the endpoint returned the expected ranking with seeded monitor, threat and scan data.
- Not re-run here: the browser end-to-end suite (`test_website.py`) and a visual check of the new panel. Run both on Windows.
- No changes to scanning, monitoring, threat feeds or the stored data format.

## WebGuard Advanced 2.7 – HUD theme
- Restyled the dashboard to a blue command-centre look (CSS override block only; removable).
- Hexagon severity badges for the Incident Queue.
- Verified in the build environment with sample data: the page loads with no JavaScript errors and the panels, tables, tabs and buttons render in the new style. Not checked here: map panels (they need internet), other screen sizes, and `test_website.py`.

## WebGuard Advanced 2.8 – Incident workflow and risk panels
- Added `website/incident_workflow.py`, `POST /api/incidents/status`, a stable `key` on queue items, and `metrics` in `GET /api/incidents/queue`.
- Added gauges, risk aging, lifecycle hexagons, alerts strip and Assign/Resolve/Close/Reopen buttons to the Incident Queue panel.
- Added `website/test_incident_workflow.py` (6 tests) and one more queue test.
- Verified in the build environment with sample data: unit tests pass; the endpoint rejected an invalid jump (400), non-JSON (415) and an unknown key (404); valid transitions worked; the page loaded with no JavaScript errors and a button click updated the queue in a real browser.
- Not checked here: other screen sizes, the map panels (need internet) and `test_website.py`.
- New table `incident_workflow` is created automatically; existing data is untouched.

## WebGuard Advanced 2.9 – Verify fix, site health grade, third-party scripts
- Added `third_party.py` (script/style inventory with SRI state and scan-to-scan diff), `health_grade.py`, and verification storage in `incident_workflow.py` (the `incident_workflow` table gains `verified_utc` and `verify_result`; existing tables upgrade automatically).
- Added `POST /api/incidents/verify`, `GET /api/health-grades`, `GET /api/third-party`; the crawler stores `external_refs` per page and `third_party` per scan; Scan diff reports new external domains and lost SRI.
- Dashboard: health-grade cards, Verify fix button and result chips, Third-party scripts tab.
- Fixed during testing: monitor-only grades used 5 tracked headers instead of the monitor's 6.
- Verified in the build environment with sample data: unit tests pass (health grade 8, third-party 5, workflow 8, scan diff 5); verify moved an item from still detected to verified fixed with a fake probe; non-monitor items were refused with an explanation; the dashboard rendered with no JavaScript errors and the tab, button and scan diff worked in a real browser.
- Not verified here: the crawler hook that fills `external_refs` during a real crawl (the crawler refuses private addresses and the sandbox has no internet, so only the extraction code and compilation were tested), other screen sizes, and `test_website.py`. Run a real scan on Windows and check the Third-party scripts tab.

## Fix this first, data housekeeping and email protection (Site Insights additions)

- **Fix this first** (`health_grade.py`, `/api/health-grades`): each grade now carries `fix_first`, the top three actions ranked by points regained (for example "Add the Content-Security-Policy header", "Renew the TLS certificate"). Each action is evaluated on its own against the current score, so gains are not meant to be added together. Shown as a new Site Insights tab and as a "Fix first" line on each grade card.
- **Data housekeeping** (`housekeeping.py`, `/api/housekeeping/*`): database size and row counts, retention for scans and monitor checks (0 = keep forever, the default; the newest scan of every site is always kept), one-click backup using SQLite's online backup API (newest 20 kept), download, and restore with a confirmation, integrity check and an automatic safety copy of the current data. Backups live in `website/backups/`. Saved retention is applied automatically every six hours while WebGuard runs.
- **Email protection** (`email_auth.py`, `/api/email-auth`): SPF and DMARC analysis for each known site, falling back to the parent domain where mail DNS usually lives. DNS TXT records are read over DNS-over-HTTPS (cloudflare-dns.com) with the existing `requests` package, so there is **no new dependency**; the resolver sees the domain names. A failed lookup is reported as "could not check", never as "missing". Nested SPF includes are not expanded.
- Tests added: `test_health_grade.py` (+4), `test_housekeeping.py` (8), `test_email_auth.py` (12), `test_insights_routes.py` (4). All existing tests still pass in the build environment, including the 8 browser end-to-end tests; `test_threat_intel.py` needs `plotly` (not installed in the build environment).
- Not verified here: real DNS-over-HTTPS lookups (tests use fake answers) and restoring a backup while a long scan is running.

## Dashboard overview: changes since last visit, site comparison, desktop notifications

- **Since your last visit** (`/api/changes?since=`): a banner at the top lists new problems, grade-letter drops or gains, cleared conditions, resolved items and completed scans since the last time you pressed "Mark as seen". The last-seen time is kept in the browser only; the first visit shows nothing and just starts the clock.
- **Site comparison** (`/api/site-comparison`): one table with grade, status, latency, certificate days, open items (and how many are high), missing headers and the top fix for every site, worst first (down sites, then lowest score). Click a heading to sort. Refreshes every 30 seconds from stored data; it makes no new requests.
- **Desktop notifications**: an opt-in button uses the browser's own notification permission. While the dashboard is open it notifies when a site goes down, comes back up, or gains a high-priority item. It does not work when the page is closed (that needs email or webhook alerts, still the biggest gap).
- Tests: `test_site_insights.py` (+2), `test_insights_routes.py` (+1). Browser check done in headless Chromium; the notification popup itself needs a real browser permission prompt and was not exercised.

## Live attack map from your own web-server logs

- **New panel "Live attack map"** (`website/attack_logs.py`, `/api/attack-logs/*`). Point WebGuard at your access logs (Apache/Nginx common or combined format, or IIS W3C; a file, a folder of `.log` files, or a pattern such as `C:\inetpub\logs\LogFiles\W3SVC1`, one per line with an optional `| label`). It tails the files every 3 seconds and recognises attack-like requests with fixed, explainable rules: SQL injection, cross-site scripting, path traversal, command injection (including `${jndi:`), sensitive-file probes (`/.env`, `/.git/`, `/phpmyadmin`, and similar), known scanner tools by user agent, login brute force (8 POSTs to a login-like path from one IP within 60 seconds) and directory scanning (15 404s within 60 seconds).
- **Everything shown is a real request from your logs.** Nothing is simulated or sampled from other sources. Only parsed fields (IP, time, method, path, status, user agent) are kept in memory; raw lines are never stored or returned. Detection is not proof of success: look at the status code, and 200 on an attack path deserves a closer look.
- **Map.** Each new attack appears as a pulsing point at the source's approximate location, with an arc to your monitored site's location. History replayed when you start (the newest ~2 MB of each file) goes into the feed and tables but is not animated.
- **Privacy.** Public source IPs are looked up for location via ipwho.is in a background thread (about 2 per second, cached 24 hours); private IPs are never sent. If a CDN or reverse proxy sits in front of your site, your logs may show its IP rather than the visitor's.
- **Handles** log rotation and truncation, partial last lines, and spaces inside URLs. Only `.log`/`.txt` files can be read. Settings (paths, on/off) are saved in the history database; watching resumes on restart.
- **Try it safely on your own site** (from your own machine, against a site you own): `curl "https://yoursite/?id=1' OR 1=1--"`, `curl https://yoursite/.env`, or `curl -A "sqlmap/1.7" https://yoursite/`. They appear within seconds, located at your own IP.
- Tests: `test_attack_logs.py` (13) and a route test in `test_insights_routes.py`. Verified in headless Chromium with a stubbed map library (no internet or Leaflet in the build environment): points, arcs and the feed update live from a growing log. The real map tiles and arcs were not seen rendered here.

## Attack insights: closer look, attacked-and-weak paths, attacks in the Incident Queue

- Added `attack_insights.py` (closer-look rules, attacked-path matching against the latest scans, grouped queue items), `AttackMonitor.recent_events()`, an `attack_items` argument on `incident_queue.build_queue`, `GET /api/attack-insights`, and two panels in the Live attack map section. Attack-log items now flow into the Incident Queue, the workflow and the site health grades.
- Attack-log failures cannot break the queue: building those items is wrapped so the other sources still show.
- Tests added: `test_attack_insights.py` (10) and `test_attack_insights_routes.py` (5). In the build environment every test module passes, including the 8 browser end-to-end tests in `test_website.py`; `test_threat_intel.py` still fails 3 tests only because `plotly` is not installed here (same as before this change).
- Checked end to end in headless Chromium with a real access-log file: 8 attack events were parsed, the queue showed the grouped items with scores and reasons, the closer-look table and two matches rendered, and there were no JavaScript errors.
- Not verified here: the map itself (no internet), a real IIS or Nginx log from your server, and how it behaves with a very busy log (the event buffer keeps the newest 5,000 attack events).
- Known limits: a normal HTTP status is not proof an attack worked; matching is by path only (no query-string analysis against scan findings); labels that do not name a site fall back to path-only matches; items disappear on restart because events are in memory.

## Coloured live attack lines
- Live attack map: one coloured, animated line per attack type from source to site, colour legend with hourly counts, coloured type labels in the feed, darker map tiles, Replay recent attacks button, cap of 40 attack drawings on screen at once. Front-end only; no server or data changes.
- Checked in headless Chromium with the real Leaflet 1.9.4 library, a real access-log file with 9 attacks across 7 types, and located sources: all 7 types drew in distinct colours, the legend showed 8 types with counts, no JavaScript errors. For that screenshot only, country outlines were added by the test harness because map tiles need internet access.
- Not verified here: how the real OpenStreetMap tiles look with the darkening filter, and very busy logs (the buffer shows the newest drawings and fades the rest).


## 2.15.1 — Live attack-map animation fix (2026-12-01)

- Recent attack events now remain eligible for geolocation enrichment for five minutes, so asynchronous IP lookups can complete and the map can draw their routes even when the source is not among the ten most frequent IPs.
- Recent events wait briefly for public-IP geolocation instead of being discarded from the map on the first poll. Private and unresolved IP addresses remain unmapped.
- Each detected attack category is drawn as its own colour-coded route, with a moving packet marker and source-country tooltip.
- The monitored website destination is refreshed every 30 seconds; routes are shown only when an authorised monitored target has a resolved public location.
- Historical events are still excluded from automatic live animation; the explicit replay button remains available.


## WebGuard Advanced 3.0 — Unified SOC Command Centre preview (2026-12-02)
- Added `website/integration_core.py`, a central module registry and read-only operational snapshot builder for twelve WebGuard capabilities.
- Added `GET /api/platform/overview`, integrating existing monitor, access-log and scan-history state without starting new network activity.
- Added a Unified Platform Status panel to the central dashboard with module status, monitored-site count, saved scans, incident count and observed attack indicators.
- Added independent unit tests for registry completeness, configured service status and the no-synthetic-activity policy.
- Preserved the single Flask application, existing independent feature modules, shared history database and prior dashboard sections.


## WebGuard Advanced 3.1 — Unified SOC Command Deck
- Added a consolidated dashboard command deck with website posture, active incident priorities, latest scan history, attack indicators and shortcuts to core operations.
- Reuses existing API endpoints and the existing history/event sources. No duplicate database, watcher or fabricated activity was introduced.
- Added 20-second refresh, manual refresh, partial-source error handling and responsive layouts.

# WebGuard Advanced 6.6.3

<p align="center">
  <img src="website/static/img/cyberdog.svg" alt="WebGuard CyberDog mascot" width="180">
</p>

> Release 5.3 professionally redesigns Global Threat Intelligence while preserving existing feed integrations. See `CHANGELOG_5.3.0.md`.

# WebGuard — Integrated Website Scanner & Orphan Detection

**Version 6.6.3** (see `CHANGELOG_6.6.3.md`, earlier changelogs, and the `VERSION` file).

A bounded, read-only website crawler and passive security-risk review dashboard, with Internet Archive-assisted orphan-page candidate discovery.

## First-run account and license setup

This source-only copy does not include the archive's preconfigured login, license, email configuration, or local databases. After the first launcher run installs dependencies, stop it with Ctrl+C and run `.venv\Scripts\python.exe manage.py reset-password` to create a local admin password. Start `START_WEBGUARD.bat` again, activate the app with your own valid license at `/license`, then log in as `admin`. Keep provider API keys, mail settings, and generated databases local; do not commit them.

This release combines the two supplied projects into **one dashboard and one scan workflow**. The second project’s core orphan-detection methods are implemented in the live WebGuard pipeline; its original research/evaluation scripts are retained under `research_reference/` for traceability, not as a second application. See `INTEGRATION.md` for the implementation map.

## WebGuard Advanced 5.6.0 — Website Integrity Monitor
- Adds a dedicated workspace to create a trusted SHA-256 baseline for a local website directory and compare later snapshots for added, modified and deleted assets.
- Persists the baseline and recent comparison evidence in the existing local SQLite database; displays file hashes, risk triage, scan history and skipped-file counts.
- Read-only and bounded: symlinks and common development folders are skipped, each file is capped at 25 MB and each scan at 10,000 files.
- Scope is a local directory on the WebGuard host. It is not remote website monitoring or continuous real-time watching. Change severity is a triage hint, not proof of compromise.

## WebGuard Advanced 5.0.0 — Unified SOC, IDS & IPS
- Adds one integrated IDS / IPS Security Centre to the existing CyberDog WebGuard dashboard and a dedicated Overview card.
- IDS uses the existing real access-log watcher and its explainable request indicators; it does not create sample attacks or fabricated telemetry.
- IPS offers manually confirmed Windows Defender Firewall inbound IP block/unblock actions on the local WebGuard host only. Actions require an elevated Administrator terminal, enabled firewall profiles, a public IP, same-origin dashboard request, and explicit confirmation.
- Private/reserved addresses are rejected; `WEBGUARD_IPS_ALLOWLIST` can protect comma-separated administrator-trusted public IPs from new blocks. IPS actions and failed attempts are written to the local audit database.
- Automatic blocking is disabled. A suspicious request is not proof of successful compromise. This release provides application-level access-log IDS only; packet-level network IDS/IPS such as Suricata is not connected.
- Existing scanner, Sentinel Intelligence, Digital Trust Intelligence, dependency graph, investigations, monitoring, and live attack map remain in the same application.

### IPS safety and operation
Run `START_WEBGUARD.bat` normally for everyday monitoring. To apply or remove a Windows Firewall rule, close WebGuard and restart `START_WEBGUARD.bat` from an Administrator terminal. Only block public IPs you are authorised to block and have independently verified. The IPS actions affect inbound traffic to the Windows computer running WebGuard; they do not block traffic at a hosting provider, CDN, cloud firewall, or remote web server. Use the `WEBGUARD_IPS_ALLOWLIST` environment variable for trusted public addresses. No rules are created automatically.

## WebGuard 3.6 — Investigation Engine
A new component for investigating a domain or public IP: search exposure, DNS/DNSSEC, WHOIS (RDAP), IP/ASN, geolocation, subdomains, SSL/TLS, email security, threat intelligence and exportable reports. It reads, but never changes, Live Attack Monitoring. See `INVESTIGATION_ENGINE.md`.

## WebGuard Advanced 3.5 — Universal Live Log Integrations
- Extends the existing Live Attack Map watcher to auto-detect Apache/Nginx Combined access logs, IIS W3C logs, Cloudflare Logpush JSON Lines (NDJSON), and the documented WebGuard custom JSON Lines schema.
- Adds `GET /api/attack-logs/providers` to report supported adapters, configured sources, detected formats and watcher status. The dashboard shows which source formats are actually detected.
- All adapters normalise into the existing `AttackMonitor` pipeline; the existing classifier, geolocation resolver, map, SOC statistics, analyst and source-IP threat correlation continue to consume the same events. No second watcher or event database is introduced.
- Cloudflare support requires Logpush fields `ClientIP`, `EdgeStartTimestamp`, `ClientRequestMethod`, `ClientRequestURI`, `EdgeResponseStatus`, and `ClientRequestUserAgent` delivered as JSON Lines to a file accessible to this WebGuard host. No Cloudflare API token is requested or stored.
- Custom JSON Lines accepts `ip`/`source_ip`, `timestamp`/`time`/`ts`, `path`/`uri`/`request_uri`, `status`/`status_code`; `method` and `user_agent` are optional.
- Removed the bundled synthetic sample-log generator and sample data. WebGuard does not create demo traffic or load simulated attack events.
- The watcher tails local files/folders/globs. It does not remotely install agents, configure hosting providers, or retrieve logs from cloud buckets. Use a secure log shipper or mount/sync the Logpush destination to the WebGuard host. A detected request is an attack-like indicator, not proof of compromise. IP geolocation is approximate.

## WebGuard Advanced 3.4 — Advanced Threat Intelligence
- Adds a Source IP Threat Intelligence panel and read-only `/api/threat-intel/source-correlations` endpoint.
- Compares public source IPs observed in configured access logs with exact public-IP indicators in the existing Feodo Tracker feed.
- Shows observed source counts, event categories, affected site labels, severity, country/city from the existing geolocation cache, and feed/ASN labels where supplied.
- Feed indicators are cached for five minutes; the current log-event correlation is refreshed from existing in-memory events every 60 seconds in the dashboard.
- Replay events and events older than 24 hours are excluded. Private, reserved and invalid IPs are ignored.
- This is an exact-match investigation aid, not proof of compromise or attacker attribution. It does not contact or block source IPs and does not add another watcher or database.

## WebGuard Advanced 3.3 — Explainable Security Analyst
- Adds a read-only Security Analyst panel and `/api/security-analyst` endpoint.
- Analyses attack-like requests already parsed from configured access logs, latest saved scans and active incident queue records.
- Identifies concentrated suspicious request bursts, multiple attack techniques from one source, payloads followed by HTTP 2xx/5xx responses, attacked paths overlapping saved scan indicators, and active incident queue pressure.
- Each insight displays severity, confidence, evidence and recommended investigation steps. Severity and confidence are separate; insights are investigation leads, not confirmed compromises.
- Uses a deterministic, explainable rules engine. It is not a hosted generative-AI service, makes no external AI calls or additional network requests, and takes no automatic defensive actions.
- Excludes replay events; refreshes every 20 seconds with a manual refresh control. Existing modules and event collection remain unchanged.

## WebGuard Advanced 3.2 — Global Threat Analytics
- Builds on the 3.1 Unified SOC Command Deck and preserves the existing scanner, monitoring, incident queue, threat intelligence, SSL/TLS, DNS, and reporting modules.
- Adds controls to the existing Live Attack Map: filter visualisation by attack category, toggle animated routes and source points, show/hide an approximate source-concentration overlay, fit the map to observed geolocated sources and monitored destination, and clear visual effects without stopping collection.
- Adds map summary counters for mapped source events, represented countries and route count, plus a last-updated indicator.
- Filters apply to the map visualisation only; the event feed and underlying statistics remain unfiltered. The map continues polling the existing access-log endpoint every three seconds.
- The concentration overlay groups recent, geolocated observations by rounded coordinates. It is an approximate visual aid, not a statistically validated heatmap. IP geolocation may identify a VPN, proxy, CDN or hosting provider and does not identify an attacker's nationality or physical location.
- No synthetic attack traffic or fabricated geolocations are generated. Live routes require attack-like requests in configured access logs, successful public-IP geolocation and a monitored website with a resolved public destination.

## WebGuard Advanced 3.1 — Unified SOC Command Deck
- Adds an executive dashboard strip above the existing modules, combining current website posture, active incident priorities, recent saved scans and attack-log indicators.
- The panel reads the existing `/api/site-comparison`, `/api/incidents/queue`, `/api/history` and `/api/attack-logs/live` endpoints; it does not create a parallel data store or monitoring process.
- Refreshes every 20 seconds and supports manual refresh. Each data source is handled independently so one unavailable panel does not blank the others.
- Scan history count is explicitly labelled as the latest 25 because the existing history endpoint returns at most 25 records.
- All values are sourced from existing WebGuard records. No demo attacks or synthetic telemetry are added.

## Latest platform direction: WebGuard Advanced 3.0 — Unified SOC Command Centre (preview)
- Adds a Unified Platform Status panel that presents all feature modules through one read-only operational registry and one API (`GET /api/platform/overview`).
- The dashboard reports module readiness, monitored-site count, saved scans, incident count and observed attack indicators. It refreshes every 15 seconds.
- The unified core orchestrates the existing independent modules; it does not collapse them into one file or create separate applications. This keeps each feature independently testable while preserving one Flask app, one dashboard and the shared local history database.
- Status labels distinguish operational/active/ready from setup-required and waiting-for-data. “Ready” means the feature is available, not that a check has run.
- No synthetic attacks or fabricated telemetry are generated. Live attack figures still come only from configured access logs; scan and monitoring data remain evidence-led.
- The 2.16 SOC Command Snapshot and coloured Live Attack Map remain in place, alongside all existing scanner, monitoring, incident, SSL/TLS, DNS and threat-intelligence features.

### Unified module registry
The unified core exposes Central Dashboard, Website Scanner, Continuous Monitoring, Live Attack Map, SSL/TLS Intelligence, DNS Intelligence, Threat Intelligence, Threat Correlation, Incident Management, Site Insights, Infrastructure Intelligence and Reports/Exports. See `INTEGRATION.md` for the module boundaries and data flow.

## Features
- Website URL input and same-origin page crawling.
- Hard maximum of **100 unique target page URLs attempted per scan**. Failed URLs (including HTTP 404/500 pages) and archive candidate probes count toward the same limit.
- Page/link relationship graph, HTTP status, inbound-link counts and security-header observations.
- Orphan-page pipeline after Pletinckx, Borgolte and Fiebig (ACM CCS 2021): Internet Archive discovery, resource and dynamic-URL filters, live HTTP 200 check, page-size filter, simhash similarity and orphan score, and page labels (copyright, boilerplate, redirects, frames).
- Passive XSS indicators and security-header observations.
- Overall risk classification with a visible alert for Moderate or High Risk.
- **Anomaly signal:** each page gets a statistical outlier score (`website/anomaly.py`, no extra packages) to show where to look first. It is not a risk label.
- JSON and CSV evidence exports.
- **Fast and Advanced scan modes:** Fast mode skips the optional network-idle wait and uses a one-second per-page delay; Advanced mode retains the additional network-idle wait. Both modes retain the same-origin and 100-page attempt safeguards.
- **Local scan history:** completed scan summaries and full JSON results are stored in a local SQLite database (`website/webguard_history.sqlite3`); the dashboard shows the latest 25 scans.
- **Performance measurements:** each completed scan reports elapsed time and successful pages per second. This is an observed throughput metric, not a guaranteed benchmark.
- **Research evaluation tab:** runs the research project's local test (planted orphans on a local test site, no real website) and shows the funnel, accuracy and charts.
- **Global Live Operations Centre (2.2):** maps actual public IPs resolved by active monitors, with approximate country/city, ISP/ASN, monitor state and a location table. No simulated map points.

## Universal live log integrations
See `UNIVERSAL_LOG_INTEGRATIONS.md` for setup details. Live Attack Map auto-detects Apache/Nginx Combined, IIS W3C, Cloudflare Logpush JSON Lines, and the WebGuard custom JSON Lines schema from configured local files. The bundled synthetic sample-log generator and fixture have been removed; WebGuard does not generate demo attack traffic.

## Windows setup
1. Install Python 3.10 or newer.
2. Double-click `START_WEBGUARD.bat`. The launcher creates a project-local `.venv`, installs `requirements.txt` (including Flask), installs Playwright Chromium, and then starts the server. You need an internet connection for the first setup. Before any real research run, set your own contact in `research_reference/common.py` (`CONTACT_EMAIL`).
3. Wait for Chromium setup, then open `http://127.0.0.1:8787` if it does not open automatically.
4. Enter a website URL and confirm that you own it or have explicit permission to assess it.
5. Choose Fast or Advanced mode, choose a page-attempt limit up to 100 and start the scan. Use the Scan history tab to review completed runs.

## Scan modes and history
- **Fast:** skips the optional `networkidle` wait and fixes the per-page delay at one second. This can finish sooner on sites with persistent network activity, but some late-loading content may be missed.
- **Advanced:** retains the optional `networkidle` wait (with a bounded timeout) and the selected 1–5 second delay. It may collect more late-loading content but can take longer.
- Both modes use the same crawl, archive, security and orphan-detection logic. Neither mode increases the 100 unique target-page attempt cap.
- Completed scans are stored locally in SQLite. The API exposes the latest 25 summaries at `/api/history` and individual saved JSON results at `/api/history/<scan_id>`.

## How the 100 limit works
The server counts each unique target page URL before attempting to request it. A failed URL still consumes one attempt and cannot be retried in the same scan. Up to 20 attempts are reserved for the orphan pipeline, and any crawl attempts left unused roll over to it. Redirect and frame targets followed by the page labels also count. The count covers target HTML page URLs, not browser subresources such as images, scripts, stylesheets or fonts. A page that returns HTTP 400 or higher is recorded as a failed attempt, not as a crawled page, and is not checked for XSS indicators.

## Orphan pipeline (CCS 2021 method)
The internal-link crawl alone cannot identify orphan pages, because it only reaches pages that are linked. WebGuard therefore follows the paper's steps (functions in `website/orphan_steps.py`, requests in `server.py`):

1. **Archive leads:** Internet Archive CDX URLs on the same site whose **last** snapshot is before the current year, minus every URL that any crawled page links to (even if the page limit stopped the crawl before visiting it).
2. **Resource filter:** the paper's 68 file extensions (images, CSS, scripts, PDF, media, fonts) plus .zip and .woff2.
3. **Dynamic URL Detection (DUDe):** removes clusters of generated URLs (paper values: 5%, 15, 20, 0).
4. **Live check:** one same-origin GET per lead, redirects not followed; only HTTP 200 HTML pages continue.
5. **Size filter:** pages within 5 bytes of another page on the site are dropped as fake "not found" pages.
6. **Simhash and orphan score:** the live page is compared with its last archived copy (FNV-1a 64-bit simhash over word 8-grams). O = (S x 30 x 0.9 + age x 0.1) / 30, where 30 is the Internet Archive's age scale (the paper used 23). Pages with O below 0.9 are dropped. If the archived copy cannot be fetched, the page is kept and shown with score "n/a".
7. **Page labels:** copyright year (a year at or above last year counts as recent and the page is excluded as "Not orphaned"), boilerplate (under 5 words), error pages (discarded), and redirects or frames (followed up to 20 hops, same origin only).

If the crawl stopped at the page limit (`crawl_complete` is false), results are labelled "Archive lead" instead of "Potential orphan candidate", because they may be linked from pages that were not crawled. The results page shows how many URLs survive each step. All of this is a discovery heuristic, not proof of orphan status. The Archive request returns at most 5,000 snapshot rows, so coverage on large sites is partial. The paper's active Wapiti XSS and SQLi scan is **not** part of WebGuard; its passive checks are used instead.

## Safety and security limitations
Only assess websites you own or are explicitly authorised to test. The crawler does not submit forms, inject exploit payloads, or perform active SQL injection testing. It validates public IP addresses before browser requests, checks navigation redirects, and blocks off-origin navigations. Browser subresources are not included in the 100-page count. Indicators and header gaps are not confirmed SQL injection or XSS vulnerabilities. Findings are triage indicators and require manual verification; this is not a full penetration test and cannot guarantee detection of every vulnerability.

## Integration files
- `INTEGRATION.md` — combined architecture and research-to-runtime mapping.
- `research_reference/` — original research/evaluation scripts from the second ZIP, retained as supporting material.

## Tests
Run from the `website` folder (Python 3.10+, packages from `requirements.txt`):
```bash
python -m unittest test_logic test_orphan_steps test_anomaly test_research test_cert_intel test_monitor test_scan_diff test_incident_queue test_incident_workflow test_third_party test_health_grade test_site_insights test_investigation_links test_investigation_links_routes test_link_map test_link_map_routes test_audit_log test_nemesiis_detector test_nemesiis_routes test_nemesiis_exposure test_nemesiis_timeline test_cert_intel test_index_scripts -v   # 192 tests, no browser; test_research uses localhost:8000, test_monitor starts local servers
python test_website.py                               # 8 end-to-end tests, about 2-3 minutes
```
`test_website.py` needs Chromium (`python -m playwright install chromium`). It starts a small local test site and simulates the Internet Archive; the tool's private-address block is switched off for these tests only. It never touches a real website.

## Continuous monitoring and scheduled scans

Open the **Continuous Monitoring & Scheduled Scans** panel in the dashboard. Enter a website you own or are explicitly authorised to assess, choose a scan mode, interval and page limit, tick the authorisation confirmation, then select **Save & enable**. Use **Stop schedule** to prevent future runs.

Supported intervals are 5, 15, 30, 60, 360 minutes and daily. The first run is scheduled after the selected interval. The schedule is saved in `website/webguard_history.sqlite3` and resumes when WebGuard is launched again. Keep the WebGuard command window/application running and the computer awake; schedules do not run while Windows is shut down, asleep or WebGuard is closed. Stopping a schedule prevents future runs but does not interrupt a scan already in progress.

Scheduled monitoring scans contact the authorised target and use the Internet Archive CDX discovery service as part of the existing orphan-candidate workflow. This is separate from **Research Evaluation**, which uses its local test site and simulated archive only.

## Live website monitoring (`website/monitor.py`)

Separate from the bounded crawler. Each check is one request (redirects are not followed), one DNS lookup and, for https targets, one passive TLS handshake, so it can run every 30 seconds to 1 hour without crawling 100 pages.

| Feature | How it is detected |
|---|---|
| Uptime | No response or DNS failure; an outage opens only after 2 consecutive failures (avoids one-off blips). |
| HTTP status | Any 4xx/5xx, or any change from the baseline status (including a redirect appearing). |
| Response time | Latency above the per-target threshold (default 2000 ms). |
| SSL/TLS | Certificate expired / under 14 days / under 30 days, untrusted chain or hostname mismatch, handshake failure, fingerprint change. Uses `cert_intel.py`. |
| DNS | A/AAAA address set differs from baseline (standard library only: NS, MX and TXT records are not covered). |
| Security headers | Six tracked headers: removed or changed since baseline, and currently missing. |
| Content change | SimHash similarity to baseline below 0.9 (a small edit does not alert). |
| Incident history | One incident per condition: opened, changed (severity/title), recovered, stored in SQLite with a timeline. |
| Live dashboard | "Live Website Monitoring" panel: status board, active alerts, incident history; refreshes every 5 seconds. |
| Global location view | "WebGuard Global Live Operations Centre" uses the monitor DNS snapshots and IP geolocation (ipwho.is over HTTPS); map/table refreshes every 30 seconds. Only public IPs are sent; lookups are cached in memory for 24 hours. |

Baselines are learned from the first successful check. A change stays an active alert until the value reverts or you press **Accept baseline**. Targets need the authorisation tick and must resolve to a public address; the probe re-checks the resolved addresses on every check. API: `/api/monitor/overview`, `/api/monitor/targets` (POST), `/api/monitor/targets/<id>` (DELETE), `.../check`, `.../baseline`, `.../checks`, `/api/monitor/incidents`, `/api/monitor/locations`.

Limits: monitoring runs only while WebGuard is open; one probe vantage point (this computer); no e-mail/webhook notifications; the DNS check has a small time-of-check/time-of-use window between resolving and connecting. IP geolocation is approximate and may show a CDN/hosting edge rather than the origin; it depends on internet access and the external ipwho.is service. Map tiles and Leaflet are loaded from external services. If geolocation fails, the UI shows Unknown rather than inventing a location.

## WebGuard Advanced 2.3 — Global Threat Intelligence

The dashboard now includes a separate **Global Threat Intelligence** panel based on the supplied `threatmap.zip` project. It retrieves Feodo Tracker botnet C2 indicators and renders a Plotly country-level map and top-country table. It does not use demo records in the live dashboard and does not replace the website monitoring engine.

Blocklist.de attacker IP sampling is optional and disabled by default. Enabling it samples up to 100 public IPs and submits them to ip-api.com's free HTTP-only, non-commercial geolocation endpoint, matching the supplied threatmap project's method. Review that third-party disclosure before enabling it. The map refreshes at most every five minutes. Country means the reported hosting/geolocation country, not an attacker's nationality.

Install the updated dependencies with `python -m pip install -r requirements.txt`. The threat-intelligence panel needs Internet access to retrieve feeds and load Plotly from its CDN.

### WebGuard 2.4 – Threat Correlation & Incident Centre

The Threat Correlation panel compares public IP addresses observed by enabled website monitors with the Feodo Tracker botnet C2 indicator feed. Exact matches are displayed with the target, IP, feed category, country code and interpretation. First/last observations are stored locally in `webguard_history.sqlite3` so the dashboard can show correlation history.

This is passive, read-only correlation. It does not block addresses or alter monitored websites. A match is not proof of compromise: shared hosting, CDNs, reassigned IP addresses and stale indicators can create false positives. Confirm findings independently before taking action. Feed checks require Internet access and may be unavailable when the public source cannot be reached.

### WebGuard 2.4.1 – SOC Dashboard Navigation
The dashboard now includes a sticky section navigator and a Security Dashboard overview with quick links to the authorised scanner and website monitoring. Navigation links jump to the existing feature panels; they do not change the underlying monitoring or scanning behaviour.

### WebGuard 2.5 – Scan diff
The **Scan diff** tab (in the analysis panel) compares two saved scans from the local history: pages added or no longer reachable, new and disappeared orphan candidates, new and resolved review indicators, security headers that became missing or present, HTTP status changes and the overall risk label. API: `GET /api/history/compare?old=<scan_id>&new=<scan_id>` (the older and newer scan are ordered automatically). It is read-only and uses only data already stored in `webguard_history.sqlite3`. A difference is an observation, not proof of a problem: a different page limit, scan mode or an incomplete crawl can also change the numbers. Logic lives in `website/scan_diff.py` with tests in `website/test_scan_diff.py`.

### WebGuard 2.6 – Incident queue
The **Incident Queue** panel (top of the dashboard, also in the navigation bar) merges three sources into one ranked list: open website-monitor incidents, the last stored threat-feed correlations, and the review findings and orphan candidates from the latest saved scan of each site. API: `GET /api/incidents/queue`. Each item shows a 0-100 triage score and the reasons behind it:
- base score from the monitor severity (critical 90, high 70, medium 45, low 20) or the scan risk level (high 70, moderate 45, low 20); a threat-feed match starts at 60 and orphan candidates at 20;
- compound rule: a DNS change on a site whose monitored IP also matches a threat indicator scores 95;
- corroboration: +10 when more than one source reports on the same website (matched by hostname).

Scores are a triage priority, not proof of compromise. The queue is read-only; it does not run scans, checks or feed requests, so threat matches reflect the last stored correlation (use **Run correlation check** to refresh). Logic lives in `website/incident_queue.py` with tests in `website/test_incident_queue.py`.

### WebGuard 2.7 – HUD theme
The dashboard now uses a command-centre style: deep-blue grid background, cyan corner-bracket panels, yellow hatch accents, glowing monospace figures and hexagon severity badges in the Incident Queue. It is a CSS-only theme layer (`<style id="hudTheme">` at the end of `website/static/index.html`); no scanner, monitor or API logic changed. The Orbitron and Rajdhani fonts load from Google Fonts when online and fall back to system fonts offline. To return to the previous look, delete that one `<style id="hudTheme">` block.

### WebGuard 2.8 – Incident workflow and risk panels
Queue items can now be moved through **Open → Assigned → Resolved → Closed** (and reopened) with buttons in the Incident Queue. Status is stored locally in the `incident_workflow` table of `webguard_history.sqlite3`; API: `POST /api/incidents/status` with JSON `{"key": "...", "status": "..."}` (invalid jumps return 400). Marking an item resolved only records your decision: if the monitor, a threat feed or the latest scan still reports it, it stays in the queue flagged **still detected**. Resolved and closed items are hidden unless you tick *Show resolved & closed*.

New panels, all computed from stored data (nothing estimated):
- **Highest active risk** gauge: the top score among active items.
- **Mean time to resolve** gauge (scale 0–7 days): average from the time an item opened to the time you marked it resolved, so it measures your handling time. It shows "Nothing resolved yet" until there is data.
- **Items still active**: active items as a share of all tracked items.
- **Risk aging**: oldest active item per site, in days.
- **Incident lifecycle**: counts per stage and average days between stages.
- **Alerts** strip: latest monitor incidents, "Completed" once recovered.

Logic lives in `website/incident_workflow.py`, tests in `website/test_incident_workflow.py`.

### WebGuard 2.9 – Verify fix, site health grade, third-party scripts
**Verify fix.** For monitor-sourced items marked Resolved, *Verify fix* re-runs the monitor check for that site and records the outcome: *verified fixed* (the fresh check no longer reports it; the item is closed), *still detected*, or *inconclusive* (the site did not respond). API: `POST /api/incidents/verify` with `{"key": "..."}`. Scan findings and threat-feed matches cannot be re-checked this way: run a new scan or *Run correlation check* instead (the endpoint says so).

**Site health grade (A–F).** `GET /api/health-grades`, shown above the gauges. Starts at 100 and subtracts, with every deduction listed on the card (hover for details): security headers up to 30 (latest scan, or the monitor if never scanned), TLS certificate 25 (7 days or less) or 10 (30 days or less), untrusted chain 20, site down 25, active items 12/5/2 each for High/Medium/Low (capped 30/15/6), and 2 per external domain loading scripts without SRI (capped 8). A is 90+, B 80+, C 70+, D 60+, F below. The grade summarises observed hygiene; it is not a security guarantee. The trend compares with the last stored history point from over an hour ago (`grade_history` table, at most one point per hour per site).

**Third-party scripts.** The crawler now records external scripts and stylesheets from the HTML it already fetches (no extra requests) and whether scripts carry an integrity (SRI) attribute. See the **Third-party scripts** tab (domain, pages, scripts, integrity, change since the previous scan) and the extra lists in **Scan diff**. The scanned host, its parent domain and its subdomains count as the site itself; sibling subdomains can be listed as external. Scans made before 2.9 have no inventory. Logic: `website/third_party.py`, `website/health_grade.py`, tests `test_third_party.py`, `test_health_grade.py`.

### WebGuard 2.10 – Site Insights: change timeline, expiry calendar, weekly report
The **Site Insights** panel (below the Incident Queue, also in the navigation bar) adds three read-only views built only from data WebGuard already stores. They make no network requests.
- **Change timeline.** Choose a website to see one newest-first history: monitor events (outages, DNS changes, certificate renewals or replacements, security headers lost or changed, content changes, recoveries), each saved scan, what changed between consecutive scans (headers lost or added, new or cleared review indicators, risk label, new external script domains) and your own status changes and fix checks. API: `GET /api/timeline` (list of sites) and `GET /api/timeline?site=<hostname>`. Gaps mean nothing was checked, not that nothing changed.
- **Expiry calendar.** Certificates expiring within 90 days, grouped as expired, 7, 14, 30, 60 and 90 days, from each monitor's last stored TLS reading (expiry = reading date + days remaining). Monitors with no reading yet are counted separately. **Domain registration expiry is not included** because it would need an extra lookup service. API: `GET /api/expiry-calendar`.
- **Weekly report.** A one-page HTML summary for the last 7 days: scans run, monitor incidents opened and cleared, each site's grade better or worse than the closest stored grade point at least a week old, items still open, the oldest unresolved item and certificates expiring within 30 days. Open it at `/weekly-report` (print or save as PDF) or preview it in the panel. JSON: `GET /api/weekly-report`. Opening it records an hourly grade history point like the grade cards do. "No earlier data" is shown for a site until it has a week of grade history.

Logic lives in `website/site_insights.py`, tests in `website/test_site_insights.py`. The health-grade code in `server.py` was moved into one helper (`_compute_grades`) shared by the grade cards and the report; grades are unchanged.

### WebGuard 2.14 – Attack insights (closer look, attacked-and-weak paths, attacks in the Incident Queue)
Built on the Live attack map. All three views read only the attack-like requests already held in memory (from your own access logs) and your latest saved scans; nothing is simulated and no extra requests are made.

- **Needs a closer look** (Live attack map panel, `GET /api/attack-insights`): attack-like requests that did not simply fail, grouped by source, path and status for the last 24 hours: a SQL injection, XSS, path traversal or command-injection payload that got a 2xx response (High), a sensitive path (`/.env`, `/.git/`, ...) that returned 2xx (High), or a 5xx error after a payload (Medium). A 2xx does not prove an attack worked, because many applications return 200 for any input; the list says so on every row.
- **Attacked and already known to be weak**: attacked paths that match a finding or an orphan candidate in the latest scan of the same site, with request and source counts. For Web Orphanic work it shows whether attackers request forgotten pages.
- **Attacks in the Incident Queue**: items with source `attack-log`, grouped per site and rule (normal response to an attack 70, sensitive path content 70, server error after payload 45, login brute-force bursts 45, directory scanning bursts 20), +10 when the targeted path is also flagged by your scan, plus the existing +10 when another source reports on the same site. They use the normal workflow (assign, resolve, close); they cannot be verified automatically (a resolved item stays "still detected" while its events remain in the logs). Because they count as active items, they also lower the site's health grade.

**Label each log source with the site's hostname** (for example `C:\inetpub\logs\LogFiles\W3SVC1 | shop.example.org`; a unique short label such as `shop` also works). The label decides which site's scan findings a request is compared with and which site a queue item belongs to. If a label does not name a known site, matches fall back to path-only and are marked as such. Events are held in memory only: attack-log items and these panels empty after a restart and as events age past 24 hours.

Logic: `website/attack_insights.py`; tests: `test_attack_insights.py` (10), `test_attack_insights_routes.py` (5).

### WebGuard 2.15 – Coloured live attack lines
Every attack-like request on the Live attack map is now drawn as its own glowing line from the source to your monitored site, coloured by attack type: SQL injection red, XSS orange, path traversal yellow, command injection pink, sensitive-file probe cyan, scanner tool purple, login brute force green, directory scanning blue. A request that matches several types draws one line per type. Lines draw progressively, end with a pulse at your site, then fade after about 9 seconds. A colour legend above the map shows the count per type for the last hour (the feed table uses the same colours), the map is darkened so the lines stand out, and **Replay recent attacks** re-draws the last located attacks on demand. Lines need a monitored site with a known location (add a monitor); without one, only the source points are shown, and the note under the map says so. Colours show the attack type, not how dangerous or successful the request was: use the closer-look list for that.

### WebGuard 3.7 - Investigation links
Saved domain investigations now feed the **Incident Queue** (source `investigation`, with Verify fix that re-runs only that module); click any
source IP on the **Live Attacks** tab for an **attacker profile** and use **Attacker networks** to group attackers by hosting network; the
**Investigate** tab has a **Source self-test** that shows which public data sources work on your computer. Lookups send IP addresses to public
services and always ask first; observed IPs are never contacted directly. See `CHANGELOG_3.7.md` and the new section in `INVESTIGATION_ENGINE.md`.

### WebGuard 3.8 - OSINT link map, country flags, audit log
The **Investigate** tab now has a **Link map**: the assets of one investigated domain (hosts, IPs, networks, certificate, mail records) with every link showing its evidence and a confidence class (confirmed by a record, inferred, similarity only).
Country flags (bundled, work offline and on Windows) appear on IPs and networks and in the attack tables. An **Audit log** records who (which computer login) ran which investigation or action and when. See `CHANGELOG_3.8.md`.

## 3.13 - Live threat flow
Global Threat Intelligence now includes an animated, read-only threat flow map. See `CHANGELOG_3.13.md`.

## 3.14 - Single 2030 template
The dashboard uses the 2030 template only (expanded sidebar, no theme button). See `CHANGELOG_3.14.md`.

## 3.16 - Decision features on the motion build
Needs-attention card, Overview/Analyst/Report views, one-click pivot, freshness badges and a smoother attack chart. See `CHANGELOG_3.16.md`. JS tests: `node website/test_wg_logic.js`.

## 3.17 - Display settings and triage helpers
Reduce-motion switch, chart refresh setting, since-last-visit card, acknowledge/snooze/resolve and a posture score trend. See `CHANGELOG_3.17.md`.

## 3.18 - Block list (marking only)
Mark IPs, networks and websites; highlight and count them; export for your own firewall or server. WebGuard blocks nothing. See `CHANGELOG_3.18.md`.

## 3.19 - NemesIIS (CVE-2026-142748) check
Heuristic check of your own IIS W3C logs for NemesIIS-style probing, plus w3wp.exe child-process and hotfix checks on the computer running
WebGuard (Incidents tab). Read-only. Command line: `python website/nemesiis_detector.py logs <files>`. See `CHANGELOG_3.19.md`.

## 3.20 - Log setup assistant (removed in 3.23)
Removed at the user's request; add log sources in the Live Attacks box as before. See `CHANGELOG_3.23.md`.

## 3.21 - NemesIIS exposure check
Incidents tab → NemesIIS check → Your sites: which scanned or monitored sites look like IIS / ASP.NET from headers already saved.
No requests are sent. See `CHANGELOG_3.21.md`.

## 3.22 - NIST CSF 2.0 coverage and header fix generator
A coverage view of WebGuard against the 22 CSF 2.0 categories (with Markdown download) and a generator that turns missing security headers into nginx, Apache, IIS or Caddy settings. See `CHANGELOG_3.22.md`.

## 3.24 - NemesIIS live chart
Incidents tab → NemesIIS check: a live line chart of suspicious IIS requests over the last hour, 6 hours or 24 hours, built like the
Overview attack chart. Reads only new log lines on each refresh. See `CHANGELOG_3.24.md`.

## 3.25 - SSL panel fixed
The "Assess certificate" button works again, and every SSL/TLS finding now says how to fix it. See `CHANGELOG_3.25.md`.

## 3.26 - Command view (merged into Overview in 3.27)
See `CHANGELOG_3.26.md`.

## 3.27 - Overview and Command view combined
One **Overview** tab: key numbers and the live chart on top, the old Overview panels (setup checklist, Needs attention, NIST coverage,
Since your last visit, Block list) moved into the same layout. See `CHANGELOG_3.27.md`.

## 3.28 - Overview redesigned to the approved layout
The Overview home screen now looks like the approved design: setup banner, four linked key numbers, live chart beside one Needs-attention
list, Since your last visit / Block list / Sites, then NIST / Certificate expiry / the other tabs. See `CHANGELOG_3.28.md`.


## WebGuard Sentinel Intelligence 4.0
The Sentinel Intelligence Centre adds behaviour grouping, an evidence relationship graph, an event storyboard and incident/exposure context. It consumes the existing live access-log monitor through `GET /api/sentinel/intelligence`; it does not add another watcher or synthetic data source. Replay and non-public IPs are excluded from public-source profiles. Empty data is shown as NO DATA. See `CHANGELOG_4.0.md`.

## WebGuard Digital Trust Intelligence 4.2.0
Adds the Digital Trust dashboard and `GET /api/digital-trust`, using only saved website scans to inventory external script/stylesheet dependencies, compare reference drift, show page-to-domain relationships and estimate the observed dependency blast radius. No external code is fetched or executed. SHA-256 values fingerprint reference metadata only, not remote JavaScript bytes. See `CHANGELOG_4.2.0.md` and `README_4.2.0_ADDENDUM.md`.

## WebGuard 4.3.0: clickable Dependency Trust Graph
The Digital Trust panel's graph is now interactive and combines the scanner's internal-link graph with the outside services each page loads.
Click an outside service for its blast radius and the controls to review; click a page to see what it loads and open it. Saved-scan data only.
See `CHANGELOG_4.3.0.md`. Tests: `python -m unittest test_digital_trust_graph` in `website/`.

## WebGuard Advanced 4.4.0 — SSL Certificate Monitoring Centre

The SSL/TLS panel includes a persistent, opt-in certificate inventory. Add multiple authorised HTTPS origins, select an hourly/six-hourly/daily/weekly interval, and review expiry alerts, issuer/fingerprint changes, TLS 1.2/1.3 handshake support, per-domain history, and JSON/CSV reports. The inventory is stored locally in `website/certificate_monitor.sqlite3`.

Monitoring performs ordinary read-only TLS handshakes while WebGuard is running. It does not renew certificates or change server configuration. Alerts are visible in the dashboard; they are not delivered externally while WebGuard is closed. Certificate trust is evaluated using the local machine's trust store, and SCT/OCSP/CRL indicators describe certificate extensions rather than a full external revocation/CT audit. Only monitor websites you own or are explicitly authorised to assess.


## WebGuard 4.6.0: Sentinel Intelligence Operations Upgrade

See `CHANGELOG_4.6.0.md` and `START_SENTINEL_4.6.txt`. Sentinel now includes an interactive observed-entity graph, graph and event filters, selectable source/site incident reconstruction groups, traceable evidence references, and JSON/CSV exports of the current API evidence. The system continues to use configured access-log telemetry only; no sample events are generated.


## Near-real-time access-log monitoring (4.6.2)

The local access-log watcher checks configured files every second. Live Attacks and Sentinel use a Server-Sent Events connection to receive newly classified attack-like events as soon as the watcher reads them. A periodic refresh remains as a fallback. This is near-real-time log monitoring, not packet capture; actual delay depends on the source web server flushing its access log. Only real configured log records are used.

## WebGuard 5.4.0 — Global Threat Intelligence Fusion

The Global Threat Intelligence panel now includes a multi-source fusion inventory at `/api/threat-intel/fusion`.
It collects public records from Feodo Tracker (botnet C2 IPs), URLhaus (recent malicious URLs), and CISA KEV (known exploited CVEs). Each feed reports its own online/error state, record count and collection latency. Results are cached for five minutes and displayed with provenance. The inventory supports search and type filtering.

This feature is read-only. Feed records are third-party reports, not proof of activity against monitored assets. CISA KEV records are vulnerability catalogue entries, not network IOCs. No synthetic records are mixed into live results, and no listed IP/domain is contacted or blocked.

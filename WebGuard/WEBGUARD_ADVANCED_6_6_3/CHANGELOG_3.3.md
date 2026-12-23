# WebGuard Advanced 3.3 — Explainable Security Analyst

## Added
- New read-only `/api/security-analyst` endpoint.
- Deterministic analyst rules for concentrated suspicious request bursts, multiple attack techniques from one source, payload requests receiving HTTP 2xx or 5xx responses, attack paths overlapping latest saved scan indicators, and active incident queue pressure.
- Evidence and recommended investigation steps are displayed for each insight.
- Severity and confidence are shown separately; the output does not label a lead as a confirmed compromise.
- New Security Analyst panel in the Unified SOC Command Deck, with event and insight counters, category summary, expandable evidence/actions, manual refresh and 20-second refresh.
- Excludes replay events and analyses the existing in-memory access-log indicators, latest saved scans and incident records only.

## Preserved
- Existing 3.2 Global Threat Analytics and coloured Live Attack Map.
- Existing scanner, monitoring, SSL/TLS, DNS, threat intelligence, incident workflow, history and reports.
- Existing event collection and module boundaries; no duplicate watcher or database introduced.

## Data and safety notes
- This is an explainable deterministic rules engine, not a hosted generative-AI model.
- It makes no external AI calls, no additional network requests and no automatic blocking or remediation actions.
- HTTP 2xx after a payload is not proof of execution or compromise.
- IP geolocation and source attribution may identify an intermediary such as a VPN, proxy, CDN or hosting provider.
- Attack-log events remain in memory and are cleared when the application restarts.

## Verification
- Focused tests: 31 passed across the new analyst engine and existing attack-log, attack-insights and integration-core tests.
- Python compilation: passed for the website package.
- JavaScript syntax: passed for all 18 inline script blocks.
- Flask endpoint and browser runtime tests remain unverified in this environment because Flask is not installed; install `requirements.txt` and run the Windows launcher for end-to-end verification.

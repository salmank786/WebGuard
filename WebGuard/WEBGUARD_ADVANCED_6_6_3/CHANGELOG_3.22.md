# WebGuard 3.22 - NIST CSF 2.0 coverage and the security header fix generator

(The NemesIIS exposure check from the same idea list was already built in 3.21.)

## NIST CSF 2.0 coverage (Overview)
Six cards (Govern, Identify, Protect, Detect, Respond, Recover) show how much of each function WebGuard's own features support. Click one to
see its categories, a **Supported / Partly / Not covered** rating for each, and buttons that open the feature that backs it.
- Each of the 22 official CSF 2.0 categories is rated against what WebGuard really does, and every "Supported" or "Partly" names the
  features behind it. **Supported** = WebGuard performs it for the websites it watches; **Partly** = WebGuard helps but a person or another
  tool does the rest, or only part of the scope is covered; **Not covered** = outside what WebGuard does.
- The bar is computed from those ratings (supported = 1, partly = 0.5), not typed in. Labels: Strong 75%+, Good 50%+, Partial 20%+, Gap below.
- **It is not an assessment of your organisation and not a compliance statement**, and says so on the page, in the download and in the report.
- **Download as Markdown** gives a table to paste into a report; the Report view now includes the same table.
- Safeguards: tests check that all 22 official categories are present, that every named feature file exists in the project and every
  linked panel exists in the dashboard, and that a rating of "supported" or "partly" always names a feature. A removed feature can no
  longer silently keep its rating.
- Honest limits shown: Govern is a Gap (policies and roles are yours), and Recover covers WebGuard's own backups only.

## Security header fix generator (Sites tab)
Turns the headers your **latest scan of a site found missing** (HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
Content-Security-Policy) into settings for **nginx, Apache 2.4, IIS (web.config) or Caddy**, with Copy and Download.
- The web server is guessed from the saved `Server` header; if unknown you must choose it.
- Values are conservative: HSTS is `max-age=31536000` only (no includeSubDomains or preload), HSTS is skipped when the scanned address is
  plain http, and CSP is written as a **Report-Only starter** with the steps to test and then enforce it. Each header shows why and a caution.
- Read-only: it uses scans already saved, sends no requests and changes nothing. Values are fixed constants and the site name is limited to
  hostname characters, so a hostile site cannot inject configuration (tested, including well-formed IIS XML).
- Only a site that has a saved scan can be generated for. Downloads are written to the audit log.

## Files
`website/csf_coverage.py`, `website/header_fix.py`, routes in `server.py` (`GET /api/csf-coverage[?format=md]`, `GET /api/header-fix/sites`,
`GET /api/header-fix?site=&server=[&download=1]`), `static/js/csf.js`, `static/js/headerfix.js`, styles in `decision.css`,
`website/test_csf_coverage.py` (7 tests) and `website/test_header_fix.py` (12 tests, temporary database).

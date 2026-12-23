# WebGuard 4.3.0 - clickable Dependency Trust Graph

Digital Trust Intelligence and the scanner's clickable internal-link graph are combined into one interactive graph, inside the Digital Trust panel.
It replaces the row of non-clickable domain labels the panel showed before.

## What you see
- **Left:** the pages of the selected site. **Dashed lines** are the internal links the scan observed between them.
- **Right:** the outside services (scripts and stylesheets) those pages load, with how many pages load each one.
- **Lines:** one for each "this page loads this service".
- **Red outline:** a service whose scripts lack SRI. **Amber outline:** a page that loads outside services but has no Content-Security-Policy.

## What clicking does
- **A service:** every page that loads it lights up (its blast radius), the rest dim, and the side panel lists scripts and stylesheets, scripts
  without SRI, references on pages without CSP, the **controls to review**, and the affected pages (each is a button that selects that page).
- **A page:** shows its URL, whether a CSP was seen, the outside services it loads and the pages it links to (all clickable), and an
  **Open page** link.
- **Only items to review** hides services with nothing to check. **Internal links** shows or hides the dashed lines (off by default above 15 pages).
- A **site selector** appears when several sites have been scanned; it opens on the site with the most outside services.
- Keyboard: nodes are focusable and open with Enter or Space.

## Honest by design (same rules as 4.2.0)
- Built only from saved scans: no simulated vendors, no scores, nothing fetched or run from third parties. With no scan it says NO DATA.
- A highlighted node is a review lead, not a verdict on the vendor. Ownership is not implied.
- **Open page** only opens http(s) addresses, in a new tab with `noopener noreferrer`.

## Data change (backwards compatible)
`GET /api/digital-trust` -> `graph` now also has `internal_edges` (page -> page links seen in the scan), page nodes carry `site` and `csp_present`, and
scanned pages that load no outside service are included. Per site, at most 60 such extra pages and 400 internal links are kept; the screen draws at
most 40 pages and 25 services and says how many are not drawn (the table still lists every service). All existing fields are unchanged.

## Files
`website/digital_trust.py`, `website/static/js/digital_trust_graph.js` (new), `static/js/digital_trust.js`, `static/index.html`,
`static/css/digital_trust.css`, `website/test_digital_trust_graph.py` (12 tests; the 3 existing Digital Trust tests still pass).

## Known, not changed
The browser console shows an error from `loadSites` in `dashboard.js` (it looks for the Sites timeline status element). It is in 4.2.0 as well and
is not related to this release.

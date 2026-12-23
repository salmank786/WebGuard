# WebGuard Advanced 4.7.4

## Dependency Trust Graph interaction update
- Observed internal-link edges are enabled by default and remain toggleable.
- Single-click selects a node and displays its observed relationships and evidence details.
- Double-clicking a discovered page opens its validated HTTP/HTTPS URL in a new tab.
- Keyboard users can select nodes with Enter/Space and open a selected page with O.
- Existing NO DATA behaviour remains: an empty saved-scan graph clearly asks the operator to run a website scan.
- Graph data continues to come only from saved WebGuard website scans. No dependency, page, service, or link is fabricated.
- Outside services remain separate from scanned pages; observed relationships do not imply ownership.

## Validation
- Python unit tests for Digital Trust data and graph wiring.
- Python compilation.
- JavaScript syntax checks.
- ZIP integrity check.

# WebGuard Advanced 4.4.5 — Clickable Dependency Trust Graph refinement

## Improved
- Refined the combined Dependency Trust Graph in Digital Trust Intelligence.
- Pages without a Content-Security-Policy header now receive the amber outline even when they load no observed outside service. CSP is a page-level control and should not depend on whether dependency edges exist.
- Preserved clickable page and service nodes, internal-link relationships, blast-radius details, review-only filtering, safe Open page links, and saved-scan-only evidence.

## Evidence and safety
- The graph continues to use saved WebGuard scan data only.
- Missing SRI/CSP indicators are review leads, not proof of compromise or a vendor verdict.
- WebGuard does not fetch or execute third-party code.
- When no saved scan exists, the panel reports NO DATA rather than creating sample relationships.

## Tests
- Added a regression check for amber CSP marking on pages without dependency edges.

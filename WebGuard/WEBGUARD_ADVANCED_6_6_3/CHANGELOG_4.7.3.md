# WebGuard Advanced 4.7.3

## Clickable internal-link graph
- Graph nodes represent discovered pages returned by the current authorized crawl only.
- Edges represent internal links observed in fetched pages and are limited to discovered page endpoints.
- Clicking a page node opens its validated HTTP/HTTPS URL in a new tab.
- Archive-backed orphan candidates remain outside the graph and are listed in the dedicated candidate tab.
- Graph status reports actual page, edge and archive-candidate counts; empty results display NO DATA rather than sample content.
- Added a direct button from the graph to the archive-backed candidate list.
- No crawl was executed during packaging; no scan results or findings were fabricated.

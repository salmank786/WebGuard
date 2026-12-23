# WebGuard Advanced 4.6.0 — Sentinel Intelligence Operations Upgrade

## Sentinel Intelligence Centre
- Reworked the observed-entity relationship graph into an interactive three-column SVG graph (public sources, sites and paths) using only returned Sentinel graph nodes and edges.
- Added graph entity-type and text filters, keyboard-accessible node selection, and linked evidence details.
- Added event storyboard search and severity filters.
- Made incident reconstruction groups selectable; selecting a source/site story filters the storyboard to that observed sequence.
- Added a traceable Evidence Management panel with stable event IDs and source references.
- Added client-side JSON and CSV exports of the currently returned evidence dataset.
- Preserved the 15-second refresh and manual refresh controls.

## Evidence and safety
- No synthetic events, sample IPs, simulated attacks, or fabricated locations are introduced.
- Existing backend source remains configured access-log memory; replay events and non-public source IPs remain excluded by the Sentinel builder.
- Relationships represent shared observed source/site/path attributes, not actor attribution or proof of compromise.
- Incident queue records remain separate context and are not automatically linked to log events.
- Exported data is the evidence currently returned by the Sentinel API; it does not claim to be a complete raw-log archive.
- A NO DATA state remains distinct from a clean security assessment.

## Verification
- Python syntax compilation: passed.
- Sentinel unit tests: passed (5 tests).
- JavaScript syntax check: passed when Node.js is available.
- Full Flask integration suite must be run on the target installation after dependencies are installed.

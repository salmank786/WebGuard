# WebGuard 3.24 - NemesIIS live chart

The NemesIIS panel (Incidents tab) now has a live **"Suspicious requests over time"** chart, built like the Overview
"Attack-like requests per minute" chart.

## What it shows
- A gliding line of NemesIIS-suspicious IIS requests for the **last hour** (one point per minute), **6 hours** (per 5 minutes) or
  **24 hours** (per 20 minutes). **Red dots** mark points with high-severity requests; hover for the numbers.
- The big number is the count for the current minute (or block). Below: totals for the window, the peak, and a 5-row table with
  suspicious, high and all requests per group.
- It follows the panel's **Sensitivity** setting, refreshes every 5, 10 or 30 seconds (the same Display setting as the Overview
  chart) and has a freshness badge. Reduced-motion users get the values drawn at once.
- **Logs that are not live** (for example copied from a server): the chart shows the newest part of the logs and says where they end.
  This also covers a PC clock that is behind the server's.

## How it stays light
- `GET /api/nemesiis/pulse?minutes=60|360|1440&threshold=` reads **only the bytes added to each IIS log since the last refresh**
  (at most 5 MB per file per refresh). A new or rotated file starts from its newest 20 MB.
- Only per-minute counts are kept in memory (about 26 hours of log time), never the requests themselves.
- It does nothing while the Incidents tab or the browser tab is hidden.
- Same safety rules as the log check: only the IIS W3C files saved under Live Attacks are read, never a path from the request.

## Files
`website/nemesiis_timeline.py`, the route in `server.py`, `static/js/nemesiis_live.js`, `static/index.html`, styles in
`static/css/decision.css`, and `website/test_nemesiis_timeline.py` (8 tests: per-minute counts, only-new-lines reading, partial lines,
rotation, not-live logs, thresholds and windows, large files, the route).

## Version
Version 3.24 in the dashboard header, launcher title, README and `VERSION`; the folder is `WebGuard_Advanced_3_24`.

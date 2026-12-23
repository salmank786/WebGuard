# WebGuard Advanced 4.7.2

## Overview intelligence navigation and live evidence status
- Made both overview card buttons explicitly navigate to their full intelligence panels.
- Added live evidence-state updates from `/api/sentinel/intelligence` and `/api/digital-trust`.
- Distinguishes `DATA AVAILABLE`, `NO DATA`, and `UNAVAILABLE`; service failures are not misreported as empty evidence.
- Refreshes card evidence status on a 30-second cadence and when the page becomes visible.
- Updated visible version labels and Sentinel script cache-busting to 4.7.2.
- Preserved the full Sentinel and Digital Trust modules and their existing API/data sources.

The Sentinel card counts only qualifying public-source events returned by the existing Sentinel API. Digital Trust counts saved scans and observed third-party domains returned by the existing Digital Trust API. No sample data or simulated attacks are introduced.

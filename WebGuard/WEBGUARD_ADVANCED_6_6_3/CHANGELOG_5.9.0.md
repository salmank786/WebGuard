# WebGuard Advanced 5.9.0

## Change Watch (new tab)
- New "Change Watch" tab shows what changed on each website between two saved scans, as cards with Before / Now and a plain reason.
- Card types: new third-party script or service, lost SRI protection, lost or gained security header, new page, unlinked page, new finding, page status change, fixed finding, removed page.
- Each card has "Yes, expected" (hides it and remembers it) and "No, investigate" (opens the host in Investigate). Marked changes stay under "Marked as expected" with an Undo.
- Baseline: by default the previous scan; "Set baseline to the latest scan" starts fresh. Needs at least two saved scans of a site.
- Honest by design: "a change is not an attack"; warns when one of the two scans did not finish crawling.
- Read-only. Runs no scans and contacts no sites. Uses only /api/history and /api/history/compare (scan_diff.py, unchanged). Marks and baselines are saved in this browser only.
- CSF coverage list: DE.CM gains the Change Watch feature (already Supported).
- New files: static/js/change_watch.js, static/css/change_watch.css, test_change_watch.py.

## Carried from 5.8.0 and 5.7.0
- NIST CSF 2.0 action plan tab, Global Threat Intelligence tabs, Attacks-on-your-sites number and Your sites tab.

# WebGuard 4.4.3 - Sentinel Intelligence Centre moved up in the Overview

## Changed
- The **Sentinel Intelligence Centre** (WebGuard 3.29 -> 4.0) is now placed directly under "Needs attention now" on the **Overview** tab. Before, it was on the Overview too, but at the very bottom, after nine other sections.
- It is now named in the tab map (`sentinelPanel: 'overview'` in `static/js/modern.js`), so it stays on Overview whatever else is added later.
- The **Sentinel 4.0** button in the sidebar still jumps straight to it.

## Unchanged
Same data rules as 4.0: real configured access logs only, NO DATA when there are none, no demo attacks, no blocking. Nothing was changed in the panel itself.

## Files
`website/static/index.html`, `website/static/js/modern.js`.

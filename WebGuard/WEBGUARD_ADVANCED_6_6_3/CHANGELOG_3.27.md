# WebGuard 3.27 - Overview and Command view combined

The separate **Command view** tab (3.26) is gone: its screen is now the top of the **Overview** tab, together with the old Overview parts.
One home screen instead of two that repeated each other.

## Layout, top to bottom
1. **Setup checklist** (hides itself once finished, as before).
2. **Key numbers:** Posture (with "Why this score"), Open incidents, Sites likely on IIS, Certificates within 30 days.
3. **Live chart** of suspicious IIS requests, beside two stacked lists: **Also check** (IIS-looking sites, certificates close to expiry)
   and the incident queue's **Needs attention now** with its Acknowledge / Snooze / Resolve / Open buttons.
4. **NIST CSF 2.0 coverage** (the full panel, with its Markdown download), **Sites and web servers**, **Certificate expiry**.
5. **Since your last visit** and **Block list**.
6. The rest of the old Overview (posture details and the other panels) continues below, unchanged.

## What was removed, and why nothing is lost
- The duplicate cards: the Command view's own "Needs attention" and NIST bars are replaced by the original panels, so each thing appears once
  and keeps its buttons and download. The incident queue is shown only in the original panel; "Also check" holds only the IIS and certificate items.
- The panels are **moved** into the new layout, not copied, so their own scripts, refresh and data keep working. A browser test checks that each exists exactly once.
- If your browser remembered the old "Command view" tab, it opens Overview instead.
- All other tabs are untouched.

## Files
`website/static/js/command.js`, `static/js/modern.js` (tab routing and default), `static/index.html` (tab button removed, header `v3.27`),
`static/css/decision.css`, `website/test_index_scripts.py` (5 combined-Overview tests replace the 4 from 3.26).

## To undo
Use the 3.26 zip: it has the separate Command view tab and the original Overview unchanged.

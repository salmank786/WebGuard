# WebGuard 3.16 - Decision features merged into the motion build

Built on `WebGuard_Advanced_3_15_motion`. All additions are read-only (GET requests to existing endpoints) and respect "reduce motion".

## Added (from the decision features)
- **Needs attention now** card on the Overview: top 5 open items from the incident queue, with the queue's reasons, a general suggested
  next step, and Investigate / Open in Incidents buttons.
- **Overview / Analyst / Report views**: a switcher under the page title (Overview tab) and, on every tab, **Analyst** and **Report** entries in the left sidebar under Scanner. Analyst is denser and shows score, source and start time; Report is a
  white printable summary (Print / Save as PDF). Report is never reopened on reload.
- **One-click pivot:** a public IP or domain alone in a table cell or threat-flow row opens Investigate with the target filled in.
- **Freshness badges:** "Updated 2 min ago", "Stale" or "Refresh failed" on the Threat Intel, correlation, incident, monitor and
  access-log panels, the attack chart and the attention card.

## Changed
- `static/js/attack_trend.js`: the per-minute chart now **eases up and down** to each new value, slides left as minutes pass, fills under the
  line, keeps the red high-severity dots on the line, and refreshes every **5 s** (was 10 s). Same data (`/api/attack-map/pulse`), same
  rate, note, table and error messages. With reduced motion the values are drawn at once.
- `static/js/modern.js` exposes `window.WG` / `window.WG_DATA` for the new scripts.

## Files
`static/js/wg_logic.js`, `wg_freshness.js` (loaded before the app scripts), `wg_decision.js`, `static/css/decision.css`,
`website/test_wg_logic.js` (`node test_wg_logic.js`, 11 tests).

## Not added
A second live chart: the build already has the attack trend chart, so it was smoothed instead.

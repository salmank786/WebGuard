# WebGuard 3.17 - Reduce motion, since-last-visit, acknowledge/snooze, score trend

Built on 3.16. Everything is stored either in WebGuard's own incident database (acknowledge/resolve) or in this browser only (the rest).

## 1. Display panel (sidebar, "Display")
- **Reduce motion**: stops CSS animations and the chart easing for everything, including scripts that check the device setting. The page reloads
  to apply it. If the device already asks for reduced motion, animations stay off either way.
- **Attack chart refresh**: every 5, 10 or 30 seconds. **Default is now 10 s** (3.16 used 5 s). Takes effect at once.

## 2. Since your last visit (Overview)
Compares now with the state saved when you last left WebGuard: new open items (with how many are High), items no longer open, posture score
change and monitored-site change. **Mark as seen** resets the comparison. Kept in this browser only.

## 3. Acknowledge, snooze, resolve (Needs attention now)
- **Acknowledge** = the queue's existing "assigned" status; **Resolve** = "resolved"; **Reopen** puts it back to "open" (all via the existing
  `POST /api/incidents/status`, stored by WebGuard, so the Incidents panel agrees).
- **Snooze 24 h** hides an item for a day. The server has no snooze, so this is kept in this browser only and is labelled that way.
- Acknowledged and snoozed items are counted under the list and can be shown, reopened or woken.
- The queue can contain the same finding many times under one key (e.g. one per saved scan). The card now shows each finding **once**
  (highest score wins, occurrences are added up); a status applies to all copies.

## 4. Posture score trend
A small line next to the posture score: one sample every 10 minutes while the dashboard is open, kept 7 days, showing the last 24 h with the
change, low and high. It appears after the dashboard has been open for a while. Kept in this browser only.

## Files
`static/js/wg_prefs.js` (load first), `wg_settings.js`, `wg_history.js`, changes to `wg_decision.js`, `wg_logic.js`, `attack_trend.js`,
`static/css/decision.css`. `node website/test_wg_logic.js` now has 17 tests.

## Limits
Browser-stored items (snoozes, last-visit state, trend) are per browser and per address; clearing site data removes them.
Acknowledge/resolve change the WebGuard queue only; they do not fix anything on the monitored site.

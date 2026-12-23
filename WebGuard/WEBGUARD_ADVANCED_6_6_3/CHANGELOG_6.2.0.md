# WebGuard Advanced 6.2.0

## Live Motion Intelligence (new "Live" tab)
A live security-operations view built only on real events. Nothing is simulated or randomly generated: a number moves, a pop-up appears or a marker pulses only when one of WebGuard's own modules reports a real change.

- **Rolling digits on your Overview cards**: the posture score, sites, incidents, high findings, scans, attacks and down counters now roll digit by digit (up on increase, down on decrease, only changed digits move) instead of counting up. The Live tab does not repeat those cards; it adds only two new ones: active threats and critical alerts waiting.
- **Active threats separates new from resolved**: the Live card shows new in the last hour against the hour before, and how many were resolved in 24 h. A lower number is not treated as proof that things improved.
- **Real-time stream**: `/api/lmi/stream` (server-sent events, the same technique as the existing attack stream) pushes events and metrics. It reconnects automatically and can be switched off in Live settings.
- **Pop-up notifications** slide in from the right with severity, title, description, detection time, View details and Acknowledge. Critical alerts stay until acknowledged; the Live tab shows a badge with the number still waiting. Optional sounds (off by default, generated in the browser), browser notifications and per-severity switches.
- **Alert prioritisation**: every event has a unique ID (WG-year-number), repeats of the same event inside 10 minutes are grouped (x2, x3) instead of creating new pop-ups, a spike detector flags an unusual rise in attack-like requests, and events can be acknowledged and resolved.
- **Live activity feed**: new rows slide in at the top, filter by severity, search, Pause/Resume (updates wait while paused).
- **Security Notifications page**: All, Critical, High priority, Unread, Acknowledged, Resolved, search, severity and date filters, expandable details, Export CSV (formula-safe).
- **Charts** (Plotly, already used by WebGuard): threat activity by severity over 15 min, 1 h, 24 h, 7 d or 30 d; open findings by severity; website health; security score history. They redraw when new events arrive.
- **Threat activity map**: markers for geolocated attack-like requests, different shapes for high, medium and low. Every marker says the position is a low-confidence IP geolocation estimate, with its source.
- **Icons**: severity icons (critical, high, medium, low, info) on pop-ups, feed rows and badges, and an icon on each metric card, all inline SVG with no extra files.
- **Website monitoring and scan progress** panels, from your existing monitor and scanner.
- **Live settings**: number, map and chart animations, live updates, sounds, pop-up duration, per-severity pop-ups. Reduced motion (device setting or WebGuard Display setting) turns all of it off.

## Where events come from
Monitor incidents (offline, recovery, SSL expiry within 14 days), attack-like requests from your access logs, scan completion or failure, changes in the open high-priority count, and a data-source-not-responding event if a module cannot be read twice in a row.

## Design notes and limits
- Built into the existing Flask app. It uses server-sent events instead of SignalR and the existing Plotly and SVG map code instead of Chart.js and Leaflet, so there is no new service, language or dependency.
- Events are kept in memory for the current WebGuard session (up to 1000). History in the charts starts when WebGuard starts. Existing modules remain the record of truth.
- "Blocked IPs" counts entries on your block list. WebGuard does not observe individual blocked requests.
- Email notifications are not available (no mail server). The Live tab follows the active WebGuard theme.
- New routes: `/api/lmi/snapshot`, `/api/lmi/stream`, `/api/lmi/timeline`, `/api/lmi/events` (optional `format=csv`), `POST /api/lmi/events/<id>/status`. New files: `lmi_events.py`, `test_lmi_events.py` (13 tests), `static/js/lmi.js`, `static/css/lmi.css`.

## Icon sidebar and quick jump
- A slim icon sidebar replaces the row of 17 top tabs on screens 900 px wide or more. Items are grouped (Monitor, Detect and respond, Workbench, Views) with Settings at the bottom. It simply clicks the original tabs, so every existing tab keeps working, and the top tabs stay in the page as a fallback.
- Hover or focus an icon to see its name; **Expand** (or Ctrl+B) shows labels. Badges on Live (critical alerts waiting) and Incidents (open incidents) carry accessible text. Up and down arrow keys move through the items.
- **Jump to...** (or Ctrl+K) opens a search box to reach any section by name with the keyboard.
- **Use top tabs** switches back to the old layout, and **Use sidebar** returns. Your choice is saved in this browser only. Narrow screens keep the top tabs.
- New files: `static/js/sidebar.js`, `static/css/sidebar.css`.

## Dark, light and system theme
- **Theme: Dark / Light / System** in the sidebar (or a small button at the bottom right when the sidebar is off). Ctrl+Shift+L cycles it. Dark is the default and is the original look. The choice is saved in this browser only, and System follows your device live.
- **Dark mode is unchanged by construction.** Every colour in the stylesheets is now written as `var(--c-xxxxxxxx, original)`. The variables are only defined under `html[data-mode="light"]` (new `css/light.css`, generated), so in dark mode the original value is always used. Removing the wrappers gives back the original stylesheets exactly (checked file by file).
- **Light mode is generated, not hand-painted.** Surfaces, borders and body text mirror their lightness; accent and status colours keep their hue and are darkened to stay readable; text on coloured fills stays light. About 620 colours were converted. Calculated text/background contrast for 86 checked pairs: 82 reach 4.5:1 in light mode (5 pairs are below that in dark mode too); the lowest is 3.5:1.
- Charts follow the theme (text, grid, map land and ocean) and return to their exact original settings when you switch back. Colours that scripts write into the page as HTML strings have light-mode overrides (49 rules).
- **Known limits:** colours that scripts set directly on elements at run time (for example canvas drawing) and images with built-in dark backgrounds are not converted, so a few small spots may look dark or low-contrast in light mode. Send a screenshot and they can be tuned. New files: `static/js/theme.js`, `static/css/light.css`.


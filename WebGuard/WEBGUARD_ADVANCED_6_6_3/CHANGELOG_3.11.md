# WebGuard 3.11 - Live attack map: Command layer

All additions are read-only and use only real data from your own access logs (held in memory, lost on restart). Nothing is simulated.

## Added (Live attack map)
- **Attack pulse**: per-minute chart of the last 60 minutes (high-severity part in red) with a **pressure level**:
  Quiet / Steady / Elevated / Surge. The rule is plain and shown under the chart: the last 5 minutes compared with the
  average 5-minute block earlier in the hour (Elevated: >=5 requests and >=1.5x; Surge: >=10 requests and >=3x). It is a
  description of request counts, not a prediction.
- **Country leaderboard** with flags, requests, distinct IPs and high-severity count. Click a row and the map flies to that country
  (and the monitored site, when its location is known).
- **Worth a closer look**: injection / path-traversal / file-probe requests that got a 2xx or 3xx answer, grouped by path.
  This is a lead, not proof the attack worked.
- **Time window** (all / last hour / last 5 minutes) for the map, **Pause map** (events are still counted and listed, only the
  animation stops) and **War-room mode** (full screen map plus the command layer; Esc to leave).
- Map tooltips now include the HTTP status.
- New endpoint `GET /api/attack-map/pulse?minutes=60` (5-180). Files: `attack_pulse.py`, `test_attack_pulse.py`,
  `static/js/attack_map_plus.js`, additions in `static/css/extras.css`.
- Small hooks in `dashboard.js` (`window.WGAtkMap`: window filter, pause flag, server clock) and one `<script>` tag in `index.html`.

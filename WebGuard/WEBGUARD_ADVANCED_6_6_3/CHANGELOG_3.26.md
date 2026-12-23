# WebGuard 3.26 - Command view

A new first tab, **Command view**, built from the dashboard design you liked. Your Overview tab is unchanged and one click away.

## What is on it
- **Key numbers:** Posture (the same score as the Overview ring), Open incidents, Sites likely on IIS, Certificates expiring within 30 days.
- **Live chart:** suspicious IIS requests over the last hour (NemesIIS rules), red dots for high severity, refreshed every 15 seconds.
- **Needs attention:** the most urgent items first: IIS-looking sites, certificates close to expiry, then the top open incidents. Each has a link to the panel where you fix it.
- **Bottom row:** NIST CSF 2.0 coverage bars, your sites and their web server (likely IIS, possibly, not IIS, behind a CDN), and certificate expiry for the next 90 days.
- Every card has a link ("Open queue", "See sites", "Check a certificate" ...) that jumps to the panel that owns the number.

## How it works
- **No sample data and no new server code.** It reads endpoints that already exist: `/api/incidents/queue`, `/api/nemesiis/exposure`,
  `/api/expiry-calendar`, `/api/csf-coverage` and `/api/nemesiis/pulse`. The posture number is read from the Overview ring so the two always agree.
- Local test sites (127.0.0.1, localhost) are left out of the IIS counts and the site list when you also have real sites.
- Empty states say what to set up: no IIS log yet gives a "Set up logs" link; no sites gives "Scan or monitor a site first".
- It refreshes while the tab is visible and does nothing while it is hidden. Works at phone width.
- It is the default tab on a first visit. If your browser already remembers another tab, that tab opens as before.
- All text is inserted with `textContent` (no `innerHTML`); a test checks that.

## Files
`website/static/js/command.js`, `static/index.html` (tab, section, script, `v3.26`), `static/js/modern.js` (tab routing, label, default),
`static/css/decision.css`, and 4 new tests in `website/test_index_scripts.py` (the tab, section and script exist; the tab is routed;
every link target is a real panel; only existing endpoints are read).

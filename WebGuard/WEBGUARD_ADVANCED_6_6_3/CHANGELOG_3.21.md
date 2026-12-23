# WebGuard 3.21 - NemesIIS exposure check for your sites

The NemesIIS panel (Incidents tab) has a new **Your sites** section at the top. It shows which of your scanned or monitored
sites look like IIS / ASP.NET (.NET Framework), so you know which servers need the .NET update. It works without server logs.

## What it does
- Reads the response headers WebGuard **already saved**: the latest scan of each site (up to 50 pages) and each monitor's last check.
  **No requests are sent.**
- Each site gets one verdict, the most specific signal across its pages:
  **Likely IIS / ASP.NET** (`Server: Microsoft-IIS`, `X-AspNet-Version` or `X-AspNetMvc-Version`),
  **Possibly** (`X-Powered-By: ASP.NET` or an ASP.NET cookie name), **Hidden behind a CDN** (Cloudflare, CloudFront, Akamai, ...),
  **Not IIS by headers**, or **Unknown**. Each shows the headers it is based on and what to do next.
- Monitors now also save `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` and cookie **names** (never cookie values),
  so monitored sites fill in after their next check. This does not change monitor alerts.

## Limits
Headers are a hint, not proof: they can be removed, changed or hidden by a CDN, so "Not IIS by headers" does not prove a site is safe.
Confirm on the server and install Microsoft's .NET Framework security update on any IIS server running .NET Framework.

## Files
`website/nemesiis_exposure.py`, `GET /api/nemesiis/exposure` in `server.py`, `monitor.py` (server fingerprint in the snapshot),
`static/js/nemesiis.js`, `static/css/decision.css`, and `website/test_nemesiis_exposure.py` (13 tests).

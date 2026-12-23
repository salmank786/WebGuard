# WebGuard Advanced 5.0.1 — Flat SOC skin

- Added `website/static/css/theme-5001.css`, linked after the 2030 template, restyling every tab in the concept look: flat panels, no aurora, glow or blur, outlined buttons, quiet tables, smaller headings and KPI numbers.
- Applies to Overview, IDS / IPS, Sites, Global Threat Intelligence, Report, Investigate and Incidents.
- Styling only: no API, data, or behaviour changes. The 2030 template remains the single template; no theme-switch button.
- Not changed: layouts and panel contents are as in 5.0.0, so concept-only layout changes (for example the site health grade cards) are not built.
- Validation: CSS and HTML link checked by inspection; not opened in a browser in the build environment.
- Overview chart "Suspicious IIS requests · last hour" is now a bar chart (the sidebar and bar dashboard concept): peak bar in cyan, high-severity bars in pink. Same real data as before; the empty state is unchanged.
- Checked Overview, Analyst and Report in a browser. Fixed: the duplicate in-page "Security Dashboard" header and its second Overview/Analyst/Report switch is hidden; Analyst no longer repeats the Overview summary above its panels; Report print button now has readable contrast with a clear header rule.
- Sidebar: opens in 0.12 s instead of 0.28 s with no blur while it animates, and pressed/focused entries (including the Sentinel and Digital Trust links) keep a dark background instead of the bright gradient.

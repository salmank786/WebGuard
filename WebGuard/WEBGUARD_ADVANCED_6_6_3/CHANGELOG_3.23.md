# WebGuard 3.23 - Log setup assistant removed

The Log setup assistant panel (added in 3.20, Live Attacks tab) has been removed.

- Removed: `website/log_discovery.py`, `website/static/js/log_setup.js`, `website/test_log_setup.py`, the routes
  `GET /api/log-sources/discover`, `POST /api/log-sources/check` and `POST /api/log-sources/add`, and the panel and its tab mapping.
- Add log sources as before: Live Attacks tab, box **"Real access-log files, folders or patterns"**, then **Start watching**.
  Sources that were added with the assistant stay saved and keep working.
- Kept: the `ls-*` list styles (the NemesIIS "Your sites" list uses them) and the audit-log label "Log source added", so older audit
  entries still read clearly.
- The NemesIIS panel's "no IIS log configured" message now points to the Live Attacks box again.

## Version number
- Version is now **3.23** everywhere: the dashboard header shows `v3.23`, the launcher window title says "WebGuard Advanced 3.23"
  (it still said 3.5), the README states it, and a `VERSION` file holds it.
- The project folder is renamed from `WebGuard_Advanced_3_8` to `WebGuard_Advanced_3_23`. Nothing inside depends on the folder name.

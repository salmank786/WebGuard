# WebGuard 3.19 - NemesIIS (CVE-2026-142748) check

The stand-alone NemesIIS detection module is now part of WebGuard. It is read-only: nothing is changed, blocked or patched.

## What it does
- **IIS log check** (Incidents tab, "NemesIIS check" panel): runs the NemesIIS heuristics (multi-encoding, encoded `?` in the path,
  traversal, cookieless-session segments, odd characters, very long paths, with ASP.NET-target and HTTP 500 as extra weight only)
  over the IIS W3C logs you already configured under **Live Attacks**. Three sensitivity levels (score 2+, 3+, 4+). Results are
  sorted by score; the highest 200 are shown and a Markdown report can be downloaded.
- **This computer**: lists unexpected child processes of `w3wp.exe` (shells and admin tools are marked high; ASP.NET compiler
  processes are ignored) and, on Windows, looks for the KB numbers you enter. These checks apply only to the computer running
  WebGuard, so run WebGuard on the IIS server itself for them to mean anything.
- Every log check, host check and report download is written to the audit log.

## Safety design
- The server reads only files from the saved Live Attacks sources and only those whose content is IIS W3C. No file path is ever
  taken from the request, so the routes can not be used to read other files.
- Each file is limited to its newest 50 MB (`NEMESIIS_MAX_BYTES`); the `#Fields` header is still honoured. One check runs at a time.
- KB numbers must look like `KB` + 6-8 digits; the hotfix list is read with a fixed PowerShell command, never with user text.
- Results show file names, not full paths. All dashboard text is inserted with `textContent`.
- The test fixtures are inert synthetic lines and are used only by the tests; no demo data is loaded into the dashboard.

## Files
`website/nemesiis_detector.py` (the module; new `bounded_lines`, `report_text`, `analyse(..., max_bytes_per_file)`; the CLI still works),
routes in `server.py` (`GET /api/nemesiis/logs?threshold=`, `GET /api/nemesiis/report`, `GET /api/nemesiis/host?kb=`),
`audit_log.py` (three labels), `static/js/nemesiis.js`, `static/index.html`, `static/js/modern.js` (tab mapping),
`requirements.txt` (`psutil`), `website/test_nemesiis_detector.py` (9 tests) and `website/test_nemesiis_routes.py` (7 tests).

## Limits
Heuristics come from public defender guidance; tune them once the full technical write-up is published. A match is suspicious input,
not confirmed exploitation. `.NET` cumulative updates may not appear in `Get-HotFix`; confirm with Microsoft's Security Update Guide.

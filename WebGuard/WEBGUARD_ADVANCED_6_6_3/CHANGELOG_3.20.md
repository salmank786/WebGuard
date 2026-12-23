# WebGuard 3.20 - Log setup assistant

A new panel at the top of the **Live Attacks** tab finds web-server logs for you, so you no longer have to type paths or guess why
"Universal log integrations" says "Setup required".

## What it does
- **Scans the usual places on this computer**: on Windows every IIS site folder (`C:\inetpub\logs\LogFiles\W3SVC*`), XAMPP Apache
  (`C:\xampp\apache\logs`) and Nginx (`C:\nginx\logs`); on Linux `/var/log/apache2`, `/var/log/httpd` and `/var/log/nginx`.
- For each folder it says, in plain words: **Found and readable** (with format and file count), **Not on this computer**,
  **Found, but WebGuard is not allowed to read it**, **Found, but there are no log files in it yet**, or **the format is not one
  WebGuard reads**, plus what to do about it (for example "start START_WEBGUARD.bat as administrator").
- **Add** puts a readable folder into the Live Attacks sources with one click (the sources box updates; the watcher stays on or off
  as it was). Already-added folders show **Added**.
- **Check folder** does the same for any other folder, for example logs copied from your IIS server.
- The NemesIIS panel now points to the assistant when no IIS log is configured.

## Safety design
- Read-only: it lists folders and reads only the first lines of a file to detect the format (the same detector the watcher uses).
  No log content is returned to the page. It never changes permissions, installs anything or starts a web server.
- Only folders that pass the check can be added; the existing source rules (`validate_sources`, maximum 10 sources) still apply.
- Each add is written to the audit log.

## Files
`website/log_discovery.py`, routes in `server.py` (`GET /api/log-sources/discover`, `POST /api/log-sources/check`,
`POST /api/log-sources/add`), `audit_log.py` (one label), `static/js/log_setup.js`, `static/index.html`, `static/js/modern.js`
(tab mapping), styles in `static/css/decision.css`, and `website/test_log_setup.py` (11 tests, temporary folders and database).

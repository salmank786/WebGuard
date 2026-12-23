# WebGuard 4.2.0 — quick start addendum

This is an additive upgrade to the supplied 4.0 Sentinel package. Keep your existing `webguard_history.sqlite3` backup and replace the project folder only after backing it up.

1. Extract the ZIP.
2. Open PowerShell in `WebGuard_Advanced_3_28`.
3. Install the existing project requirements: `py -m pip install -r requirements.txt`.
4. Start WebGuard using the included `START_WEBGUARD.bat`.
5. Open `http://127.0.0.1:8787`.
6. Run a normal authorized website scan. Open **Digital Trust 4.2** and select **Refresh intelligence**.

Digital Trust reads saved scan data. It will show **NO DATA** until a scan has captured external scripts/stylesheets. It does not create simulated telemetry.

## Important integrity limitation

The 3.28 scanner stores third-party resource host, type and SRI presence, but not the original remote resource URL or response body. Consequently this release hashes only observed reference metadata and does not claim to detect malicious changes inside JavaScript file contents. Content-level script hashing requires a separately designed, bounded resource-fetch feature with explicit authorization and response-size/time limits.

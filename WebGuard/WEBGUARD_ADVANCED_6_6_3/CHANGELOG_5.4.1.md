# WebGuard 5.4.1
- URLhaus now uses the authenticated export. Set the URLHAUS_AUTH_KEY environment variable (free key from https://auth.abuse.ch/).
- Fixed CSV parsing: the header is a comment line, so no URL rows were read.
- Record cap is now 2,000 per source, so URLs no longer push CVEs out of the table.
- Empty URLhaus or CISA KEV responses are reported as errors.
- Packaging fix: moved the closing body and html tags in index.html to the end of the page.
- Updated version labels in START_WEBGUARD.bat and README.md to 5.4.1.

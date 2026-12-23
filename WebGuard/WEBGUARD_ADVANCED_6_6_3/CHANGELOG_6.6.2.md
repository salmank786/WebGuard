# WebGuard Advanced 6.6.2

- Clarified OAuth-first email setup; SMTP is optional fallback only.
- Prevented SMTP wizard from accepting website URLs or paths as SMTP hostnames.
- Corrected OAuth connection status to require tokens matching the selected provider.
- Prevented refresh tokens from being carried across different OAuth providers.
- Invalidated stale OAuth tokens when provider app registration or sender configuration changes.
- Removed the encryption key from the distributable ZIP; a local key is generated on first use.
- Updated email setup documentation and package folder/version labels.

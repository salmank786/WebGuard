# WebGuard Advanced 5.6.0

## Website Integrity Monitor
- Adds a dedicated Integrity Monitor workspace to the existing WebGuard dashboard.
- Creates a persistent SHA-256 baseline for an explicitly selected local website directory and compares later snapshots for added, modified and deleted files.
- Stores baseline metadata and recent comparison evidence in the existing local SQLite history database.
- Shows per-file SHA-256 values, change type, risk triage, scan history, skipped-file counts and scan limits.
- Read-only: never modifies monitored files. Skips symlinks and common development folders; caps scans at 10,000 files and 25 MB per file.
- Scope is local directories on the WebGuard host. This is baseline comparison, not remote website monitoring or continuous real-time watching. Results are indicators for analyst review, not proof of compromise.

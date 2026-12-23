# WebGuard Advanced 5.1.0 — APEX Evidence Workbench

- Added APEX Attack Path & Evidence Workbench as a dedicated SOC workspace.
- Imports analyst-supplied CSV and JSON access-log records locally in the browser; no upload endpoint or server-side retention.
- Normalises common access-log field names and produces transparent heuristic investigation leads for repeated 401/403 responses, request-volume concentration, scanner-like paths, server-error concentration and path diversity.
- Adds source/event correlation view, evidence ledger, severity-prioritised leads and JSON investigation export.
- Includes an explicitly labelled synthetic example dataset for interface evaluation; it is not live telemetry.
- Safety: analysis is read-only; no scanning, exploit execution, automated blocking or claim of confirmed compromise.
- Limits: heuristic scoring is an investigation aid, not a calibrated probability or a replacement for SIEM correlation and analyst validation.

# WebGuard Advanced 4.4.0 — SSL Certificate Monitoring Centre

## SSL/TLS certificate intelligence
- Retains the passive TLS certificate assessment and risk grading from 4.3.0.
- Reports issuer, subject, serial, validity dates/current validity, expiry countdown, SAN/hostname match, trust-chain verification, public-key family and strength, signature algorithm, negotiated TLS version/cipher, SHA-256 fingerprint, SCT presence and OCSP/CRL endpoint presence.
- Adds isolated TLS 1.2 and TLS 1.3 capability probes to monitored certificate assessments.
- Preserves the A–F risk grade and finding-specific remediation guidance.

## Advanced SSL Certificate Monitoring Centre
- Add multiple authorised HTTPS origins to a persistent local SQLite inventory.
- Choose hourly, six-hourly, daily or weekly monitoring intervals.
- Run an initial assessment immediately, then recurring checks while WebGuard is running.
- Detect certificate fingerprint and issuer changes and retain a timestamped certificate history.
- Show expiry, trust, hostname and change alerts in the dashboard.
- Provide per-domain history and JSON/CSV inventory reports.
- Monitoring is opt-in and read-only: it does not renew certificates, modify server settings, or guarantee an external notification when WebGuard is closed.

## Safety and limitations
- HTTPS origins only; WebGuard's existing public-host validation is applied before a monitor is created.
- TLS checks are ordinary handshakes, not exploit tests.
- TLS 1.2/1.3 support is inferred from successful version-pinned handshakes from the machine running WebGuard. Network filtering or local TLS-library limitations can affect results.
- OCSP/CRL and SCT indicators report certificate-embedded information; they do not constitute a complete live revocation or CT-log audit.
- Certificate chain trust uses the local machine's configured trust store.
- Renewal reminders are dashboard alerts only. Certificate renewal must be performed by the site's administrator or ACME tooling.

## Addendum - Monitoring Centre, second pass
- **Risk timeline:** per-domain chart of the risk score over every saved reading, with marks where the certificate changed or was renewed.
- **Certificate comparison:** newest certificate against the previous different one, with changed fields highlighted (issuer, dates, key, signature, TLS, cipher, fingerprint, grade, risk).
- **Renewal notices (dashboard only):** "renewal due" at 30 days or less; "renewal observed" for 7 days after a new certificate with a later expiry appears.
- **TLS 1.2 / 1.3 view:** compact status chips in the inventory and a detail card per protocol, with the negotiated cipher or the reason a handshake failed.
- **Expiry bars and grade chips** in the inventory; a small risk trend line per domain.
- **Critical certificate banner** at the top of the Overview tab (expired or 7 days or less).
- API: `GET /api/certificate-monitor/<id>/timeline`, `GET /api/certificate-monitor/<id>/compare`; `GET /api/certificate-monitor` now also returns `renewals`.
- Files: `website/cert_monitor.py`, `website/server.py`, `static/js/cert_monitor.js`, `static/css/cert_monitor.css` (new), `static/index.html`, `test_cert_monitor.py` (+3 tests).
- Still true: monitoring is read-only. WebGuard does not renew certificates and cannot send alerts while it is closed.

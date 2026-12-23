# WebGuard 3.25 - SSL panel fixed

## The bug: the "Assess certificate" button did nothing
The SSL/TLS panel's code had been pasted inside the `<script src="https://cdn.plot.ly/...">` tag in `index.html`. Browsers ignore
any code inside a script tag that has a `src`, so the button was never connected and clicking it did nothing (no error either).
- The code now lives in `static/js/cert.js`, loaded as its own script, and the Plotly tag is empty again.
- A new test (`test_index_scripts.py`) fails if any script tag ever has both a `src` and inline code, and checks that every local
  script the page loads exists.

## Findings now say how to fix them
- Each finding is its own card, worst first, with a **How to fix** line: renewal and auto-renewal, installing the full chain
  (nginx, Apache, IIS), hostname/SAN mismatch, weak keys and signatures, disabling TLS 1.0/1.1 (nginx, Apache, IIS), weak ciphers,
  enabling TLS 1.3, and notes for the low-severity items. Every finding WebGuard can raise has a fix text.
- WebGuard still only reads the certificate; it never changes your server. Run the assessment again to confirm a fix.
- The JSON from `/api/certificate` has a new `fix` field on each finding (older fields are unchanged).

## A second bug fixed in `cert_intel.py`
The expiry dates were read with `getattr(cert, "not_valid_before_utc", cert.not_valid_before...)`. Python evaluates that default
every time, so the deprecated property was always touched. That printed warnings now and would have crashed every certificate check
(including the monitors' certificate readings) as soon as a future `cryptography` release removes it. It now uses the new properties and
only falls back to the old ones when they are missing. A server that completes the handshake without sending a certificate now gives a
clear message instead of an internal error.

## Tests
`test_cert_intel.py` gains 3 tests (every finding has a fix; the deprecated properties are never touched, which fails on the old code;
an end-to-end handshake against a local self-signed server). `test_index_scripts.py` adds 3. Header shows `v3.25`.

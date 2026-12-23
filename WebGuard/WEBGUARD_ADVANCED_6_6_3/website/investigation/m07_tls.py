# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""7. SSL/TLS investigation. Wraps WebGuard's existing passive certificate analyser (cert_intel) and adds an HSTS check.

Active: performs a normal TLS handshake with the target, so it runs only when authorisation is confirmed.
"""
import requests

from .core import finding, module

SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}


@module("tls", 7, "SSL/TLS Investigation", "Certificate, chain, key, protocol and cipher analysis plus HSTS (reuses WebGuard's certificate analyser).",
        active=True, kinds=("domain",))
def run(target, ctx):
    if ctx.tls_analyze is None:
        return {"status": "skipped", "summary": "No certificate analyser configured."}
    errors, findings = [], []
    try:
        rep = ctx.tls_analyze(target.value, 443, 8.0)
    except OSError as exc:
        return {"status": "partial", "summary": "TLS handshake failed.", "data": {},
                "findings": [finding("medium", "HTTPS not reachable on port 443", "The TLS handshake did not complete; the site may be HTTP-only or filtered.")],
                "errors": [f"{type(exc).__name__}: {str(exc)[:140]}"], "sources": []}
    data = dict(rep) if isinstance(rep, dict) else rep.__dict__
    for f in data.get("findings", []):
        f = f if isinstance(f, dict) else f.__dict__
        findings.append(finding(SEV_MAP.get(f["severity"], "info"), f["title"], f["detail"]))
    try:
        r = ctx.http_get(f"https://{target.value}/")
        hsts = r["headers"].get("strict-transport-security")
        data["hsts"] = hsts
        if not hsts:
            findings.append(finding("low", "No HSTS header", "Strict-Transport-Security is not set, so browsers may be downgraded to HTTP."))
        elif "max-age=0" in hsts.replace(" ", "").lower():
            findings.append(finding("low", "HSTS disabled", "max-age=0 switches HSTS off."))
    except (requests.RequestException, ValueError) as exc:
        errors.append(f"HSTS check: {str(exc)[:120]}")
    return {"summary": f"Grade {data.get('grade', '?')} · {data.get('tls_version', '?')} · {data.get('days_remaining', '?')} day(s) left",
            "data": data, "findings": findings, "sources": [f"{target.value}:443 (passive handshake)"], "errors": errors}

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""5. Geolocation intelligence. Uses WebGuard's existing geolocation provider and cache (shared with the Live Attack Map)."""
from .core import finding, module


@module("geo", 5, "Geolocation Intelligence", "Approximate location, timezone and ASN of each IP using the shared geolocation cache.")
def run(target, ctx):
    if ctx.geo is None:
        return {"status": "skipped", "summary": "No geolocation provider is configured."}
    ips = ctx.target_ips(target)[:8]
    if not ips:
        return {"status": "partial", "summary": "No IP addresses to locate.", "data": {"locations": []}, "errors": ["The name did not resolve."]}
    rows, errors = [], []
    for ip in ips:
        g = ctx.geo(ip) or {}
        if g.get("available"):
            rows.append({k: g.get(k) for k in ("ip", "country", "country_code", "region", "city", "latitude", "longitude", "timezone", "asn", "isp")})
        else:
            errors.append(f"{ip}: {g.get('error') or 'no result'}")
    countries = sorted({r["country"] for r in rows if r.get("country")})
    findings = []
    shared = None
    asn_res = ctx.results.get("ip_asn")
    if asn_res:
        shared = any(r.get("shared_infrastructure") for r in asn_res["data"].get("ips", []))
    if shared:
        findings.append(finding("info", "Location may be a CDN or cloud edge", "These addresses belong to shared infrastructure, so the place shown is where the edge sits, not where the organisation or origin server is."))
    if len(countries) > 1:
        findings.append(finding("info", "Addresses are in several countries", ", ".join(countries)))
    return {"summary": ", ".join(f"{r.get('city') or '?'}, {r.get('country_code') or '?'}" for r in rows) or "No locations available",
            "data": {"locations": rows, "countries": countries, "caveat": "IP geolocation is approximate (city level at best) and identifies infrastructure, not people."},
            "findings": findings, "sources": ["ipwho.is (WebGuard shared geolocation cache)"], "errors": errors}

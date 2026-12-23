# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""2. DNS and DNSSEC intelligence via DNS-over-HTTPS (passive: only the public resolver sees the name)."""
from .core import DNSLookupFailed, finding, module

RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA")


def dnssec_state(ctx, name):
    """Return (state, detail). state: signed | unsigned | bogus | unknown.

    * signed   : validating resolver set AD on a DO query.
    * bogus    : validation fails (SERVFAIL) but succeeds with checking disabled -> broken chain of trust.
    * unsigned : no DS/DNSKEY published.
    """
    try:
        res = ctx.dns(name, "A", dnssec=True)
        if res["status"] == 2:
            cd = ctx.dns(name, "A", dnssec=True, cd=True)
            if cd["status"] == 0 and cd["answers"]:
                return "bogus", "The resolver returns SERVFAIL with validation on but answers with validation off: the DNSSEC chain is broken."
            return "unknown", "The resolver returned SERVFAIL."
        if res["ad"]:
            return "signed", "Answer authenticated by a validating resolver (AD flag set)."
        ds = [a for a in ctx.dns(name, "DS")["answers"] if a["type"] == 43]
        key = [a for a in ctx.dns(name, "DNSKEY")["answers"] if a["type"] == 48]
        if ds and not res["ad"]:
            return "unknown", "A DS record exists but the answer was not authenticated (name may be in an unsigned child zone)."
        if key and not ds:
            return "unsigned", "DNSKEY is published but no DS at the parent, so the chain of trust is not established."
        return "unsigned", "No DS or DNSKEY records found."
    except DNSLookupFailed as exc:
        return "unknown", f"DNSSEC could not be checked: {exc}"


@module("dns", 2, "DNS & DNSSEC Intelligence", "A, AAAA, NS, MX, TXT, CAA, SOA records and DNSSEC validation state.", kinds=("domain",))
def run(target, ctx):
    name, findings, errors = target.value, [], []
    records, sources = {}, ["cloudflare-dns.com (DNS-over-HTTPS)"]
    for t in RECORD_TYPES:
        try:
            records[t] = ctx.records(name, t)
        except DNSLookupFailed as exc:
            records[t] = None
            errors.append(f"{t} lookup failed: {exc}")
    state, detail = dnssec_state(ctx, name)
    data = {"name": name, "records": records, "dnssec": {"state": state, "detail": detail}}

    if records["A"] == [] and records["AAAA"] == []:
        try:
            cname = ctx.records(name, "CNAME")
        except DNSLookupFailed:
            cname = None
        if cname:
            data["cname"] = cname
        elif records["A"] is not None and records["AAAA"] is not None:
            findings.append(finding("medium", "Name does not resolve", f"{name} has no A, AAAA or CNAME record."))
    ns = records.get("NS") or []
    if records.get("NS") is not None:
        if not ns:
            findings.append(finding("info", "No NS records at this name", "Nameservers are normally published at the zone apex; this may be a subdomain."))
        elif len(ns) < 2:
            findings.append(finding("medium", "Single nameserver", "Only one NS record was returned; two or more are expected for resilience."))
    if records.get("CAA") is not None and not records["CAA"] and ns:
        findings.append(finding("low", "No CAA record", "Without CAA any certificate authority may issue certificates for this domain."))
    if records.get("MX") == [] and ns:
        data["accepts_mail"] = False
    if state == "bogus":
        findings.append(finding("high", "DNSSEC validation fails", detail))
    elif state == "unsigned":
        findings.append(finding("low", "Domain is not DNSSEC-signed", detail))
    spf = [t for t in (records.get("TXT") or []) if "v=spf1" in t.lower()]
    data["txt_summary"] = {"count": len(records.get("TXT") or []), "spf_present": bool(spf)}
    ok = sum(1 for v in records.values() if v is not None)
    return {"summary": f"{ok}/{len(RECORD_TYPES)} record types retrieved; DNSSEC {state}", "data": data,
            "findings": findings, "sources": sources, "errors": errors}

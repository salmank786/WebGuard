# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""8. Email security: SPF and DMARC (reusing WebGuard's email_auth analyser) plus DKIM selector probing, MTA-STS and TLS-RPT."""
import re

import email_auth
from .core import DNSLookupFailed, finding, module

SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp", "mandrill", "mailo", "zoho", "pm", "everlytickey1", "mxvault")


def _txt(ctx):
    def fetch(name):
        try:
            return _clean(ctx.records(name, "TXT"))
        except DNSLookupFailed as exc:
            raise email_auth.LookupError_(str(exc))
    return fetch


def _clean(rows):
    return [email_auth.join_txt(r) for r in rows]


def probe_dkim(domain, ctx):
    found = []
    for sel in SELECTORS:
        try:
            recs = _clean(ctx.records(f"{sel}._domainkey.{domain}", "TXT"))
        except DNSLookupFailed:
            continue
        for r in recs:
            if re.search(r"v=DKIM1|k=rsa|p=", r, re.I):
                found.append({"selector": sel, "record": r[:200], "revoked": bool(re.search(r"\bp=\s*(;|$)", r))})
    return found


@module("email", 8, "Email Security (SPF, DKIM, DMARC)", "SPF and DMARC policy analysis, common DKIM selectors, MTA-STS and TLS-RPT.", kinds=("domain",))
def run(target, ctx):
    findings, errors = [], []
    res = email_auth.check_domain(target.value, fetch_txt=_txt(ctx))
    errors += res["errors"]
    for key, label in (("spf", "SPF"), ("dmarc", "DMARC")):
        if res[key]:
            for f in res[key]["findings"]:
                findings.append(finding(f["severity"], f"{label}: {f['text'].split('.')[0][:90]}", f["text"], record=res[key]["record"][:200]))
        elif res[f"{key}_status"] == "missing":
            findings.append(finding("high" if key == "dmarc" else "medium", f"No {label} record", f"No {label} record was found for {target.value} or its parent domains; anyone can spoof this domain more easily."))
    base = res.get("spf_at") or res.get("dmarc_at") or target.value
    dkim = probe_dkim(base, ctx)
    mta, tlsrpt = [], []
    try:
        mta = [r for r in _clean(ctx.records(f"_mta-sts.{base}", "TXT")) if "v=STSv1" in r]
        tlsrpt = [r for r in _clean(ctx.records(f"_smtp._tls.{base}", "TXT")) if "v=TLSRPTv1" in r]
    except DNSLookupFailed as exc:
        errors.append(f"MTA-STS/TLS-RPT lookup failed: {exc}")
    try:
        mx = ctx.records(base, "MX")
    except DNSLookupFailed:
        mx = None
    if mx and not dkim:
        findings.append(finding("info", "No DKIM key found among common selectors", f"{len(SELECTORS)} common selector names were probed. DKIM selectors are arbitrary, so this does not prove DKIM is absent."))
    for d in dkim:
        if d["revoked"]:
            findings.append(finding("low", f"DKIM selector '{d['selector']}' is revoked", "The key has an empty p= value; mail signed with it will fail."))
    if mx and not mta:
        findings.append(finding("info", "No MTA-STS policy", "MTA-STS lets receivers require TLS when delivering mail to this domain."))
    if mx == []:
        findings.append(finding("info", "Domain publishes no MX", "It does not appear to receive mail. If it sends none either, SPF '-all' and DMARC 'p=reject' are the safest settings."))
    data = {"checked_domain": base, "verdict": res["verdict"], "spf": res["spf"], "spf_at": res["spf_at"], "dmarc": res["dmarc"], "dmarc_at": res["dmarc_at"],
            "dkim": dkim, "mta_sts": bool(mta), "tls_rpt": bool(tlsrpt), "mx": mx, "selectors_probed": len(SELECTORS)}
    return {"summary": f"Verdict: {res['verdict']} · SPF {res['spf_status']} · DMARC {res['dmarc_status']} · {len(dkim)} DKIM key(s) found",
            "data": data, "findings": findings, "sources": ["cloudflare-dns.com (DNS-over-HTTPS)"], "errors": errors}

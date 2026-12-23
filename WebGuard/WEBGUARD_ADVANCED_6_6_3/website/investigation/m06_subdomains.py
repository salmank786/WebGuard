# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""6. Subdomain discovery: passive only. Certificate Transparency (crt.sh) plus names found in the target's own DNS.

No brute-forcing and no zone-transfer attempts. Discovered names are resolved through the DoH resolver (capped) and
CNAMEs that point at takeover-prone services but no longer resolve are flagged for manual verification.
"""
import json
import re
from concurrent.futures import ThreadPoolExecutor

import requests

from .core import DNSLookupFailed, finding, module

CRT_URL = "https://crt.sh/?q=%25.{d}&output=json"
MAX_NAMES, RESOLVE_CAP = 2000, 40
INTERESTING = re.compile(r"(^|[.-])(dev|test|staging|stage|uat|qa|admin|vpn|jenkins|gitlab|git|jira|internal|intranet|sso|beta|old|backup|db|sql|phpmyadmin|grafana|kibana|vault)([.-]|\d|$)")
TAKEOVER_SUFFIXES = (".github.io", ".herokuapp.com", ".herokudns.com", ".s3.amazonaws.com", ".s3-website", ".azurewebsites.net", ".cloudapp.net",
                     ".trafficmanager.net", ".blob.core.windows.net", ".elasticbeanstalk.com", ".cloudfront.net", ".fastly.net",
                     ".surge.sh", ".netlify.app", ".pages.dev", ".zendesk.com", ".ghost.io", ".readthedocs.io", ".bitbucket.io", ".statuspage.io")


def extract_names(rows, domain):
    """crt.sh JSON rows -> sorted unique names under `domain` (wildcards reduced to their base, junk dropped)."""
    out, dom = set(), domain.lower()
    for row in rows:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if (n == dom or n.endswith("." + dom)) and re.fullmatch(r"[a-z0-9.-]+", n) and ".." not in n:
                out.add(n)
    return sorted(out)


def classify(name, ctx):
    row = {"name": name, "state": "unknown", "ips": [], "cname": None}
    try:
        cn = [a["data"].rstrip(".").lower() for a in ctx.dns(name, "A")["answers"] if a["type"] == 5]
        res_a = ctx.dns(name, "A")
        ips = sorted({a["data"] for a in res_a["answers"] if a["type"] == 1})
        row["ips"], row["cname"] = ips, (cn[0] if cn else None)
        row["state"] = "resolves" if ips else ("nxdomain" if res_a["status"] == 3 else "no_address")
        if row["cname"] and not ips and res_a["status"] in (0, 3) and row["cname"].endswith(TAKEOVER_SUFFIXES):
            row["takeover_candidate"] = True
    except DNSLookupFailed:
        row["state"] = "lookup_failed"
    return row


@module("subdomains", 6, "Subdomain Discovery", "Passive discovery from Certificate Transparency logs, with resolution state and dangling-CNAME checks.", kinds=("domain",))
def run(target, ctx):
    domain, errors, findings = target.value, [], []
    names = set()
    try:
        r = ctx.http_get(CRT_URL.format(d=domain), timeout=25, max_bytes=8_000_000)
        if r["status"] == 200:
            names.update(extract_names(json.loads(r["text"] or "[]"), domain))
        else:
            errors.append(f"crt.sh returned HTTP {r['status']}")
    except (requests.RequestException, ValueError) as exc:
        errors.append(f"crt.sh unavailable: {str(exc)[:140]}")
    for t in ("MX", "NS"):
        try:
            for rec in ctx.records(domain, t):
                host = rec.split()[-1].rstrip(".").lower()
                if host.endswith("." + domain):
                    names.add(host)
        except DNSLookupFailed:
            pass
    names.discard(domain)
    names = sorted(names)[:MAX_NAMES]
    # resolve the most interesting names first within the cap
    ordered = sorted(names, key=lambda n: (not INTERESTING.search(n), n))[:RESOLVE_CAP]
    with ThreadPoolExecutor(max_workers=6) as pool:
        resolved = list(pool.map(lambda n: classify(n, ctx), ordered))
    live = [r for r in resolved if r["state"] == "resolves"]
    dangling = [r for r in resolved if r.get("takeover_candidate")]
    interesting = [n for n in names if INTERESTING.search(n)]
    if dangling:
        findings.append(finding("high", "Possible subdomain takeover candidate(s)",
                                "A CNAME points to a service commonly used for takeovers and the target does not resolve. Verify manually whether the external resource is still claimed.",
                                names=[f"{r['name']} -> {r['cname']}" for r in dangling[:10]]))
    if interesting:
        findings.append(finding("low", "Non-production or administrative names are publicly visible",
                                "Certificate logs reveal names such as dev/staging/admin/VPN hosts. Confirm they are intended to be internet-facing and patched.", names=interesting[:15]))
    if len(names) >= MAX_NAMES:
        errors.append(f"Name list truncated at {MAX_NAMES}.")
    if len(names) > RESOLVE_CAP:
        errors.append(f"Only {RESOLVE_CAP} of {len(names)} names were resolved (most interesting first).")
    return {"summary": f"{len(names)} name(s) discovered · {len(live)} of {len(resolved)} checked resolve",
            "data": {"count": len(names), "names": names[:500], "resolved": resolved, "method": "passive (CT logs + target DNS)"},
            "findings": findings, "sources": ["crt.sh"], "errors": errors}

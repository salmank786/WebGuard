# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""4. IP & ASN investigation: origin ASN (Team Cymru DNS service over DoH), RDAP network record, reverse DNS.

IPs come from the target itself or from its A/AAAA records. CDN/cloud ASNs are labelled because the address then
identifies a shared edge, not the origin server or its owner.
"""
import ipaddress
import json

import requests

from .core import DNSLookupFailed, finding, module

CDN_ASNS = {13335: "Cloudflare", 20940: "Akamai", 16625: "Akamai", 54113: "Fastly", 16509: "Amazon AWS", 14618: "Amazon AWS",
            15169: "Google", 396982: "Google Cloud", 8075: "Microsoft", 32934: "Meta", 14061: "DigitalOcean", 24940: "Hetzner",
            63949: "Akamai/Linode", 16276: "OVH", 46606: "Unified Layer/Endurance"}
MAX_IPS = 8


def cymru_name(ip):
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    return ".".join(reversed(a.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"


def ptr_name(ip):
    return ipaddress.ip_address(ip).reverse_pointer


def parse_cymru(txt):
    """'13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11' -> dict (multi-origin prefixes list several ASNs)."""
    parts = [p.strip() for p in txt.strip('"').split("|")]
    if len(parts) < 3 or not parts[0].split()[0].isdigit():
        return None
    return {"asns": [int(x) for x in parts[0].split() if x.isdigit()], "prefix": parts[1], "country": parts[2],
            "registry": parts[3] if len(parts) > 3 else None, "allocated": parts[4] if len(parts) > 4 else None}


def parse_cymru_as(txt):
    parts = [p.strip() for p in txt.strip('"').split("|")]
    return parts[-1] if len(parts) >= 5 else None


def parse_rdap_ip(doc):
    return {"name": doc.get("name"), "handle": doc.get("handle"), "range": f"{doc.get('startAddress')} - {doc.get('endAddress')}",
            "country": doc.get("country"), "type": doc.get("type"), "cidr": [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in doc.get("cidr0_cidrs", [])]}


def investigate_ip(ip, ctx, errors):
    row = {"ip": ip}
    try:
        recs = ctx.records(cymru_name(ip), "TXT")
        o = parse_cymru(recs[0]) if recs else None
        if o:
            row.update(o)
            row["as_names"] = {}
            for n in o["asns"][:3]:
                try:
                    t = ctx.records(f"AS{n}.asn.cymru.com", "TXT")
                    row["as_names"][n] = parse_cymru_as(t[0]) if t else None
                except DNSLookupFailed:
                    pass
            hit = [CDN_ASNS[n] for n in o["asns"] if n in CDN_ASNS]
            row["shared_infrastructure"] = hit[0] if hit else None
    except DNSLookupFailed as exc:
        errors.append(f"ASN lookup for {ip} failed: {exc}")
    try:
        ptr = ctx.records(ptr_name(ip), "PTR")
        row["ptr"] = [p.rstrip(".") for p in ptr]
    except DNSLookupFailed:
        row["ptr"] = None
    try:
        r = ctx.http_get(f"https://rdap.org/ip/{ip}", max_bytes=800_000)
        if r["status"] == 200:
            row["network"] = parse_rdap_ip(json.loads(r["text"]))
    except (requests.RequestException, ValueError) as exc:
        errors.append(f"RDAP for {ip} failed: {str(exc)[:120]}")
    return row


@module("ip_asn", 4, "IP & ASN Investigation", "Origin ASN and prefix, network owner (RDAP), reverse DNS and shared-infrastructure labelling.")
def run(target, ctx):
    ips = ctx.target_ips(target)[:MAX_IPS]
    errors, findings = [], []
    if not ips:
        return {"status": "partial", "summary": "No IP addresses to investigate.", "data": {"ips": []}, "findings": [],
                "sources": [], "errors": ["The name did not resolve to an IP address."]}
    rows = [investigate_ip(ip, ctx, errors) for ip in ips]
    asns = {n for r in rows for n in r.get("asns", [])}
    shared = sorted({r["shared_infrastructure"] for r in rows if r.get("shared_infrastructure")})
    if shared:
        findings.append(finding("info", "Hosted behind shared infrastructure", f"{', '.join(shared)}. The IP identifies an edge/provider network, not necessarily the origin server."))
    if len(asns) > 1:
        findings.append(finding("info", "Addresses span multiple networks", f"{len(asns)} origin ASNs: " + ", ".join(f"AS{n}" for n in sorted(asns))))
    if target.kind == "ip" and rows and not rows[0].get("asns") and not errors:
        findings.append(finding("low", "No announced route found", "The address is not covered by a BGP origin the data source knows of."))
    return {"summary": f"{len(rows)} IP(s) · {len(asns)} ASN(s)", "data": {"ips": rows}, "findings": findings,
            "sources": ["asn.cymru.com (via DoH)", "rdap.org"], "errors": errors}

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""3. WHOIS & domain intelligence over RDAP (the structured successor to port-43 WHOIS; HTTPS, passive).

rdap.org redirects to the authoritative registry. The registrable domain is found by trying the host and its
parents (shortest meaningful first is wrong for co.uk-style suffixes, so we walk from the longest name upward).
Registrant data is frequently redacted; that is reported as such, never inferred.
"""
import json
from datetime import datetime, timezone

import requests

import email_auth
from .core import finding, module

RDAP = "https://rdap.org/domain/"
RISKY_STATUS = ("clienthold", "serverhold", "pendingdelete", "redemptionperiod", "inactive")


def _dt(text):
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _vcard_value(entity, key):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == key:
            return item[3]
    return None


def parse_rdap(doc):
    events = {e.get("eventAction"): e.get("eventDate") for e in doc.get("events", [])}
    registrar, abuse, other_entities = None, None, []
    for ent in doc.get("entities", []):
        roles = ent.get("roles", [])
        if "registrar" in roles:
            registrar = _vcard_value(ent, "fn")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    abuse = _vcard_value(sub, "email")
        else:
            other_entities.append({"roles": roles, "name": _vcard_value(ent, "fn"), "redacted": not _vcard_value(ent, "fn") or "redact" in str(_vcard_value(ent, "fn")).lower()})
    return {
        "domain": str(doc.get("ldhName", "")).lower(), "handle": doc.get("handle"),
        "status": [str(s) for s in doc.get("status", [])],
        "registered": events.get("registration"), "expires": events.get("expiration"),
        "last_changed": events.get("last changed"), "registry_updated": events.get("last update of RDAP database"),
        "nameservers": sorted(str(n.get("ldhName", "")).lower() for n in doc.get("nameservers", [])),
        "dnssec_signed": (doc.get("secureDNS") or {}).get("delegationSigned"),
        "registrar": registrar, "abuse_contact": abuse, "contacts": other_entities[:6],
    }


def evaluate(info, now):
    out = []
    exp, reg = _dt(info.get("expires")), _dt(info.get("registered"))
    if exp:
        days = (exp - now).days
        info["days_to_expiry"] = days
        if days < 0:
            out.append(finding("high", "Domain registration has expired", f"Expired {-days} day(s) ago; it may be released or hijacked."))
        elif days <= 30:
            out.append(finding("high", "Domain expires within 30 days", f"{days} day(s) remaining."))
        elif days <= 90:
            out.append(finding("medium", "Domain expires within 90 days", f"{days} day(s) remaining."))
    if reg:
        age = (now - reg).days
        info["age_days"] = age
        if age < 30:
            out.append(finding("medium", "Recently registered domain", f"Registered {age} day(s) ago. New domains are over-represented in phishing and abuse."))
    low = [s.lower().replace(" ", "") for s in info["status"]]
    bad = [s for s in info["status"] if s.lower().replace(" ", "") in RISKY_STATUS]
    if bad:
        out.append(finding("high", "Registry status indicates a problem", ", ".join(bad)))
    if info["status"] and not any("transferprohibited" in s for s in low):
        out.append(finding("low", "No transfer lock", "No clientTransferProhibited/serverTransferProhibited status is set; a registrar lock reduces hijack risk."))
    if info.get("dnssec_signed") is False:
        out.append(finding("info", "Registry shows no DNSSEC delegation", "delegationSigned is false."))
    if info["contacts"] and all(c["redacted"] for c in info["contacts"]):
        info["privacy"] = "Registrant details are redacted (typical under GDPR/privacy services)."
    return out


@module("whois", 3, "WHOIS & Domain Intelligence", "Registrar, registration dates, status, nameservers and DNSSEC delegation via RDAP.", kinds=("domain",))
def run(target, ctx):
    errors, tried = [], []
    for name in email_auth.candidate_domains(target.value)[:3]:
        tried.append(name)
        try:
            r = ctx.http_get(RDAP + name, max_bytes=800_000)
        except (requests.RequestException, ValueError) as exc:
            errors.append(f"RDAP lookup for {name} failed: {str(exc)[:140]}")
            break
        if r["status"] == 200:
            try:
                info = parse_rdap(json.loads(r["text"]))
            except (ValueError, AttributeError, TypeError) as exc:
                errors.append(f"RDAP response for {name} could not be parsed: {exc}")
                break
            info["queried"] = name
            findings = evaluate(info, datetime.fromtimestamp(ctx.now(), timezone.utc))
            return {"summary": f"{info['domain']} · registrar {info['registrar'] or 'not disclosed'} · expires {(info['expires'] or 'unknown')[:10]}",
                    "data": info, "findings": findings, "sources": [RDAP + name], "errors": errors}
        if r["status"] != 404:
            errors.append(f"RDAP returned HTTP {r['status']} for {name}")
            break
    status = "partial" if errors else "ok"
    return {"status": status, "summary": "No RDAP record found" if not errors else "RDAP unavailable",
            "data": {"tried": tried},
            "findings": [] if errors else [finding("info", "No RDAP record", "The TLD may not publish RDAP, or the domain is unregistered.")],
            "sources": [RDAP], "errors": errors}

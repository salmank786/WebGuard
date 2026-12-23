# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""9. Threat intelligence: correlates the target's IPs with the Feodo Tracker feed and READS the Live Attack Monitor's observations.

Integration boundary: this module only consumes read-only views supplied by ``shared.build_bridges``. It never starts
the log watcher, never writes attack events and never contacts the IPs it reports on.
"""
import ipaddress
from collections import Counter

from .core import finding, module

WINDOW = 86400


def match_feed(ips, indicators):
    index = {}
    for it in indicators or []:
        try:
            index.setdefault(str(ipaddress.ip_address(str(it.get("ip")).strip())), []).append(it)
        except ValueError:
            continue
    return {ip: index[ip] for ip in ips if ip in index}


def observed_against_monitor(ips, events, now):
    """Summarise recent (non-replay) Live Attack Monitor events whose source IP is one of `ips`."""
    out = {}
    for ip in ips:
        rows = [e for e in events if e.get("ip") == ip and not e.get("replay") and now - float(e.get("ts", 0)) <= WINDOW]
        if rows:
            types = Counter(t for e in rows for t in e.get("types", []))
            out[ip] = {"events": len(rows), "sites": sorted({str(e.get("site")) for e in rows})[:10],
                       "types": [{"type": t, "count": c} for t, c in types.most_common(6)],
                       "severity": max((e.get("severity", "low") for e in rows), key=lambda s: {"low": 1, "medium": 2, "high": 3}.get(s, 0)),
                       "last_seen": max(float(e["ts"]) for e in rows)}
    return out


@module("threat", 9, "Threat Intelligence",
        "Feodo Tracker correlation, sightings in the Live Attack Monitor (read-only) and the state of any matching monitored site.")
def run(target, ctx):
    ips = ctx.target_ips(target)
    findings, errors, data, sources = [], [], {"ips": ips}, []
    now = ctx.now()
    feed = ctx.feodo() if ctx.feodo else None
    if feed is None:
        errors.append("Threat feed unavailable; no feed correlation was performed.")
        data["feed"] = {"checked": False}
    else:
        hits = match_feed(ips, feed)
        data["feed"] = {"checked": True, "indicators": len(feed), "matches": {ip: [{"source": h.get("source"), "category": h.get("category"), "last_seen": h.get("last_seen")} for h in v] for ip, v in hits.items()}}
        sources.append("Feodo Tracker (abuse.ch)")
        for ip, v in hits.items():
            findings.append(finding("high", f"{ip} is listed in a threat feed", "Exact IP match with a known botnet C2 indicator. Shared hosting/CDN addresses can produce false positives; verify before acting.",
                                    ip=ip, categories=sorted({str(h.get("category")) for h in v})))
    view = ctx.attack_sources() if ctx.attack_sources else None
    if view is None:
        data["live_monitor"] = {"available": False}
    else:
        seen = observed_against_monitor(ips, view["events"], now) if ips else {}
        data["live_monitor"] = {"available": True, "watcher_enabled": view["enabled"], "window_hours": 24, "sightings": seen}
        for ip, s in seen.items():
            findings.append(finding("high" if s["severity"] == "high" else "medium", f"{ip} was seen attacking your monitored sites",
                                    f"{s['events']} event(s) in the last 24h against {', '.join(s['sites'])}. Source: your own access logs via the Live Attack Monitor.", ip=ip))
    if target.kind == "domain" and ctx.monitor_site:
        m = ctx.monitor_site(target.value)
        data["monitored_site"] = m
        if m:
            sev = "medium" if m["active_incidents"] else "info"
            findings.append(finding(sev, "This domain is one of your monitored sites",
                                    f"State {m['state']}, {m['active_incidents']} open incident(s), uptime 24h {m['uptime_24h']}%."))
            if m["dns"] and set(m["dns"]) != set(ctx.target_ips(target)):
                findings.append(finding("medium", "Live DNS differs from the monitor's last observation",
                                        "The addresses resolved now are not the ones the monitor last saw. Could be CDN rotation or a DNS change; compare with the monitor timeline.",
                                        monitor=m["dns"], now=ctx.target_ips(target)))
    return {"summary": f"{len(findings)} lead(s) · feed {'checked' if feed is not None else 'unavailable'} · live monitor {'read' if view is not None else 'unavailable'}",
            "data": data, "findings": findings, "sources": sources, "errors": errors}

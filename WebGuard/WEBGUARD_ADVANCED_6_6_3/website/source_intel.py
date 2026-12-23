# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Correlate observed public source IPs with defensive threat-feed indicators.

Exact IP matches are investigation leads only. This module never blocks, scans,
or contacts observed source IPs. Feed records are supplied by WebGuard's existing
threat_intelligence collector.
"""
from collections import Counter, defaultdict
import ipaddress

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def _public_ip(value):
    try:
        parsed = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(parsed) if parsed.is_global else None


def correlate_attack_sources(events, indicators, now=None, window_seconds=86400, geo_lookup=None):
    """Return recent observed source summaries and exact public-feed matches.

    Replay events, invalid/private IPs and events outside the selected time window
    are excluded. ``geo_lookup`` must be a local/cache-only callable; it is never
    invoked with an invalid or private address.
    """
    index = defaultdict(list)
    for item in indicators or []:
        ip = _public_ip(item.get("ip"))
        if not ip:
            continue
        index[ip].append({
            "source": str(item.get("source") or "Unknown feed")[:100],
            "category": str(item.get("category") or "Unknown")[:100],
            "country_code": str(item.get("cc") or "")[:2],
            "last_seen": item.get("last_seen"),
            "as_name": str(item.get("as_name") or "")[:160] or None,
        })

    observed = defaultdict(list)
    for event in events or []:
        if event.get("replay"):
            continue
        try:
            ts = float(event.get("ts"))
        except (TypeError, ValueError):
            continue
        if now is not None and (ts > now or now - ts > window_seconds):
            continue
        ip = _public_ip(event.get("ip"))
        if not ip:
            continue
        observed[ip].append(event)

    sources, matches = [], []
    for ip, rows in observed.items():
        categories = Counter(t for row in rows for t in (row.get("types") or []))
        sites = sorted({str(row.get("site") or "Unknown")[:120] for row in rows})[:10]
        latest = max(rows, key=lambda row: float(row.get("ts") or 0))
        highest = max((str(row.get("severity") or "low").lower() for row in rows),
                      key=lambda value: SEVERITY_RANK.get(value, 0))
        geo = geo_lookup(ip) if geo_lookup else None
        source = {
            "ip": ip, "event_count": len(rows), "categories": [
                {"type": name, "count": count} for name, count in categories.most_common(8)
            ],
            "sites": sites, "severity": highest.title(),
            "last_seen": latest.get("ts"),
            "country": (geo or {}).get("country") if isinstance(geo, dict) else None,
            "city": (geo or {}).get("city") if isinstance(geo, dict) else None,
        }
        sources.append(source)
        if ip in index:
            matches.append({
                **source,
                "indicators": index[ip],
                "match_count": len(index[ip]),
                "interpretation": (
                    "Exact public IP match between an observed access-log source and a threat-feed indicator. "
                    "Investigate independently; this is not proof of compromise or attribution."
                ),
            })

    sources.sort(key=lambda row: (-row["event_count"], row["ip"]))
    matches.sort(key=lambda row: (-SEVERITY_RANK.get(row["severity"].lower(), 0), -row["event_count"], row["ip"]))
    return {
        "observed_sources": sources[:50],
        "matches": matches[:50],
        "observed_source_count": len(sources),
        "match_count": len(matches),
        "events_considered": sum(len(rows) for rows in observed.values()),
        "window_seconds": int(window_seconds),
        "disclaimer": (
            "Exact feed matches are investigation leads, not proof of compromise. "
            "IP ownership, VPNs, proxies, CDNs and shared hosting can complicate attribution. "
            "No source IP is contacted or blocked by this analysis."
        ),
    }

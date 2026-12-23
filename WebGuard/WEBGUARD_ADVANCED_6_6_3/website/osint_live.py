# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Live OSINT stream: the newest indicators from open abuse.ch feeds, newest first, with where each came from and how fresh it is.

Sources: Feodo Tracker (botnet C2 IPs) and URLhaus (malware URLs) from the feeds WebGuard already collects, plus ThreatFox (recent IOCs) when the free
abuse.ch Auth-Key is present (the same key as URLhaus, in urlhaus_key.txt). These feeds are regenerated about every five minutes, so this is
NEAR real time, not instant, and no open feed shows every threat on the internet. WebGuard never polls a feed faster than every five minutes
and never contacts a listed address. Pure functions take their data as arguments so they can be tested without a network.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

import ti_engine

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
UA = "CyberDog-WebGuard/6.1 defensive-threat-intelligence"
MIN_CONFIDENCE = 50          # ThreatFox IOCs below this are shown on the stream but are not treated as a "listing" for labels
MAX_ITEMS = 150
IP_PORT = re.compile(r"^(\[?[0-9a-fA-F:.]+\]?):(\d{1,5})$")


def parse_time(value) -> float | None:
    """'2026-12-20 00:20:50', '... UTC' or ISO text -> epoch seconds (UTC), else None."""
    s = str(value or "").replace("UTC", "").strip().replace("T", " ").rstrip("Z").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:19] if fmt.endswith("%S") else s, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def threatfox_items(data: dict) -> list[dict]:
    """Normalise a ThreatFox get_iocs response. Unknown or malformed rows are skipped."""
    out = []
    rows = (data or {}).get("data")
    if not isinstance(rows, list):
        return out
    for r in rows:
        if not isinstance(r, dict):
            continue
        ioc, kind = str(r.get("ioc") or "").strip(), str(r.get("ioc_type") or "")
        if kind == "ip:port":
            m = IP_PORT.match(ioc)
            ip = ti_engine.public_ip((m.group(1).strip("[]") if m else ioc))
            if not ip:
                continue
            ind, typ = ip, ("IPv6" if ":" in ip else "IPv4")
        elif kind == "domain":
            ind = ti_engine.clean_domain(ioc)
            typ = "Domain"
            if not ind:
                continue
        elif kind == "url":
            if not ioc.startswith(("http://", "https://")):
                continue
            ind, typ = ioc[:300], "URL"
        else:
            continue
        try:
            conf = int(r.get("confidence_level") or 0)
        except (TypeError, ValueError):
            conf = 0
        out.append({"indicator": ind, "type": typ, "source": "ThreatFox", "category": str(r.get("malware_printable") or r.get("threat_type") or "Malicious indicator")[:80],
                    "confidence": max(0, min(100, conf)), "first_seen": r.get("first_seen_utc") or r.get("first_seen"), "last_seen": r.get("last_seen_utc") or r.get("last_seen")})
    return out


def fetch_threatfox(key: str, days: int = 1) -> dict:
    r = requests.post(THREATFOX_URL, json={"query": "get_iocs", "days": int(days)}, headers={"Auth-Key": key, "User-Agent": UA}, timeout=20, allow_redirects=False)
    if r.status_code in (401, 403):
        raise PermissionError("key rejected")
    r.raise_for_status()
    return r.json()


def feed_items(payload: dict | None) -> list[dict]:
    """Feodo and URLhaus records from the fusion payload, as stream items (CISA KEV is a vulnerability list, so it is not part of this stream)."""
    out = []
    for r in (payload or {}).get("records", []):
        src, typ = r.get("source"), r.get("type")
        if src == "Feodo Tracker" and typ in ("IPv4", "IPv6"):
            out.append({"indicator": r["indicator"], "type": typ, "source": src, "category": str(r.get("category") or "Botnet C2"), "confidence": None,
                        "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen")})
        elif src == "URLhaus" and typ == "URL":
            try:
                host = urlsplit(str(r["indicator"])).hostname or ""
            except ValueError:
                host = ""
            out.append({"indicator": str(r["indicator"])[:300], "type": "URL", "source": src, "category": str(r.get("category") or "Malicious URL"),
                        "confidence": None, "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"), "host": host})
    return out


def stream(items: list[dict], geo_of, now: float | None = None, limit: int = MAX_ITEMS) -> list[dict]:
    """Newest first, de-duplicated. geo_of(ip) returns the GeoResolver result ({available, lat, lon, country}) or None (still locating / unknown)."""
    now = time.time() if now is None else now
    seen, rows = set(), []
    for it in items:
        key = (it["source"], it["indicator"])
        if key in seen:
            continue
        seen.add(key)
        ts = parse_time(it.get("first_seen"))
        rows.append({**it, "first_ts": ts})
    rows.sort(key=lambda r: r["first_ts"] or 0, reverse=True)
    out = []
    for r in rows[:limit]:
        row = {"indicator": r["indicator"], "type": r["type"], "source": r["source"], "category": r["category"], "confidence": r.get("confidence"),
               "first_seen": r.get("first_seen"), "age_seconds": int(now - r["first_ts"]) if r["first_ts"] else None,
               "listed": r.get("confidence") is None or r["confidence"] >= MIN_CONFIDENCE,
               "lat": None, "lon": None, "country": None, "locating": False}
        if r["type"] in ("IPv4", "IPv6"):
            g = geo_of(r["indicator"])
            if g and g.get("available"):
                row.update(lat=g.get("lat"), lon=g.get("lon"), country=g.get("country"))
            elif g is None:
                row["locating"] = True
        out.append(row)
    return out


def source_status(name: str, state: str, count: int, collected_utc: str | None, note: str) -> dict:
    return {"name": name, "state": state, "records": count, "collected_utc": collected_utc, "note": note}


def extra_feed_records(items: list[dict]) -> list[dict]:
    """ThreatFox items that count as a listing (confidence at or above MIN_CONFIDENCE), in the shape ti_engine.feed_index expects."""
    out = []
    for it in items:
        if it["source"] != "ThreatFox" or (it.get("confidence") or 0) < MIN_CONFIDENCE:
            continue
        if it["type"] in ("IPv4", "IPv6", "URL"):
            out.append({"type": it["type"], "indicator": it["indicator"], "source": "ThreatFox", "category": it["category"]})
        elif it["type"] == "Domain":
            out.append({"type": "URL", "indicator": "http://" + it["indicator"] + "/", "source": "ThreatFox", "category": it["category"]})
    return out

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Read-only bridges from the Investigation Engine to WebGuard's existing intelligence.

This is the ONLY place the engine touches other WebGuard subsystems, and every bridge is one-way:

* geolocation  -> ``monitor.geolocate_public_ip`` (shares its 24h cache; globally routable IPs only)
* attack feed  -> ``AttackMonitor.recent_events()`` (a copy; the engine never writes events, config or tailers)
* monitor view -> ``Monitor.overview()`` (read-only)
* threat feed  -> ``threat_intel.collect`` through a 5-minute cache (same feed, same politeness as the dashboard)

Nothing here starts a watcher, a scan or a second event store. A bridge that fails returns "unavailable",
never an exception, so the Live Attack Monitoring path can not be affected by an investigation.
"""
import threading
import time
import types


def build_bridges(attack=None, monitor=None, geolocate=None, collect_feed=None, site_key=None, ttl=300, clock=time.time):
    cache, lock = {"until": 0, "rows": None, "note": ""}, threading.Lock()

    def feodo():
        if collect_feed is None:
            return None
        with lock:
            if cache["rows"] is not None and clock() < cache["until"]:
                return cache["rows"]
        try:
            rows, notes = collect_feed(types.SimpleNamespace(no_blocklist_de=True, geolocate=0))
        except Exception:
            return None
        if not rows:
            return None                     # do not cache an empty/failed download
        with lock:
            cache.update(rows=rows, until=clock() + ttl)
        return rows

    def attack_sources():
        if attack is None:
            return None
        try:
            return {"enabled": bool(attack.enabled), "events": attack.recent_events()}
        except Exception:
            return None

    def monitor_site(host):
        if monitor is None or site_key is None:
            return None
        try:
            for t in monitor.overview().get("targets", []):
                if site_key(t["url"]) == host:
                    return {"url": t["url"], "state": t.get("state"), "dns": t.get("dns") or [],
                            "tls_days": t.get("tls_days"), "active_incidents": t.get("active_incidents", 0),
                            "uptime_24h": t.get("uptime_24h"), "missing_headers": t.get("missing_headers") or []}
        except Exception:
            return None
        return None

    return {"geo": geolocate, "feodo": feodo, "attack_sources": attack_sources, "monitor_site": monitor_site}

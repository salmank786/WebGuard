# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard 3.13 - Live threat flow: turns public threat-feed indicators into data for an animated world map.

Read-only and offline-safe: it only reshapes records that threat_intel.collect() already fetched. It makes NO network request,
inspects no traffic from monitored sites, and needs no API key. The browser draws the map (static/js/threat_flow.js).

Honest limits (also shown in the dashboard): a feed indicator is placed at its geolocated point when it has one, otherwise at the
approximate centre of its hosting country; the arcs run from that point to a regional hub purely as an illustration of
"known-bad infrastructure in the world". They are not observed attacks on your websites.
"""
import hashlib
import math
import time

import threat_intel

PER_REGION = 10          # at most this many indicators per regional hub, so one region cannot fill the map
MAX_THREATS = 60

HUBS = [
    {"name": "United States", "cc": "US", "lat": 41.88, "lon": -87.63},
    {"name": "Germany", "cc": "DE", "lat": 50.11, "lon": 8.68},
    {"name": "Hong Kong", "cc": "HK", "lat": 22.32, "lon": 114.17},
    {"name": "Brazil", "cc": "BR", "lat": -23.55, "lon": -46.63},
    {"name": "Nigeria", "cc": "NG", "lat": 6.52, "lon": 3.38},
    {"name": "Australia", "cc": "AU", "lat": -33.87, "lon": 151.21},
]

# Approximate country centres (lat, lon), generated from Natural Earth 110m boundaries (public domain).
COUNTRY_CENTRES = {
    "AD": (42.5, 1.5), "AE": (24.3, 55.0), "AF": (33.8, 65.3), "AL": (41.2, 20.0), "AM": (40.0, 45.1), "AO": (-11.9, 18.8),
    "AR": (-37.2, -64.1), "AT": (47.9, 15.0), "AU": (-25, 134), "AZ": (40.0, 47.6), "BA": (43.9, 18.1), "BD": (23.6, 89.9),
    "BE": (50.6, 4.7), "BF": (12.2, -1.3), "BG": (42.7, 25.1), "BH": (26, 50.5), "BI": (-3.5, 30.0), "BJ": (9.2, 2.3),
    "BM": (32.3, -64.8), "BN": (4.7, 114.9), "BO": (-16.4, -63.6), "BR": (-10, -52), "BS": (26.7, -78.4), "BT": (27.6, 90.5),
    "BW": (-22.5, 24.3), "BY": (53.7, 27.8), "BZ": (17.3, -88.7), "CA": (56, -100), "CD": (-4.1, 22.4), "CF": (6.8, 20.5),
    "CG": (-0.6, 15.9), "CH": (46.8, 8.3), "CI": (7.5, -5.7), "CL": (-33, -71), "CM": (7.2, 13.5), "CN": (34, 104),
    "CO": (4.0, -72.5), "CR": (9.7, -83.7), "CU": (21.4, -77.7), "CY": (34.8, 33.0), "CZ": (49.8, 15.5), "DE": (51, 10),
    "DJ": (11.9, 42.4), "DK": (56.3, 9.5), "DO": (18.7, -70.1), "DZ": (27.9, 0.5), "EC": (-1.8, -78.3), "EE": (58.5, 25.6),
    "EG": (26, 30), "EH": (24.2, -12.6), "ER": (15.2, 38.3), "ES": (40, -3.5), "ET": (9.4, 38.7), "FI": (63, 26),
    "FJ": (-17.9, 178.0), "FK": (-51.7, -59.4), "FR": (46.5, 2.5), "GA": (-0.9, 11.6), "GB": (54, -2), "GE": (42.3, 43.6),
    "GH": (7.8, -1.1), "GL": (71.9, -39.3), "GM": (13.4, -16.0), "GN": (10.0, -9.7), "GQ": (1.7, 10.4), "GR": (39.1, 21.8),
    "GT": (15.8, -90.3), "GW": (11.9, -15.0), "GY": (4.9, -58.8), "HK": (22.3, 114.2), "HN": (14.5, -87.2), "HR": (44.5, 15.6),
    "HT": (18.9, -72.1), "HU": (47.2, 19.1), "ID": (-2, 118), "IE": (53.5, -7.8), "IL": (31.4, 34.7), "IN": (21, 78),
    "IQ": (33.2, 42.4), "IR": (32.3, 54.1), "IS": (65.0, -18.5), "IT": (42.5, 12.5), "JM": (18.0, -77.2), "JO": (31.3, 36.3),
    "JP": (36, 138), "KE": (0.3, 37.5), "KG": (41.3, 75.2), "KH": (12.9, 105.0), "KP": (40.3, 126.8), "KR": (36, 128),
    "KW": (29.2, 47.4), "KZ": (48, 67), "LA": (18.2, 102.1), "LB": (33.9, 35.8), "LI": (47.2, 9.5), "LK": (7.9, 80.7),
    "LR": (6.3, -9.7), "LS": (-29.5, 28.2), "LT": (55.1, 24.1), "LU": (49.7, 6.0), "LV": (56.9, 24.5), "LY": (26.3, 17.3),
    "MA": (28.5, -10.0), "MC": (43.7, 7.4), "MD": (47.1, 28.6), "ME": (42.8, 19.4), "MG": (-18.6, 46.7), "MK": (41.7, 21.7),
    "ML": (18.0, -0.7), "MM": (19.0, 95.9), "MN": (46.8, 105.3), "MR": (21.2, -11.5), "MT": (35.9, 14.4), "MU": (-20.3, 57.6),
    "MW": (-13.2, 33.7), "MX": (23, -102), "MY": (3.8, 102.1), "MZ": (-18.3, 34.7), "NA": (-23.3, 17.1), "NC": (-21.4, 165.7),
    "NE": (17.4, 9.8), "NG": (9, 8), "NI": (12.9, -85.6), "NL": (52.2, 5.3), "NO": (61, 9), "NP": (28.3, 83.4),
    "NZ": (-38.3, 176.5), "OM": (20.8, 57.0), "PA": (8.4, -81.5), "PE": (-9.2, -75.9), "PG": (-6.7, 144.2), "PH": (7.6, 125.2),
    "PK": (30.4, 70.1), "PL": (51.9, 19.1), "PR": (18.3, -66.4), "PS": (32.1, 35.3), "PT": (39.5, -8.4), "PY": (-23.1, -58.6),
    "QA": (25.3, 51.2), "RO": (46.0, 24.2), "RS": (44.1, 21.0), "RU": (58, 50), "RW": (-2.0, 30.0), "SA": (24.3, 44.6),
    "SB": (-9.5, 160.1), "SC": (-4.7, 55.5), "SD": (15.3, 29.6), "SE": (62, 15), "SG": (1.3, 103.8), "SI": (46.1, 14.7),
    "SK": (48.7, 19.6), "SL": (8.6, -11.8), "SN": (14.5, -14.7), "SO": (5.2, 46.8), "SR": (3.8, -56.0), "SS": (8.0, 29.0),
    "SV": (13.8, -88.9), "SY": (35.0, 38.6), "SZ": (-26.6, 31.4), "TD": (15.3, 18.3), "TF": (-49.2, 69.6), "TG": (8.5, 1.1),
    "TH": (13.0, 101.7), "TJ": (38.8, 71.0), "TL": (-8.8, 125.9), "TM": (39.1, 58.7), "TN": (33.9, 8.9), "TR": (39, 35),
    "TT": (10.6, -61.3), "TW": (24.0, 121.0), "TZ": (-6.2, 34.1), "UA": (49, 32), "UG": (1.4, 32.5), "US": (39, -98),
    "UY": (-32.4, -55.8), "UZ": (41.4, 63.4), "VE": (6.5, -65.4), "VN": (16.0, 107.8), "VU": (-15.2, 166.9), "YE": (15.8, 47.5),
    "ZA": (-29, 24), "ZM": (-13.1, 25.4), "ZW": (-19.0, 29.3),
}


def _h(text):
    return int(hashlib.sha1(str(text).encode("utf-8")).hexdigest(), 16)


def _unit(text, salt):
    """Deterministic number in [-1, 1) from text, so the map does not jump on every refresh."""
    return (_h(f"{salt}:{text}") % 2000) / 1000.0 - 1.0


def _km_ish(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * math.asin(min(1.0, math.sqrt(a)))


def nearest_hub(lat, lon):
    return min(range(len(HUBS)), key=lambda i: _km_ish(lat, lon, HUBS[i]["lat"], HUBS[i]["lon"]))


def _position(rec):
    """(lat, lon, exact) for a record: its own coordinates, else a jittered country centre, else None."""
    if rec.get("lat") is not None and rec.get("lon") is not None:
        return float(rec["lat"]), float(rec["lon"]), True
    centre = COUNTRY_CENTRES.get(str(rec.get("cc") or "").upper())
    if not centre:
        return None
    ip = rec.get("ip", "")
    return (max(-80.0, min(80.0, centre[0] + 2.0 * _unit(ip, "la"))),
            max(-179.0, min(179.0, centre[1] + 3.0 * _unit(ip, "lo"))), False)


def build(records, per_region=PER_REGION, max_threats=MAX_THREATS):
    """Balanced, deterministic sample of records -> JSON-ready payload for the map."""
    placed, seen = [], set()
    # one dot per IP; a stable order so the same feed data always gives the same map
    for rec in sorted(records, key=lambda r: (str(r.get("ip")), str(r.get("cc")), str(r.get("category")), str(r.get("source")))):
        pos = _position(rec)
        if not pos or not rec.get("ip") or rec["ip"] in seen:
            continue
        seen.add(rec["ip"])
        placed.append((rec, pos))
    by_region = {i: [] for i in range(len(HUBS))}
    for rec, pos in placed:
        by_region[nearest_hub(pos[0], pos[1])].append((rec, pos))
    chosen = []
    for region, items in by_region.items():
        items.sort(key=lambda rp: _h(rp[0]["ip"]))
        chosen += [(region, rp) for rp in items[:per_region]]
    chosen.sort(key=lambda t: _h(t[1][0]["ip"]))
    chosen = chosen[:max_threats]

    threats = []
    for region, (rec, pos) in chosen:
        ip = rec["ip"]
        # every arc runs from the indicator's country to a DIFFERENT destination country (stable per IP)
        cc = str(rec.get("cc") or "").upper()
        others = [i for i in range(len(HUBS)) if HUBS[i]["cc"] != cc]
        dest = others[_h(f"pick:{ip}") % len(others)]
        threats.append({
            "ip": ip, "cc": cc, "country": threat_intel.country_name(cc) if cc else "Unknown",
            "category": str(rec.get("category") or "Unknown"), "source": str(rec.get("source") or "Unknown"),
            "lat": round(pos[0], 2), "lon": round(pos[1], 2), "exact": pos[2], "dest": dest,
            "dest_cc": HUBS[dest]["cc"], "dest_country": HUBS[dest]["name"],
        })
    countries = {t["cc"] for t in threats if t["cc"]}
    return {
        "hubs": HUBS, "threats": threats, "shown": len(threats), "total_indicators": len(records),
        "countries": len(countries), "sources": sorted({t["source"] for t in threats}),
        "updated_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "note": ("Illustrative flow: each arc runs from the country where reported malicious infrastructure is hosted to another country. "
                 "They are not observed attacks on your websites. Positions are approximate."),
    }

#!/usr/bin/env python3
# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Global threat map: public threat-intelligence feeds -> one interactive world map (HTML).

    python threatmap.py --demo            # synthetic data, no network needed
    python threatmap.py                   # live: Feodo Tracker botnet C2s (+ Blocklist.de attackers)
    python threatmap.py --refresh 600     # regenerate every 10 minutes; the page reloads itself
    python threatmap.py --geolocate 300   # also place up to 300 Blocklist.de IPs as points (ip-api.com)

Feeds (all free, no API key):
  * Feodo Tracker (abuse.ch, CC0): botnet command-and-control servers, with a country per server.
  * Blocklist.de: IPs reported for attacks in the last 48 h. IP only, so it needs --geolocate to appear.
Defensive visualisation only: it maps where *known-bad infrastructure* is hosted, not who is attacking you,
and hosting country is not attacker nationality.
"""
import argparse
import html
import ipaddress
import json
import math
import random
import sys
import time
from collections import Counter, defaultdict

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
BLOCKLIST_DE_URL = "https://lists.blocklist.de/lists/all.txt"
IPAPI_BATCH_URL = "http://ip-api.com/batch?fields=status,query,country,countryCode,lat,lon"  # free tier is http-only
UA = "WebGuard-ThreatMap/1.0 (defensive research)"
MIN_REFRESH = 300          # Feodo regenerates every 5 minutes; do not poll faster


# ------------------------------------------------------------------ fetching
def http_get(url, timeout=30):
    import requests
    r = requests.get(url, timeout=timeout, headers={"User-Agent": UA})
    r.raise_for_status()
    return r.text


def http_post_json(url, payload, timeout=30):
    import requests
    r = requests.post(url, json=payload, timeout=timeout, headers={"User-Agent": UA})
    r.raise_for_status()
    return r.json()


# ------------------------------------------------------------------ parsing
def parse_feodo(text):
    """Feodo JSON -> records. Tolerates both a bare list and {'blocklist': [...]}."""
    data = json.loads(text)
    rows = data.get("blocklist", []) if isinstance(data, dict) else data
    out = []
    for r in rows:
        cc = (r.get("country") or "").upper()
        if not r.get("ip_address") or len(cc) != 2:
            continue
        out.append({"source": "Feodo C2", "ip": r["ip_address"], "cc": cc, "category": r.get("malware") or "Unknown",
                    "status": r.get("status"), "as_name": r.get("as_name"), "last_seen": r.get("last_online"),
                    "lat": None, "lon": None})
    return out


def parse_ip_list(text):
    """Plain-text IP list -> unique public IPv4/IPv6 strings (comments, junk and private ranges dropped)."""
    seen, out = set(), []
    for line in text.splitlines():
        tok = line.split("#")[0].strip()
        if not tok:
            continue
        try:
            ip = ipaddress.ip_address(tok)
        except ValueError:
            continue
        if ip.is_global and str(ip) not in seen:
            seen.add(str(ip)); out.append(str(ip))
    return out


def geolocate(ips, post=http_post_json, limit=300, pause=1.5):
    """ip-api.com batch lookup (100 IPs/request, free tier 45 requests/minute). Returns {ip: record}."""
    result = {}
    for i in range(0, min(len(ips), limit), 100):
        batch = ips[i:i + 100][: limit - i]
        for row in post(IPAPI_BATCH_URL, batch):
            if row.get("status") == "success":
                result[row["query"]] = {"cc": row["countryCode"], "lat": row["lat"], "lon": row["lon"]}
        if i + 100 < min(len(ips), limit):
            time.sleep(pause)
    return result


def blocklist_records(ips, geo):
    return [{"source": "Blocklist.de attacker", "ip": ip, "cc": geo[ip]["cc"], "category": "Reported attacker",
             "status": None, "as_name": None, "last_seen": None, "lat": geo[ip]["lat"], "lon": geo[ip]["lon"]}
            for ip in ips if ip in geo]


# ------------------------------------------------------------------ demo data
def demo_records(seed=7):
    rnd = random.Random(seed)
    weights = {"US": 30, "DE": 14, "NL": 12, "RU": 12, "CN": 10, "FR": 8, "GB": 7, "SG": 6, "IN": 5, "BR": 5, "CA": 4,
               "JP": 4, "UA": 4, "TR": 3, "ZA": 2, "AU": 2, "KR": 3, "VN": 3, "ID": 3, "MX": 2, "PL": 3, "SE": 2, "IT": 2}
    ccs = list(weights)
    pts = {"US": (39, -98), "DE": (51, 10), "NL": (52, 5), "RU": (58, 50), "CN": (34, 108), "FR": (46, 2), "GB": (54, -2),
           "SG": (1.3, 103.8), "IN": (21, 78), "BR": (-10, -52), "CA": (56, -100), "JP": (36, 138), "UA": (49, 32),
           "TR": (39, 35), "ZA": (-29, 24), "AU": (-25, 134), "KR": (36, 128), "VN": (16, 107), "ID": (-2, 118),
           "MX": (23, -102), "PL": (52, 19), "SE": (62, 15), "IT": (42, 12)}
    malware = ["QakBot", "Emotet", "Dridex", "BumbleBee", "IcedID", "Pikabot"]
    out = []
    for _ in range(420):
        cc = rnd.choices(ccs, [weights[c] for c in ccs])[0]
        out.append({"source": "Feodo C2", "ip": f"203.0.113.{rnd.randint(1, 254)}", "cc": cc,
                    "category": rnd.choices(malware, [5, 3, 2, 2, 2, 1])[0], "status": rnd.choice(["online", "offline"]),
                    "as_name": "DEMO-AS", "last_seen": "demo", "lat": None, "lon": None})
    for _ in range(260):
        cc = rnd.choices(ccs, [weights[c] for c in ccs])[0]
        la, lo = pts[cc]
        out.append({"source": "Blocklist.de attacker", "ip": f"198.51.100.{rnd.randint(1, 254)}", "cc": cc,
                    "category": "Reported attacker", "status": None, "as_name": None, "last_seen": None,
                    "lat": la + rnd.uniform(-4, 4), "lon": lo + rnd.uniform(-5, 5)})
    return out


# ------------------------------------------------------------------ aggregation & figure
def iso3(cc):
    import pycountry
    c = pycountry.countries.get(alpha_2=cc)
    return c.alpha_3 if c else None


def country_name(cc):
    import pycountry
    c = pycountry.countries.get(alpha_2=cc)
    return getattr(c, "common_name", None) or (c.name if c else cc)


def aggregate(records):
    per_country = defaultdict(Counter)
    for r in records:
        per_country[r["cc"]][r["category"]] += 1
    return per_country


def build_figure(records, title="Global threat map"):
    import plotly.graph_objects as go
    from plotly.subplots import make_subplots

    per = aggregate(records)
    totals = {cc: sum(c.values()) for cc, c in per.items()}
    rows = [(cc, n) for cc, n in totals.items() if iso3(cc)]
    fig = make_subplots(rows=2, cols=1, row_heights=[0.68, 0.32], specs=[[{"type": "geo"}], [{"type": "xy"}]],
                        vertical_spacing=0.04)
    if rows:
        ccs, counts = zip(*rows)
        hover = []
        for cc, n in rows:
            top = ", ".join(f"{html.escape(str(k))}: {v}" for k, v in per[cc].most_common(5))
            hover.append(f"<b>{html.escape(country_name(cc))}</b><br>{n} indicators<br>{top}")
        top_n = max(counts)
        ticks = [v for v in (1, 3, 10, 30, 100, 300, 1000, 3000) if v <= top_n] or [1]
        fig.add_trace(go.Choropleth(
            locations=[iso3(c) for c in ccs], z=[math.log10(n) for n in counts], text=hover, hoverinfo="text",
            colorscale=[[0, "#17324d"], [0.4, "#3b7dd8"], [0.75, "#f2a33a"], [1, "#e5383b"]],
            marker_line_color="#0b1220", marker_line_width=0.4,
            colorbar=dict(title="Indicators", tickvals=[math.log10(t) for t in ticks], ticktext=[str(t) for t in ticks],
                          len=0.55, y=0.78)), row=1, col=1)
    pts = [r for r in records if r["lat"] is not None]
    if pts:
        fig.add_trace(go.Scattergeo(
            lat=[p["lat"] for p in pts], lon=[p["lon"] for p in pts], mode="markers", name="Geolocated attacker IPs",
            marker=dict(size=4, color="#ffd166", opacity=0.75),
            text=[f"{html.escape(p['ip'])} ({html.escape(p['cc'])})" for p in pts], hoverinfo="text"), row=1, col=1)
    top = sorted(totals.items(), key=lambda kv: -kv[1])[:15][::-1]
    cats = sorted({k for cc, _ in top for k in per[cc]}, key=lambda k: -sum(per[c][k] for c, _ in top))
    palette = ["#e5383b", "#f2a33a", "#3b7dd8", "#6fcf97", "#b57edc", "#56cfe1", "#9aa5b1"]
    for i, cat in enumerate(cats):
        fig.add_trace(go.Bar(y=[country_name(cc) for cc, _ in top], x=[per[cc][cat] for cc, _ in top], orientation="h",
                             name=str(cat), marker_color=palette[min(i, len(palette) - 1)]), row=2, col=1)
    sources = ", ".join(sorted({r["source"] for r in records})) or "none"
    fig.update_geos(projection=dict(type="natural earth", rotation=dict(lon=0)), lonaxis_range=[-180, 180],
                    lataxis_range=[-58, 85], showframe=False, showcoastlines=False, showland=True,
                    landcolor="#1b2433", bgcolor="rgba(0,0,0,0)", showcountries=True, countrycolor="#0b1220",
                    showocean=True, oceancolor="#0e1522")
    fig.update_layout(
        template="plotly_dark", barmode="stack", height=1050, paper_bgcolor="#0b1220", plot_bgcolor="#0b1220",
        title=dict(text=f"{html.escape(title)}<br><sup>{len(records)} indicators in {len(totals)} countries · "
                        f"sources: {html.escape(sources)} · generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}"
                        "<br>Hosting country of known-bad infrastructure, not attacker nationality.</sup>", x=0.02),
        legend=dict(orientation="h", y=-0.02), margin=dict(l=20, r=20, t=90, b=20))
    return fig


def write_html(fig, path, refresh=None, offline=False, topojson_url=None):
    """topojson_url: folder URL holding plotly's world_110m.json etc. Needed for a fully offline map, because
    plotly loads country shapes from cdn.plot.ly by default (use with --offline-js)."""
    config = {"topojsonURL": topojson_url} if topojson_url else None
    page = fig.to_html(include_plotlyjs=True if offline else "cdn", full_html=True, config=config)
    if refresh:
        page = page.replace("<head>", f'<head><meta http-equiv="refresh" content="{int(refresh)}">', 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)


# ------------------------------------------------------------------ orchestration
def collect(args, get=http_get, post=http_post_json):
    records, notes = [], []
    try:
        records += parse_feodo(get(FEODO_URL))
    except Exception as exc:
        notes.append(f"Feodo Tracker unavailable: {type(exc).__name__}: {exc}")
    if not args.no_blocklist_de and args.geolocate > 0:
        try:
            ips = parse_ip_list(get(BLOCKLIST_DE_URL))
            random.Random(1).shuffle(ips)       # a spread sample, not just the first addresses in the file
            records += blocklist_records(ips[:args.geolocate], geolocate(ips[:args.geolocate], post, args.geolocate))
        except Exception as exc:
            notes.append(f"Blocklist.de / geolocation unavailable: {type(exc).__name__}: {exc}")
    return records, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--demo", action="store_true", help="synthetic data, no network")
    ap.add_argument("--out", default="threat_map.html")
    ap.add_argument("--geolocate", type=int, default=0, metavar="N", help="also geolocate N Blocklist.de IPs via ip-api.com")
    ap.add_argument("--no-blocklist-de", action="store_true")
    ap.add_argument("--refresh", type=int, default=0, metavar="SECONDS", help=f"loop; minimum {MIN_REFRESH}")
    ap.add_argument("--offline-js", action="store_true", help="embed plotly.js (4 MB) so the page works without internet")
    ap.add_argument("--topojson-url", metavar="URL", help="local folder URL with plotly's topojson files (fully offline maps)")
    ap.add_argument("--json", metavar="FILE", help="also dump the records as JSON")
    ap.add_argument("--open", action="store_true", help="open the map in your browser")
    args = ap.parse_args(argv)
    if args.refresh and args.refresh < MIN_REFRESH:
        ap.error(f"--refresh must be at least {MIN_REFRESH} seconds (the feed updates every 5 minutes)")
    opened = False
    while True:
        records, notes = (demo_records(), []) if args.demo else collect(args)
        for n in notes:
            print("WARNING:", n, file=sys.stderr)
        if not records:
            sys.exit("No data collected. Check your internet connection, or try --demo.")
        write_html(build_figure(records, "Global threat map" + (" (DEMO DATA)" if args.demo else "")),
                   args.out, args.refresh or None, args.offline_js, args.topojson_url)
        if args.json:
            json.dump(records, open(args.json, "w"), indent=1)
        print(f"{time.strftime('%H:%M:%S')}  {len(records)} indicators -> {args.out}")
        if args.open and not opened:
            import webbrowser, os
            webbrowser.open("file://" + os.path.abspath(args.out)); opened = True
        if not args.refresh:
            break
        time.sleep(args.refresh)


if __name__ == "__main__":
    main()

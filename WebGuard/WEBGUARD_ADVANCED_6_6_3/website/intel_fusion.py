# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Read-only public threat-intelligence feed fusion. No synthetic records."""
from __future__ import annotations
import csv, io, ipaddress, os, re, time
from pathlib import Path
from datetime import datetime, timezone
import requests

FEEDS = {
    "Feodo Tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    "URLhaus": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "CISA KEV": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}
UA = "CyberDog-WebGuard/5.4.1 defensive-threat-intelligence"

KEY_FILE = Path(__file__).resolve().parent.parent / "urlhaus_key.txt"
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def urlhaus_key() -> str:
    """The free abuse.ch Auth-Key: the URLHAUS_AUTH_KEY environment variable, else the first non-comment line of urlhaus_key.txt.
    The key is only ever placed in the feed URL, so anything that is not letters, digits, - or _ is refused."""
    key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not key:
        try:
            for line in KEY_FILE.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    key = line
                    break
        except OSError:
            key = ""
    if key and not _KEY_RE.match(key):
        raise LookupError("URLHAUS_AUTH_KEY looks wrong: use only the key text from auth.abuse.ch")
    return key


def _get(url):
    r = requests.get(url, timeout=15, headers={"User-Agent": UA})
    r.raise_for_status()
    return r

PER_SOURCE_LIMIT = 2000
URLHAUS_COLUMNS = "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter".split(",")

def collect():
    records, health = [], []
    # Feodo Tracker: public botnet C2 IP indicators.
    started = time.monotonic()
    try:
        data = _get(FEEDS["Feodo Tracker"]).json()
        rows = data.get("blocklist", []) if isinstance(data, dict) else data
        count = 0
        for row in rows:
            ip = str(row.get("ip_address") or "")
            try:
                parsed = ipaddress.ip_address(ip)
                if not parsed.is_global: continue
            except ValueError: continue
            records.append({"indicator": str(parsed), "type": "IPv4" if parsed.version == 4 else "IPv6", "source": "Feodo Tracker", "category": str(row.get("malware") or "Botnet C2"), "first_seen": row.get("first_seen"), "last_seen": row.get("last_online"), "reference": "https://feodotracker.abuse.ch/"})
            count += 1
        health.append({"name":"Feodo Tracker","status":"online","records":count,"latency_ms":round((time.monotonic()-started)*1000),"description":"Botnet command-and-control IP indicators"})
    except Exception as exc:
        health.append({"name":"Feodo Tracker","status":"error","records":0,"latency_ms":None,"error":type(exc).__name__,"description":"Botnet command-and-control IP indicators"})
    # URLhaus: recent malicious URLs. Parse the comment-prefixed CSV safely.
    started = time.monotonic()
    try:
        key = urlhaus_key()
        if not key: raise LookupError("URLHAUS_AUTH_KEY not set")
        text = _get(FEEDS["URLhaus"].format(key=key)).text
        body = '\n'.join(line for line in text.splitlines() if not line.startswith('#'))
        count = 0
        for row in csv.DictReader(io.StringIO(body), fieldnames=URLHAUS_COLUMNS):
            url = (row.get('url') or '').strip()
            if not url.startswith(('http://','https://')): continue
            records.append({"indicator":url[:2048],"type":"URL","source":"URLhaus","category":str(row.get('threat') or row.get('tags') or 'Malicious URL')[:160],"first_seen":row.get('dateadded'),"last_seen":row.get('last_online'),"reference":row.get('urlhaus_link') or 'https://urlhaus.abuse.ch/'})
            count += 1
        if not count: raise ValueError("no rows parsed")
        health.append({"name":"URLhaus","status":"online","records":count,"latency_ms":round((time.monotonic()-started)*1000),"description":"Recently reported malicious URLs"})
    except Exception as exc:
        health.append({"name":"URLhaus","status":"error","records":0,"latency_ms":None,"error":"Paste your free key into urlhaus_key.txt (get it at auth.abuse.ch), then restart WebGuard. Or set URLHAUS_AUTH_KEY." if isinstance(exc, LookupError) else type(exc).__name__,"description":"Recently reported malicious URLs"})
    # CISA KEV: exploited vulnerability catalogue, not IP/domain reputation.
    started = time.monotonic()
    try:
        data = _get(FEEDS["CISA KEV"]).json()
        rows = data.get('vulnerabilities', [])
        count = 0
        for row in rows:
            cve = str(row.get('cveID') or '').strip()
            if not cve.startswith('CVE-'): continue
            records.append({"indicator":cve,"type":"CVE","source":"CISA KEV","category":str(row.get('vulnerabilityName') or 'Known exploited vulnerability')[:180],"first_seen":row.get('dateAdded'),"last_seen":row.get('dueDate'),"reference":row.get('notes') or 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'})
            count += 1
        if not count: raise ValueError("no rows parsed")
        health.append({"name":"CISA KEV","status":"online","records":count,"latency_ms":round((time.monotonic()-started)*1000),"description":"Known exploited vulnerability catalogue"})
    except Exception as exc:
        health.append({"name":"CISA KEV","status":"error","records":0,"latency_ms":None,"error":type(exc).__name__,"description":"Known exploited vulnerability catalogue"})
    types = {}
    sources = {}
    for item in records:
        types[item['type']] = types.get(item['type'], 0) + 1
        sources[item['source']] = sources.get(item['source'], 0) + 1
    kept = []
    for name in FEEDS:  # cap each source separately, newest first, so none crowds out another
        own = [r for r in records if r["source"] == name]
        own.sort(key=lambda r: str(r["first_seen"] or ""), reverse=True)
        kept += own[:PER_SOURCE_LIMIT]
    return {"records":kept,"total":len(records),"types":types,"sources":sources,"feeds":health,"updated_utc":datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),"refresh_seconds":300,"synthetic":False,"notice":"Public third-party intelligence. Records are source reports, not proof of activity against your systems. CISA KEV entries are vulnerability records, not network indicators. The table holds at most 2,000 newest records per source."}

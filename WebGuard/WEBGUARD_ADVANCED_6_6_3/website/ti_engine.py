# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Threat Intelligence Engine 1.0: find indicators in YOUR traffic and scans, check them against trusted sources, say how sure we are.

Indicators come from three places only: source IPs of attack-like requests in your own access logs, third-party domains found by your own
scans, and nothing else. Each indicator is checked against the public feeds WebGuard already collects (Feodo Tracker for IPs, URLhaus for
hosts) and, only when you have put a key in, AbuseIPDB, VirusTotal and AlienVault OTX. WebGuard never contacts the indicator itself.

Labels (shown with every source and when it was last updated):
  confirmed   an authoritative feed lists it, or two or more provider signals are strong
  suspicious  at least one strong or weak signal, not enough to confirm
  clear       at least one source checked it and none reported it (this is not a guarantee)
  unverified  no source has data, or it has not been checked yet
The score is a documented guide: feed listing 80, each strong provider signal +25, each weak signal +10, capped at 100. It is not a verdict.
Standard library plus requests. Pure functions take their data as arguments so they can be tested without a network.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

ROOT = Path(__file__).resolve().parent.parent
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
CACHE_TTL = 6 * 3600
ERROR_TTL = 600
CACHE_MAX = 3000
QUEUE_MAX = 200
UA = "CyberDog-WebGuard/6.0 defensive-threat-intelligence"

PROVIDERS = {
    "abuseipdb": {"name": "AbuseIPDB", "env": "ABUSEIPDB_API_KEY", "file": "abuseipdb_key.txt", "kinds": ("ip",), "daily": 900, "interval": 1.0,
                  "signup": "https://www.abuseipdb.com/register"},
    "virustotal": {"name": "VirusTotal", "env": "VIRUSTOTAL_API_KEY", "file": "virustotal_key.txt", "kinds": ("ip", "domain"), "daily": 400, "interval": 16.0,
                   "signup": "https://www.virustotal.com/gui/join-us"},
    "otx": {"name": "AlienVault OTX", "env": "OTX_API_KEY", "file": "otx_key.txt", "kinds": ("ip", "domain"), "daily": 1000, "interval": 1.0,
            "signup": "https://otx.alienvault.com/"},
}
LABEL_RANK = {"confirmed": 0, "suspicious": 1, "unverified": 2, "clear": 3}


def utc_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ------------------------------------------------------------------ keys
def read_key(pid: str, env=None, root: Path | None = None) -> tuple[str, str | None]:
    """(key, problem). The environment variable wins, else the first non-comment line of the provider's key file."""
    cfg = PROVIDERS[pid]
    import os
    key = (env if env is not None else os.environ).get(cfg["env"], "").strip()
    if not key:
        try:
            for line in ((root or ROOT) / cfg["file"]).read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    key = line
                    break
        except OSError:
            key = ""
    if key and not KEY_RE.match(key):
        return "", "key looks wrong"
    return key, None


# ------------------------------------------------------------------ indicators
def public_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def clean_domain(value: str) -> str | None:
    d = str(value or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(d):
        return None
    try:
        ipaddress.ip_address(d)
        return None
    except ValueError:
        return d


# ------------------------------------------------------------------ provider parsers (pure)
def parse_abuseipdb(data: dict) -> dict:
    d = (data or {}).get("data") or {}
    score, reports = int(d.get("abuseConfidenceScore") or 0), int(d.get("totalReports") or 0)
    strength = "strong" if score >= 75 else "weak" if score >= 25 else "none"
    verdict = "high" if strength == "strong" else "medium" if strength == "weak" else "clean"
    return {"verdict": verdict, "strength": strength, "detail": f"{score}% abuse confidence, {reports} reports"}


def parse_virustotal(data: dict) -> dict:
    a = ((data or {}).get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, sus, total = int(st.get("malicious") or 0), int(st.get("suspicious") or 0), sum(int(v or 0) for v in st.values())
    strength = "strong" if mal >= 5 else "weak" if (mal >= 1 or sus >= 3) else "none"
    verdict = "high" if strength == "strong" else "medium" if strength == "weak" else "clean"
    return {"verdict": verdict, "strength": strength, "detail": f"{mal} of {total} engines say malicious, {sus} suspicious"}


def parse_otx(data: dict) -> dict:
    n = int((((data or {}).get("pulse_info") or {}).get("count")) or 0)
    strength = "weak" if n >= 1 else "none"
    return {"verdict": "medium" if n else "clean", "strength": strength, "detail": f"in {n} OTX pulse{'s' if n != 1 else ''}"}


PARSERS = {"abuseipdb": parse_abuseipdb, "virustotal": parse_virustotal, "otx": parse_otx}


def request_for(pid: str, kind: str, value: str, key: str):
    """(url, headers, params) for one lookup. Hosts are fixed; value is already validated, so nothing else can be reached."""
    if pid == "abuseipdb":
        return "https://api.abuseipdb.com/api/v2/check", {"Key": key, "Accept": "application/json"}, {"ipAddress": value, "maxAgeInDays": "90"}
    if pid == "virustotal":
        path = "ip_addresses" if kind == "ip" else "domains"
        return f"https://www.virustotal.com/api/v3/{path}/{value}", {"x-apikey": key, "Accept": "application/json"}, None
    if pid == "otx":
        seg = "domain" if kind == "domain" else ("IPv6" if ":" in value else "IPv4")
        return f"https://otx.alienvault.com/api/v1/indicators/{seg}/{value}/general", {"X-OTX-API-KEY": key, "Accept": "application/json"}, None
    raise ValueError("unknown provider")


def http_fetch(pid: str, kind: str, value: str, key: str) -> dict:
    url, headers, params = request_for(pid, kind, value, key)
    r = requests.get(url, headers={**headers, "User-Agent": UA}, params=params, timeout=8, allow_redirects=False)
    if r.status_code in (401, 403):
        raise PermissionError("key rejected")
    if r.status_code == 429:
        raise RuntimeError("rate limited")
    if r.status_code == 404:
        return {}
    r.raise_for_status()
    return r.json()


# ------------------------------------------------------------------ enrichment cache + throttled worker
class Enricher:
    """Looks indicators up at a polite pace in one background thread and remembers the answers for six hours."""

    def __init__(self, fetch=http_fetch, clock=time.time, root: Path | None = None, env=None, start_thread=True):
        self.fetch, self.clock, self.root, self.env = fetch, clock, root, env
        self.cache: OrderedDict = OrderedDict()       # (pid, value) -> {"sig": dict, "ts": float, "ttl": int}
        self.queue: deque = deque()
        self.used = {pid: [None, 0] for pid in PROVIDERS}   # pid -> [utc day, count]
        self.last_call = {pid: 0.0 for pid in PROVIDERS}
        self.rejected = {}                             # pid -> until
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.start_thread = start_thread
        self.thread = None

    # -- status
    def status(self):
        out = []
        for pid, cfg in PROVIDERS.items():
            key, problem = read_key(pid, self.env, self.root)
            day = utc_iso(self.clock())[:10]
            used = self.used[pid][1] if self.used[pid][0] == day else 0
            if problem:
                state, note = "problem", "The key text looks wrong. Paste only the key."
            elif not key:
                state, note = "off", f"Not set up. Paste your free key into {cfg['file']} and restart WebGuard."
            elif self.rejected.get(pid, 0) > self.clock():
                state, note = "problem", "The provider rejected the key. Check it and restart WebGuard."
            else:
                state, note = "on", f"Active. {used} of {cfg['daily']} lookups used today."
            out.append({"id": pid, "name": cfg["name"], "state": state, "note": note, "kinds": list(cfg["kinds"]), "daily_limit": cfg["daily"], "used_today": used,
                        "key_file": cfg["file"], "signup": cfg["signup"]})
        return out

    def active(self):
        return [p["id"] for p in self.status() if p["state"] == "on"]

    # -- cache
    def cached(self, pid, value):
        with self.lock:
            hit = self.cache.get((pid, value))
            if hit and self.clock() - hit["ts"] < hit["ttl"]:
                return hit
            return None

    def _store(self, pid, value, sig, ttl):
        with self.lock:
            self.cache[(pid, value)] = {"sig": sig, "ts": self.clock(), "ttl": ttl}
            self.cache.move_to_end((pid, value))
            while len(self.cache) > CACHE_MAX:
                self.cache.popitem(last=False)

    # -- queue
    def request(self, kind, value):
        """Queue lookups for every active provider that supports this kind and has no fresh answer. Returns True if any are pending."""
        pending = False
        for pid in self.active():
            if kind not in PROVIDERS[pid]["kinds"]:
                continue
            if self.cached(pid, value):
                continue
            pending = True
            with self.lock:
                if (pid, kind, value) not in self.queue and len(self.queue) < QUEUE_MAX:
                    self.queue.append((pid, kind, value))
        if pending and self.start_thread:
            self._ensure_thread()
            self.wake.set()
        return pending

    def _ensure_thread(self):
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self._loop, name="webguard-ti-enrich", daemon=True)
        self.thread.start()

    def _loop(self):
        while True:
            if not self.step():
                self.wake.wait(30)
                self.wake.clear()

    def step(self, sleep=time.sleep):
        """Process one queued lookup if allowed. Returns False when there is nothing to do."""
        with self.lock:
            if not self.queue:
                return False
            pid, kind, value = self.queue.popleft()
        cfg = PROVIDERS[pid]
        key, problem = read_key(pid, self.env, self.root)
        if problem or not key or self.rejected.get(pid, 0) > self.clock() or self.cached(pid, value):
            return True
        day = utc_iso(self.clock())[:10]
        if self.used[pid][0] != day:
            self.used[pid] = [day, 0]
        if self.used[pid][1] >= cfg["daily"]:
            return True
        wait = self.last_call[pid] + cfg["interval"] - self.clock()
        if wait > 0:
            sleep(wait)
        self.last_call[pid] = self.clock()
        self.used[pid][1] += 1
        try:
            sig = PARSERS[pid](self.fetch(pid, kind, value, key))
            self._store(pid, value, sig, CACHE_TTL)
        except PermissionError:
            self.rejected[pid] = self.clock() + 3600
        except Exception as exc:                        # network, rate limit, bad JSON: remember briefly, never crash the worker
            self._store(pid, value, {"verdict": "error", "strength": "none", "detail": type(exc).__name__}, ERROR_TTL)
        return True


# ------------------------------------------------------------------ labelling (pure)
def label_signals(signals: list[dict]) -> tuple[str, int | None]:
    listed = any(s["verdict"] == "listed" for s in signals)
    strong = sum(1 for s in signals if s["strength"] == "strong" and s["verdict"] != "listed")
    weak = sum(1 for s in signals if s["strength"] == "weak")
    checked = [s for s in signals if s["verdict"] in ("listed", "high", "medium", "low", "clean")]
    score = min(100, (80 if listed else 0) + 25 * strong + 10 * weak)
    if listed or strong >= 2:
        return "confirmed", max(score, 80 if strong >= 2 else score)
    if strong or weak:
        return "suspicious", score
    if checked:
        return "clear", 0
    return "unverified", None


def build_detections(ip_hits: dict, domains: dict, feed: dict, enricher: Enricher, now: float | None = None, limit: int = 200) -> list[dict]:
    """ip_hits: ip -> {count, severity, types:Counter, last_ts, sites:set, ok200:int}; domains: host -> {sites:set, pages:int, scripts:int};
    feed: {"ips": {ip: {category, source, updated_utc}}, "hosts": {host: {category, source, updated_utc}}}."""
    out = []

    def signals_for(kind, value, feed_hit):
        sigs = []
        if feed_hit:
            sigs.append({"source": feed_hit["source"], "verdict": "listed", "strength": "strong", "detail": feed_hit["category"], "updated_utc": feed_hit.get("updated_utc")})
        for pid in enricher.active():
            if kind not in PROVIDERS[pid]["kinds"]:
                continue
            hit = enricher.cached(pid, value)
            if hit:
                sigs.append({"source": PROVIDERS[pid]["name"], "verdict": hit["sig"]["verdict"], "strength": hit["sig"]["strength"], "detail": hit["sig"]["detail"], "updated_utc": utc_iso(hit["ts"])})
        return sigs

    for ip, h in ip_hits.items():
        pub = public_ip(ip)
        if not pub:
            continue
        pending = enricher.request("ip", pub)
        sigs = signals_for("ip", pub, feed["ips"].get(pub))
        label, score = label_signals(sigs)
        seen = [{"where": "Attack logs", "detail": f"{h['count']} attack-like requests" + (f", {h['ok200']} answered 200" if h.get("ok200") else "")}]
        out.append({"indicator": pub, "type": "IP", "label": label, "score": score, "signals": sigs, "seen": seen, "pending": pending, "count": h["count"],
                    "techniques": sorted({t for ty in h["types"] for t in TYPE_TECHNIQUES.get(ty, ())}), "last_ts": h.get("last_ts"), "severity": h.get("severity")})
    for host, d in domains.items():
        dom = clean_domain(host)
        if not dom:
            continue
        pending = enricher.request("domain", dom)
        sigs = signals_for("domain", dom, feed["hosts"].get(dom))
        label, score = label_signals(sigs)
        sites = sorted(d["sites"])
        out.append({"indicator": dom, "type": "Domain", "label": label, "score": score, "signals": sigs,
                    "seen": [{"where": "Scan: third-party", "detail": f"{d.get('scripts', 0)} script(s) on {d.get('pages', 0)} page(s) of " + (", ".join(sites[:2]) or "your site")}],
                    "pending": pending, "count": d.get("pages", 0), "techniques": ["T1189"] if label == "confirmed" else [], "last_ts": None, "severity": None})
    out.sort(key=lambda r: (LABEL_RANK[r["label"]], -(r["score"] or 0), -(r["count"] or 0)))
    return out[:limit]


def summarize(dets: list[dict]) -> dict:
    c = Counter(d["label"] for d in dets)
    return {"checked": len(dets), "confirmed": c["confirmed"], "suspicious": c["suspicious"], "unverified": c["unverified"], "clear": c["clear"]}


# ------------------------------------------------------------------ MITRE ATT&CK mapping (pure)
TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
           "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
TECHNIQUES = {
    "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance", "url": "https://attack.mitre.org/techniques/T1595/",
              "plain": "Attackers probe your sites with tools to find weak spots before attacking.",
              "todo": ["Keep software and plugins updated.", "Block or rate-limit addresses that scan heavily.", "Check which pages answered with 200."]},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "url": "https://attack.mitre.org/techniques/T1190/",
              "plain": "Attackers send crafted requests (SQL injection, script injection, path tricks) to break into a website or its software.",
              "todo": ["Update the website software and plugins.", "Check that user input is validated.", "Use a web application firewall if you can.", "Look at requests that got a 200 answer."]},
    "T1189": {"name": "Drive-by Compromise", "tactic": "Initial Access", "url": "https://attack.mitre.org/techniques/T1189/",
              "plain": "A page loads code from a harmful third-party address, so visitors can be attacked just by opening it.",
              "todo": ["Remove the script if you did not add it.", "Use Subresource Integrity (SRI) for third-party scripts.", "Check who can edit your pages."]},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access", "url": "https://attack.mitre.org/techniques/T1110/",
              "plain": "Attackers try many passwords against a login page.",
              "todo": ["Turn on a second sign-in step.", "Limit login attempts.", "Use long, unique passwords."]},
    "T1552.001": {"name": "Credentials In Files", "tactic": "Credential Access", "url": "https://attack.mitre.org/techniques/T1552/001/",
                  "plain": "Attackers look for files that may hold passwords or keys, such as .env files, config backups and .git folders.",
                  "todo": ["Remove or block public access to those files.", "If a 200 answer exposed a secret, change it.", "Keep files like .env outside the web root."]},
    "T1083": {"name": "File and Directory Discovery", "tactic": "Discovery", "url": "https://attack.mitre.org/techniques/T1083/",
              "plain": "Attackers list files and folders to learn what is on the server.",
              "todo": ["Turn off directory listings.", "Remove old backups and test files from the web root."]},
}
TYPE_TECHNIQUES = {"sql_injection": ("T1190",), "xss": ("T1190",), "path_traversal": ("T1190",), "command_injection": ("T1190",),
                   "sensitive_file_probe": ("T1552.001", "T1083"), "scanner_tool": ("T1595",), "brute_force": ("T1110",), "directory_scan": ("T1083", "T1595")}


def attack_matrix(events: list[dict], detections: list[dict], now: float, hours: int = 24, label_of=None) -> dict:
    """Count how much of each technique WebGuard saw. Matching is by request pattern, a guide, not proof of success."""
    cutoff = now - hours * 3600
    counts, paths, ips = Counter(), {}, {}
    for e in events:
        if e["ts"] < cutoff:
            continue
        for ty in e["types"]:
            for tid in TYPE_TECHNIQUES.get(ty, ()):
                counts[tid] += 1
                p = paths.setdefault(tid, Counter())
                p[(e["path"].split("?")[0][:80], e["status"])] += 1
                ips.setdefault(tid, Counter())[e["ip"]] += 1
    bad = [d for d in detections if d["type"] == "Domain" and d["label"] == "confirmed"]
    if bad:
        counts["T1189"] += len(bad)
    techs = []
    for tid, meta in TECHNIQUES.items():
        ev_paths = [{"path": p, "status": s, "count": n} for (p, s), n in paths.get(tid, Counter()).most_common(5)]
        ok = sum(n for (p, s), n in paths.get(tid, Counter()).items() if str(s).startswith("2") or str(s).startswith("3"))
        top = [{"ip": ip, "count": n, "label": (label_of(ip) if label_of else None)} for ip, n in ips.get(tid, Counter()).most_common(3)]
        techs.append({"id": tid, **meta, "count": counts.get(tid, 0), "paths": ev_paths, "answered_ok": ok, "top_ips": top,
                      "domains": [d["indicator"] for d in bad] if tid == "T1189" else []})
    return {"tactics": TACTICS, "techniques": techs, "window_hours": hours, "updated_utc": utc_iso(now),
            "note": "Matching is by request pattern. It is a guide, not proof the attacker succeeded. Techniques WebGuard cannot observe are not listed."}


# ------------------------------------------------------------------ feed index (pure)
def feed_index(payload: dict | None) -> dict:
    ips, hosts = {}, {}
    updated = (payload or {}).get("updated_utc")
    for r in (payload or {}).get("records", []):
        item = {"source": r.get("source"), "category": r.get("category") or "Listed", "updated_utc": updated}
        if r.get("type") in ("IPv4", "IPv6"):
            ips[str(r.get("indicator"))] = item
        elif r.get("type") == "URL":
            try:
                host = (urlsplit(str(r.get("indicator"))).hostname or "").lower()
            except ValueError:
                host = ""
            if clean_domain(host):
                hosts[host] = item
    return {"ips": ips, "hosts": hosts, "updated_utc": updated}

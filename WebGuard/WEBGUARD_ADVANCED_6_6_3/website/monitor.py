# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard live monitoring: lightweight checks, change detection and incident history.

Separate from the bounded crawler. Each check is ONE GET (redirects not followed), one DNS
lookup and, for https targets, one passive TLS handshake. Only monitor sites you own or are
explicitly authorised to assess.

Model
-----
* A *condition* is something that is true right now (site down, HTTP 500, DNS differs from
  baseline ...). Every check computes the full set of active conditions.
* An *incident* is the history of one condition: opened -> (changed)* -> recovered.
* Baselines (DNS IPs, tracked headers, content simhash, certificate fingerprint, status code)
  are learned from the first successful check. A change stays "active" until the value
  reverts or the user accepts the new value as the baseline.
"""
import hashlib
import ipaddress
import json
import socket
import sqlite3
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import requests

import cert_intel
from orphan_steps import simhash, similarity

TRACKED_HEADERS = ("content-security-policy", "strict-transport-security", "x-content-type-options",
                   "x-frame-options", "referrer-policy", "permissions-policy")
SERVER_INFO_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
INTERVALS = (30, 60, 300, 900, 3600)          # seconds
MAX_BODY = 300_000
KEEP_CHECKS = 2000                            # per target
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# IP geolocation is deliberately cached: lookups happen only for newly seen public IPs
# or after the cache expires, not on every 30-second monitoring check.
_GEO_CACHE = {}
_GEO_CACHE_TTL = 86400
_GEO_LOCK = threading.Lock()

def geolocate_public_ip(value):
    """Return approximate public-IP geography, or an explicit unavailable result.

    Uses ipwho.is over HTTPS. Only globally routable IPs are sent to the provider.
    Geography may identify a CDN/hosting edge, not the origin server.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return {"ip": str(value), "available": False, "error": "Invalid IP address"}
    if not ip.is_global:
        return {"ip": str(ip), "available": False, "error": "Non-public IP; not geolocated"}
    key = str(ip)
    now = time.time()
    with _GEO_LOCK:
        cached = _GEO_CACHE.get(key)
        if cached and now - cached[0] < _GEO_CACHE_TTL:
            return dict(cached[1])
    result = {"ip": key, "available": False, "error": "Geolocation provider unavailable"}
    try:
        req = urllib.request.Request(
            "https://ipwho.is/" + key,
            headers={"User-Agent": "WebGuard/2.2 IP-geolocation"})
        with urllib.request.urlopen(req, timeout=4) as response:
            data = json.loads(response.read(256_000).decode("utf-8"))
        if data.get("success") is True:
            loc = data.get("connection") or {}
            result = {"ip": key, "available": True,
                      "country": data.get("country"), "country_code": data.get("country_code"),
                      "city": data.get("city"), "region": data.get("region"),
                      "latitude": data.get("latitude"), "longitude": data.get("longitude"),
                      "timezone": (data.get("timezone") or {}).get("id"),
                      "asn": loc.get("asn"), "isp": loc.get("isp"),
                      "provider": "ipwho.is", "looked_up_utc": utc()}
        else:
            result["error"] = str(data.get("message") or "No geolocation result")[:180]
    except Exception as exc:
        result["error"] = (str(exc) or exc.__class__.__name__)[:180]
    with _GEO_LOCK:
        _GEO_CACHE[key] = (now, result)
    return dict(result)


def utc(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))


# ------------------------------------------------------------------ probing
def resolve(host, port):
    """Sorted unique A/AAAA addresses (stdlib only: NS/MX/TXT records are not covered)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


def all_global(ips):
    return all(ipaddress.ip_address(ip).is_global for ip in ips)


def probe(url, timeout=8.0, resolver=resolve, tls_fn=None, allow_private=False):
    """One lightweight observation of `url`. Never raises: failures are returned as data."""
    parts = urlsplit(url)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    snap = {"ts": utc(), "url": url, "up": False, "status": None, "latency_ms": None, "error": None,
            "dns": [], "headers": {}, "content_hash": None, "content_len": None, "tls": None}
    try:
        snap["dns"] = resolver(host, port)
    except OSError as exc:
        snap["error"] = f"DNS lookup failed: {exc}"[:200]
        return snap
    if not allow_private and not all_global(snap["dns"]):
        snap["error"] = "Blocked: host resolves to a private, loopback or reserved address."
        return snap
    start = time.perf_counter()
    try:
        with requests.get(url, timeout=timeout, allow_redirects=False, stream=True,
                          headers={"User-Agent": "WebGuard-Monitor/1.0"}) as r:
            snap["latency_ms"] = round((time.perf_counter() - start) * 1000, 1)
            snap["status"] = r.status_code
            snap["up"] = True
            body = b""
            for chunk in r.iter_content(8192):
                body += chunk
                if len(body) >= MAX_BODY:
                    break
            lower = {k.lower(): v for k, v in r.headers.items()}
            snap["headers"] = {h: lower[h] for h in TRACKED_HEADERS if h in lower}
            # 3.21: server fingerprint for the NemesIIS exposure check. Cookie NAMES only, never their values.
            info = {h: lower[h][:200] for h in SERVER_INFO_HEADERS if h in lower}
            names = sorted(r.cookies.keys())[:20]
            if names:
                info["set-cookie"] = "; ".join(names)
            snap["server_info"] = info
            text = body.decode(r.encoding or "utf-8", "ignore")
            snap["content_len"] = len(body)
            snap["content_hash"] = format(simhash(text), "016x") if body else None
    except requests.RequestException as exc:
        snap["error"] = f"{type(exc).__name__}: {exc}"[:200]
    if parts.scheme == "https" and tls_fn is not False:
        try:
            rep = (tls_fn or cert_intel.analyze)(host, port, timeout)
            d = cert_intel.to_dict(rep) if hasattr(rep, "findings") else dict(rep)
            snap["tls"] = {k: d.get(k) for k in ("days_remaining", "sha256_fingerprint", "chain_trusted",
                                                 "chain_error", "hostname_match", "grade", "tls_version")}
            snap["tls"]["findings"] = [f["title"] for f in d.get("findings", [])
                                       if f["severity"] in ("critical", "high")]
        except Exception as exc:       # a TLS failure is data, not a crash
            snap["tls"] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
    return snap


# ------------------------------------------------------------------ evaluation
def make_baseline(snap):
    return {"status": snap["status"], "dns": snap["dns"], "headers": snap["headers"],
            "content_hash": snap["content_hash"],
            "tls_fingerprint": (snap.get("tls") or {}).get("sha256_fingerprint")}


def evaluate(snap, baseline, cfg, consecutive_failures):
    """Return {key: (severity, title, detail)} for every condition active right now."""
    out = {}
    if not snap["up"]:
        if consecutive_failures >= cfg["fail_threshold"]:
            out["down"] = ("critical", "Website unavailable", snap["error"] or "No response")
        return out                     # nothing else can be judged without a response
    st = snap["status"]
    if st >= 500:
        out["http_status"] = ("high", f"HTTP {st}", f"Server error (baseline {baseline.get('status')}).")
    elif st >= 400:
        out["http_status"] = ("medium", f"HTTP {st}", f"Client error (baseline {baseline.get('status')}).")
    elif baseline.get("status") is not None and st != baseline["status"]:
        out["http_status"] = ("low", f"HTTP {st}", f"Status changed from {baseline['status']}.")
    if snap["latency_ms"] > cfg["latency_threshold_ms"]:
        out["slow"] = ("medium", "Slow response",
                       f"{snap['latency_ms']:.0f} ms (threshold {cfg['latency_threshold_ms']} ms).")
    base_dns = baseline.get("dns")
    if base_dns and sorted(base_dns) != sorted(snap["dns"]):
        out["dns_changed"] = ("high", "DNS records changed", f"{', '.join(base_dns)} -> {', '.join(snap['dns'])}")
    bh, h = baseline.get("headers") or {}, snap["headers"]
    removed = sorted(k for k in bh if k not in h)
    if removed:
        out["headers_removed"] = ("high", "Security header removed", ", ".join(removed))
    changed = sorted(k for k in bh if k in h and bh[k] != h[k])
    if changed:
        out["headers_changed"] = ("medium", "Security header changed", ", ".join(changed))
    missing = [k for k in TRACKED_HEADERS if k not in h and k not in removed]
    if missing:
        out["headers_missing"] = ("low", "Security headers missing", ", ".join(missing))
    if baseline.get("content_hash") and snap["content_hash"]:
        sim = similarity(int(baseline["content_hash"], 16), int(snap["content_hash"], 16))
        if sim < cfg["content_similarity"]:
            out["content_changed"] = ("medium", "Content changed", f"Similarity to baseline {sim:.2f}.")
    tls = snap.get("tls")
    if tls:
        if "error" in tls:
            out["tls_error"] = ("high", "TLS handshake failed", tls["error"])
        else:
            days = tls.get("days_remaining")
            if days is not None and days < 0:
                out["tls_expiry"] = ("critical", "Certificate expired", f"{-days} days ago.")
            elif days is not None and days <= 14:
                out["tls_expiry"] = ("high", "Certificate expires very soon", f"{days} days remaining.")
            elif days is not None and days <= 30:
                out["tls_expiry"] = ("medium", "Certificate expires soon", f"{days} days remaining.")
            if tls.get("chain_trusted") is False or tls.get("hostname_match") is False:
                why = tls.get("chain_error") or "Hostname not covered by certificate."
                out["tls_trust"] = ("high", "Certificate trust problem", why)
            bf = baseline.get("tls_fingerprint")
            if bf and tls.get("sha256_fingerprint") and bf != tls["sha256_fingerprint"]:
                out["tls_changed"] = ("low", "Certificate changed", "Fingerprint differs from baseline (renewal or replacement).")
    return out


# ------------------------------------------------------------------ service
class Monitor:
    def __init__(self, db_path, probe_fn=probe, allow_private=False):
        self.db_path = str(db_path)
        self.probe_fn = probe_fn
        self.allow_private = allow_private
        self._locks, self._guard = {}, threading.Lock()
        self._thread, self._stop = None, threading.Event()
        self.init_db()

    def _db(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def init_db(self):
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS monitor_targets (
              id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, interval_seconds INTEGER NOT NULL,
              enabled INTEGER NOT NULL DEFAULT 1, latency_threshold_ms INTEGER NOT NULL DEFAULT 2000,
              fail_threshold INTEGER NOT NULL DEFAULT 2, content_similarity REAL NOT NULL DEFAULT 0.9,
              baseline_json TEXT, consecutive_failures INTEGER NOT NULL DEFAULT 0,
              last_snapshot_json TEXT, last_check_utc TEXT, next_run_epoch REAL, created_utc TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS monitor_checks (
              id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL, ts_epoch REAL NOT NULL,
              up INTEGER NOT NULL, status INTEGER, latency_ms REAL);
            CREATE INDEX IF NOT EXISTS ix_checks ON monitor_checks(target_id, ts_epoch);
            CREATE TABLE IF NOT EXISTS monitor_incidents (
              id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL, key TEXT NOT NULL,
              severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, status TEXT NOT NULL,
              opened_utc TEXT NOT NULL, updated_utc TEXT NOT NULL, resolved_utc TEXT);
            CREATE TABLE IF NOT EXISTS monitor_incident_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL, ts_utc TEXT NOT NULL,
              kind TEXT NOT NULL, detail TEXT);""")

    # -- targets
    def add_target(self, url, interval_seconds=60, latency_threshold_ms=2000, fail_threshold=2, content_similarity=0.9):
        if interval_seconds not in INTERVALS:
            raise ValueError(f"Interval must be one of {', '.join(map(str, INTERVALS))} seconds.")
        latency_threshold_ms = max(50, min(int(latency_threshold_ms), 60000))
        fail_threshold = max(1, min(int(fail_threshold), 10))
        with self._db() as db:
            cur = db.execute("""INSERT INTO monitor_targets (url, interval_seconds, latency_threshold_ms,
                fail_threshold, content_similarity, next_run_epoch, created_utc) VALUES (?,?,?,?,?,?,?)""",
                             (url, interval_seconds, latency_threshold_ms, fail_threshold, content_similarity,
                              time.time(), utc()))
            return cur.lastrowid

    def delete_target(self, tid):
        with self._db() as db:
            ids = [r[0] for r in db.execute("SELECT id FROM monitor_incidents WHERE target_id=?", (tid,))]
            db.executemany("DELETE FROM monitor_incident_events WHERE incident_id=?", [(i,) for i in ids])
            db.execute("DELETE FROM monitor_incidents WHERE target_id=?", (tid,))
            db.execute("DELETE FROM monitor_checks WHERE target_id=?", (tid,))
            return db.execute("DELETE FROM monitor_targets WHERE id=?", (tid,)).rowcount > 0

    def _target(self, db, tid):
        row = db.execute("SELECT * FROM monitor_targets WHERE id=?", (tid,)).fetchone()
        return dict(row) if row else None

    def _lock_for(self, tid):
        with self._guard:
            return self._locks.setdefault(tid, threading.Lock())

    # -- checking
    def run_check(self, tid):
        """Probe once, evaluate, update incidents. Returns (snapshot, active_conditions) or None."""
        with self._lock_for(tid):
            with self._db() as db:
                t = self._target(db, tid)
            if not t:
                return None
            snap = self.probe_fn(t["url"], allow_private=self.allow_private) if self.probe_fn is probe \
                else self.probe_fn(t["url"])
            fails = 0 if snap["up"] else t["consecutive_failures"] + 1
            baseline = json.loads(t["baseline_json"]) if t["baseline_json"] else None
            if baseline is None and snap["up"]:
                baseline = make_baseline(snap)
            conditions = evaluate(snap, baseline or {}, t, fails)
            now = time.time()
            with self._db() as db:
                db.execute("""UPDATE monitor_targets SET baseline_json=?, consecutive_failures=?,
                    last_snapshot_json=?, last_check_utc=?, next_run_epoch=? WHERE id=?""",
                           (json.dumps(baseline) if baseline else None, fails, json.dumps(snap),
                            snap["ts"], now + t["interval_seconds"], tid))
                db.execute("INSERT INTO monitor_checks (target_id, ts_epoch, up, status, latency_ms) VALUES (?,?,?,?,?)",
                           (tid, now, int(snap["up"]), snap["status"], snap["latency_ms"]))
                db.execute("""DELETE FROM monitor_checks WHERE target_id=? AND id NOT IN
                    (SELECT id FROM monitor_checks WHERE target_id=? ORDER BY id DESC LIMIT ?)""",
                           (tid, tid, KEEP_CHECKS))
                self._sync_incidents(db, tid, conditions, snap["up"], fails, t["fail_threshold"])
            return snap, conditions

    def _sync_incidents(self, db, tid, conditions, up, fails, fail_threshold):
        open_rows = {r["key"]: r for r in db.execute(
            "SELECT * FROM monitor_incidents WHERE target_id=? AND status='open'", (tid,))}
        ts = utc()
        for key, (sev, title, detail) in conditions.items():
            row = open_rows.get(key)
            if row is None:
                cur = db.execute("""INSERT INTO monitor_incidents (target_id,key,severity,title,detail,status,
                    opened_utc,updated_utc) VALUES (?,?,?,?,?,'open',?,?)""", (tid, key, sev, title, detail, ts, ts))
                db.execute("INSERT INTO monitor_incident_events (incident_id,ts_utc,kind,detail) VALUES (?,?,?,?)",
                           (cur.lastrowid, ts, "opened", f"{title}: {detail}"))
            else:
                if (row["severity"], row["title"]) != (sev, title):      # worse/better/different: log it
                    db.execute("INSERT INTO monitor_incident_events (incident_id,ts_utc,kind,detail) VALUES (?,?,?,?)",
                               (row["id"], ts, "changed", f"{row['title']} ({row['severity']}) -> {title} ({sev}): {detail}"))
                db.execute("UPDATE monitor_incidents SET severity=?, title=?, detail=?, updated_utc=? WHERE id=?",
                           (sev, title, detail, ts, row["id"]))
        for key, row in open_rows.items():
            if key in conditions:
                continue
            if not up and key != "down":
                continue               # no response this time: cannot judge other conditions, keep them open
            if up is False and fails < fail_threshold:
                continue
            db.execute("UPDATE monitor_incidents SET status='resolved', resolved_utc=?, updated_utc=? WHERE id=?",
                       (ts, ts, row["id"]))
            db.execute("INSERT INTO monitor_incident_events (incident_id,ts_utc,kind,detail) VALUES (?,?,?,?)",
                       (row["id"], ts, "recovered", f"{row['title']} cleared."))

    def accept_baseline(self, tid):
        """Treat what was last observed as the new normal, then re-evaluate."""
        with self._lock_for(tid):
            with self._db() as db:
                t = self._target(db, tid)
                if not t or not t["last_snapshot_json"]:
                    return False
                snap = json.loads(t["last_snapshot_json"])
                if not snap["up"]:
                    return False
                baseline = make_baseline(snap)
                conditions = evaluate(snap, baseline, t, 0)
                db.execute("UPDATE monitor_targets SET baseline_json=? WHERE id=?", (json.dumps(baseline), tid))
                self._sync_incidents(db, tid, conditions, True, 0, t["fail_threshold"])
        return True

    # -- scheduling
    def run_due(self, now=None, pool=None):
        now = time.time() if now is None else now
        with self._db() as db:
            due = [r[0] for r in db.execute(
                "SELECT id FROM monitor_targets WHERE enabled=1 AND next_run_epoch<=?", (now,))]
            db.executemany("UPDATE monitor_targets SET next_run_epoch=? WHERE id=?",
                           [(now + 3600, i) for i in due])      # claim; run_check sets the real next time
        if pool:
            list(pool.map(self.run_check, due))
        else:
            for i in due:
                self.run_check(i)
        return due

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop():
            with ThreadPoolExecutor(max_workers=4) as pool:
                while not self._stop.is_set():
                    try:
                        self.run_due(pool=pool)
                    except Exception:
                        pass
                    self._stop.wait(1.0)
        self._thread = threading.Thread(target=loop, name="webguard-monitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    # -- reading
    def uptime_pct(self, db, tid, window_s=86400):
        row = db.execute("SELECT COUNT(*) n, SUM(up) u FROM monitor_checks WHERE target_id=? AND ts_epoch>=?",
                         (tid, time.time() - window_s)).fetchone()
        return round(100.0 * (row["u"] or 0) / row["n"], 2) if row["n"] else None

    def overview(self):
        with self._db() as db:
            targets = []
            for r in db.execute("SELECT * FROM monitor_targets ORDER BY id"):
                t = dict(r)
                snap = json.loads(t.pop("last_snapshot_json") or "null")
                t.pop("baseline_json", None)
                active = [dict(i) for i in db.execute(
                    "SELECT * FROM monitor_incidents WHERE target_id=? AND status='open' ORDER BY id", (t["id"],))]
                worst = max((SEV_RANK[i["severity"]] for i in active), default=-1)
                t.update(uptime_24h=self.uptime_pct(db, t["id"]), active_incidents=len(active),
                         state=("pending" if snap is None else "down" if any(i["key"] == "down" for i in active)
                                else "alert" if worst >= SEV_RANK["medium"] else "ok"),
                         status=snap and snap["status"], latency_ms=snap and snap["latency_ms"],
                         tls_days=snap and (snap.get("tls") or {}).get("days_remaining"),
                         dns=snap["dns"] if snap else [], missing_headers=[h for h in TRACKED_HEADERS
                                                                          if snap and h not in snap["headers"]],
                         error=snap and snap["error"])
                targets.append(t)
            alerts = [dict(r) for r in db.execute("""SELECT i.*, t.url FROM monitor_incidents i JOIN monitor_targets t
                ON t.id=i.target_id WHERE i.status='open' ORDER BY i.id DESC""")]
            alerts.sort(key=lambda a: -SEV_RANK[a["severity"]])
            recent = [dict(r) for r in db.execute("""SELECT i.*, t.url FROM monitor_incidents i JOIN monitor_targets t
                ON t.id=i.target_id ORDER BY i.id DESC LIMIT 50""")]
        return {"targets": targets, "active_alerts": alerts, "recent_incidents": recent}

    def incidents(self, tid=None, status=None, limit=100):
        q, args = "SELECT * FROM monitor_incidents WHERE 1=1", []
        if tid:
            q += " AND target_id=?"; args.append(tid)
        if status in ("open", "resolved"):
            q += " AND status=?"; args.append(status)
        q += " ORDER BY id DESC LIMIT ?"; args.append(max(1, min(limit, 500)))
        with self._db() as db:
            out = []
            for r in db.execute(q, args):
                i = dict(r)
                i["events"] = [dict(e) for e in db.execute(
                    "SELECT ts_utc, kind, detail FROM monitor_incident_events WHERE incident_id=? ORDER BY id", (i["id"],))]
                out.append(i)
        return out

    def checks(self, tid, limit=120):
        with self._db() as db:
            rows = db.execute("SELECT ts_epoch, up, status, latency_ms FROM monitor_checks WHERE target_id=? "
                              "ORDER BY id DESC LIMIT ?", (tid, max(1, min(limit, 500)))).fetchall()
        return [dict(r) for r in reversed(rows)]


# ------------------------------------------------------------------ Flask routes
def register_routes(app, monitor, validate_url, clean_url):
    """validate_url(url) raises ValueError for non-public hosts (server.public_host)."""
    from flask import jsonify, request

    @app.get("/api/monitor/overview")
    def mon_overview():
        return jsonify(monitor.overview())

    @app.get("/api/monitor/locations")
    def mon_locations():
        """Geolocate the actual DNS IPs in current monitor snapshots."""
        locations = []
        for target in monitor.overview()["targets"]:
            for address in target.get("dns") or []:
                geo = geolocate_public_ip(address)
                locations.append({"target_id": target["id"], "url": target["url"],
                                  "state": target["state"], "http_status": target.get("status"),
                                  "latency_ms": target.get("latency_ms"), **geo})
        return jsonify(locations=locations, checked_utc=utc(),
                       note="Approximate IP geography; CDN/hosting edge locations may differ from origin. "
                            "Only public DNS IPs are sent to ipwho.is for lookup. Results are cached for 24 hours.")

    @app.post("/api/monitor/targets")
    def mon_add():
        body = request.get_json(silent=True) or {}
        if body.get("authorized") is not True:
            return jsonify(error="Confirm you own the website or have explicit permission to monitor it."), 400
        try:
            url = clean_url(body.get("url", ""))
            validate_url(url)
            tid = monitor.add_target(url, int(body.get("interval_seconds", 60)),
                                     int(body.get("latency_threshold_ms", 2000)))
        except (ValueError, TypeError) as exc:
            return jsonify(error=str(exc)), 400
        monitor.start()
        return jsonify(id=tid), 201

    @app.delete("/api/monitor/targets/<int:tid>")
    def mon_delete(tid):
        return (jsonify(deleted=True), 200) if monitor.delete_target(tid) else (jsonify(error="Not found."), 404)

    @app.post("/api/monitor/targets/<int:tid>/check")
    def mon_check(tid):
        res = monitor.run_check(tid)
        if res is None:
            return jsonify(error="Not found."), 404
        snap, cond = res
        return jsonify(snapshot=snap, conditions={k: {"severity": v[0], "title": v[1], "detail": v[2]} for k, v in cond.items()})

    @app.post("/api/monitor/targets/<int:tid>/baseline")
    def mon_baseline(tid):
        return (jsonify(accepted=True), 200) if monitor.accept_baseline(tid) else \
            (jsonify(error="No successful observation to accept yet."), 400)

    @app.get("/api/monitor/targets/<int:tid>/checks")
    def mon_checks(tid):
        return jsonify(checks=monitor.checks(tid))

    @app.get("/api/monitor/incidents")
    def mon_incidents():
        tid = request.args.get("target_id", type=int)
        return jsonify(incidents=monitor.incidents(tid, request.args.get("status"), request.args.get("limit", 100, type=int)))

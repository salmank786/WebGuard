# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Tests for monitor.py. A local HTTP(S) server whose behaviour the tests change; no real website is contacted."""
import datetime, os, shutil, ssl, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, ".")
import monitor as M

STATE = {}
GOOD_HEADERS = {"Content-Security-Policy": "default-src 'self'", "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}
BODY_A = "<html><body>" + " ".join(f"alpha{i}" for i in range(200)) + "</body></html>"
BODY_B = "<html><body>" + " ".join(f"zulu{i}" for i in range(200)) + "</body></html>"


def reset():
    STATE.clear()
    STATE.update(status=200, delay=0, headers=dict(GOOD_HEADERS), body=BODY_A)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        time.sleep(STATE["delay"])
        self.send_response(STATE["status"])
        self.send_header("Content-Type", "text/html")
        for k, v in STATE["headers"].items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(STATE["body"].encode())


def serve(ctx=None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def selfsigned(days):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import ipaddress
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=60))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    cf, kf = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(cf, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kf, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cf, kf)
    return ctx, d


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = serve()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/"
        cls.tmp = tempfile.mkdtemp()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        reset()
        self.mon = M.Monitor(os.path.join(self.tmp, f"{self.id()}.db"), allow_private=True)
        self.tid = self.mon.add_target(self.url, 30, latency_threshold_ms=200, fail_threshold=2)

    def keys(self, status="open"):
        return sorted(i["key"] for i in self.mon.incidents(self.tid, status))

    def check(self):
        return self.mon.run_check(self.tid)


class TestConditions(Base):
    def test_healthy_site_records_observation(self):
        snap, cond = self.check()
        self.assertTrue(snap["up"]); self.assertEqual(snap["status"], 200)
        self.assertGreater(snap["latency_ms"], 0); self.assertEqual(snap["dns"], ["127.0.0.1"])
        self.assertEqual(len(snap["headers"]), 6); self.assertIsNotNone(snap["content_hash"])
        self.assertEqual(cond, {}); self.assertEqual(self.keys(), [])

    def test_http_status_changes_open_and_recover(self):
        self.check()
        for code, sev in ((403, "medium"), (404, "medium"), (500, "high")):
            STATE["status"] = code; self.check()
            inc = [i for i in self.mon.incidents(self.tid, "open") if i["key"] == "http_status"]
            self.assertEqual(len(inc), 1); self.assertEqual(inc[0]["title"], f"HTTP {code}"); self.assertEqual(inc[0]["severity"], sev)
        STATE["status"] = 200; self.check()
        self.assertEqual(self.keys(), [])
        inc = self.mon.incidents(self.tid, "resolved")[0]
        kinds = [e["kind"] for e in inc["events"]]
        self.assertEqual(kinds[0], "opened"); self.assertEqual(kinds[-1], "recovered")
        self.assertEqual(kinds.count("changed"), 2)          # 403 -> 404 -> 500, one incident

    def test_redirect_is_not_followed_and_reported_as_status_change(self):
        self.check()
        STATE["status"] = 301; self.check()
        self.assertEqual(self.keys(), ["http_status"])

    def test_slow_response(self):
        self.check(); STATE["delay"] = 0.45; self.check()
        self.assertEqual(self.keys(), ["slow"])
        STATE["delay"] = 0; self.check()
        self.assertEqual(self.keys(), [])

    def test_headers_removed_changed_missing(self):
        base = {k: v for k, v in GOOD_HEADERS.items() if k != "Permissions-Policy"}   # never present
        STATE["headers"] = dict(base); self.check()
        self.assertEqual(self.keys(), ["headers_missing"])          # persistent hardening gap
        h = dict(base); del h["Content-Security-Policy"]; h["Referrer-Policy"] = "origin"
        STATE["headers"] = h; self.check()
        self.assertEqual(self.keys(), ["headers_changed", "headers_missing", "headers_removed"])
        STATE["headers"] = dict(base); self.check()
        self.assertEqual(self.keys(), ["headers_missing"])          # removed/changed recovered

    def test_content_change_threshold_and_accept_baseline(self):
        self.check()
        STATE["body"] = BODY_A.replace("alpha7 ", "alpha7x "); self.check()
        self.assertEqual(self.keys(), [], "a tiny edit must not alert")
        STATE["body"] = BODY_B; self.check()
        self.assertEqual(self.keys(), ["content_changed"])
        self.assertTrue(self.mon.accept_baseline(self.tid))
        self.assertEqual(self.keys(), []); self.check(); self.assertEqual(self.keys(), [])

    def test_dns_change(self):
        calls = {"ips": ["127.0.0.1"]}
        self.mon.probe_fn = lambda u: M.probe(u, resolver=lambda h, p: list(calls["ips"]), allow_private=True)
        self.check(); calls["ips"] = ["127.0.0.1", "127.0.0.2"]; self.check()
        self.assertEqual(self.keys(), ["dns_changed"])
        calls["ips"] = ["127.0.0.1"]; self.check(); self.assertEqual(self.keys(), [])


class TestAvailability(Base):
    def test_down_needs_consecutive_failures_then_recovers(self):
        self.check()
        self.srv.shutdown(); self.srv.server_close()
        self.check(); self.assertEqual(self.keys(), [], "one failure is not an outage (fail_threshold=2)")
        self.check(); self.assertEqual(self.keys(), ["down"])
        self.assertEqual(self.mon.overview()["targets"][0]["state"], "down")
        type(self).srv = serve_on(self.srv.server_address[1])
        self.check(); self.assertEqual(self.keys(), [])
        inc = self.mon.incidents(self.tid, "resolved")[0]
        self.assertEqual([e["kind"] for e in inc["events"]], ["opened", "recovered"])

    def test_other_incidents_stay_open_during_outage(self):
        self.check(); STATE["status"] = 500; self.check()
        self.srv.shutdown(); self.srv.server_close()
        self.check(); self.check()
        self.assertEqual(self.keys(), ["down", "http_status"])
        type(self).srv = serve_on(self.srv.server_address[1])

    def test_uptime_percentage_and_pruning(self):
        for _ in range(3): self.check()
        with self.mon._db() as db:
            db.execute("INSERT INTO monitor_checks (target_id, ts_epoch, up) VALUES (?,?,0)", (self.tid, time.time()))
            self.assertEqual(self.mon.uptime_pct(db, self.tid), 75.0)
        old = M.KEEP_CHECKS; M.KEEP_CHECKS = 2
        try:
            self.check()
            with self.mon._db() as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM monitor_checks").fetchone()[0], 2)
        finally:
            M.KEEP_CHECKS = old


def serve_on(port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TestTLS(Base):
    def test_injected_expiry_levels(self):
        fake = {"days_remaining": 90, "sha256_fingerprint": "aa", "chain_trusted": True, "hostname_match": True,
                "grade": "A", "tls_version": "TLSv1.3", "chain_error": "", "findings": []}
        cur = dict(fake)
        url = "https://example.test/"
        self.mon.probe_fn = lambda u: {**M.probe(self.url, allow_private=True, tls_fn=False), "url": url,
                                       "tls": dict(cur)}
        self.check(); self.assertEqual(self.keys(), [])
        for days, sev in ((25, "medium"), (10, "high"), (-3, "critical")):
            cur["days_remaining"] = days; self.check()
            inc = [i for i in self.mon.incidents(self.tid, "open") if i["key"] == "tls_expiry"]
            self.assertEqual(inc[0]["severity"], sev)
        cur["days_remaining"] = 90; cur["sha256_fingerprint"] = "bb"; self.check()
        self.assertEqual(self.keys(), ["tls_changed"])       # renewal: expiry recovered, replacement noted
        cur["chain_trusted"] = False; cur["chain_error"] = "self-signed"; self.check()
        self.assertIn("tls_trust", self.keys())

    def test_real_tls_handshake_against_local_self_signed_server(self):
        ctx, d = selfsigned(days=10)
        srv = serve(ctx)
        try:
            url = f"https://127.0.0.1:{srv.server_address[1]}/"
            import requests
            real_get = requests.get
            requests.get = lambda u, **k: real_get(u, verify=False, **k)
            try:
                snap = M.probe(url, allow_private=True)
            finally:
                requests.get = real_get
            self.assertTrue(snap["up"], snap["error"])
            self.assertIn(snap["tls"]["days_remaining"], (9, 10))
            self.assertFalse(snap["tls"]["chain_trusted"])
            tid = self.mon.add_target(url, 30)
            self.mon.probe_fn = lambda u: snap
            self.mon.run_check(tid)
            keys = sorted(i["key"] for i in self.mon.incidents(tid, "open"))
            self.assertIn("tls_expiry", keys); self.assertIn("tls_trust", keys)
        finally:
            srv.shutdown(); shutil.rmtree(d, ignore_errors=True)


class TestSafetyAndScheduling(Base):
    def test_probe_blocks_private_addresses_by_default(self):
        snap = M.probe(self.url)               # allow_private defaults to False
        self.assertFalse(snap["up"]); self.assertIn("Blocked", snap["error"])

    def test_probe_reports_dns_failure_as_data(self):
        snap = M.probe("http://nonexistent.invalid/", resolver=lambda h, p: (_ for _ in ()).throw(OSError("nope")))
        self.assertFalse(snap["up"]); self.assertIn("DNS lookup failed", snap["error"])

    def test_interval_validation(self):
        with self.assertRaises(ValueError): self.mon.add_target(self.url, 7)

    def test_run_due_only_runs_due_targets(self):
        t2 = self.mon.add_target(self.url, 3600)
        with self.mon._db() as db:
            db.execute("UPDATE monitor_targets SET next_run_epoch=? WHERE id=?", (time.time() + 999, t2))
        ran = self.mon.run_due()
        self.assertEqual(ran, [self.tid])
        self.assertEqual(self.mon.run_due(), [], "not due again until the interval has passed")

    def test_background_thread_runs_checks(self):
        self.mon.start()
        try:
            for _ in range(50):
                if self.mon.overview()["targets"][0]["last_check_utc"]: break
                time.sleep(0.1)
        finally:
            self.mon.stop()
        self.assertEqual(self.mon.overview()["targets"][0]["state"], "ok")


class TestApi(Base):
    def setUp(self):
        super().setUp()
        from flask import Flask
        self.app = Flask("t")
        from server import clean_url, public_host
        M.register_routes(self.app, self.mon, public_host, clean_url)
        self.c = self.app.test_client()

    def test_requires_authorisation_and_blocks_private(self):
        self.assertEqual(self.c.post("/api/monitor/targets", json={"url": self.url}).status_code, 400)
        r = self.c.post("/api/monitor/targets", json={"url": self.url, "authorized": True})
        self.assertEqual(r.status_code, 400); self.assertIn("Private", r.get_json()["error"])
        r = self.c.post("/api/monitor/targets", json={"url": "ftp://x", "authorized": True})
        self.assertEqual(r.status_code, 400)

    def test_full_flow(self):
        o = self.c.get("/api/monitor/overview").get_json()
        self.assertEqual(len(o["targets"]), 1); self.assertEqual(o["targets"][0]["state"], "pending")
        r = self.c.post(f"/api/monitor/targets/{self.tid}/check").get_json()
        self.assertTrue(r["snapshot"]["up"])
        STATE["status"] = 500
        self.c.post(f"/api/monitor/targets/{self.tid}/check")
        o = self.c.get("/api/monitor/overview").get_json()
        self.assertEqual(o["targets"][0]["state"], "alert"); self.assertEqual(o["active_alerts"][0]["title"], "HTTP 500")
        inc = self.c.get(f"/api/monitor/incidents?target_id={self.tid}&status=open").get_json()["incidents"]
        self.assertEqual(inc[0]["events"][0]["kind"], "opened")
        self.assertEqual(len(self.c.get(f"/api/monitor/targets/{self.tid}/checks").get_json()["checks"]), 2)
        self.assertEqual(self.c.post(f"/api/monitor/targets/{self.tid}/baseline").status_code, 200)
        self.assertEqual(self.c.delete(f"/api/monitor/targets/{self.tid}").status_code, 200)
        self.assertEqual(self.c.delete(f"/api/monitor/targets/{self.tid}").status_code, 404)
        self.assertEqual(self.c.post(f"/api/monitor/targets/{self.tid}/check").status_code, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""6.0.0: Threat Intelligence Engine logic, with fake provider answers (no network)."""
import tempfile
import unittest
from collections import Counter
from pathlib import Path

import ti_engine as t

KEYS = {"ABUSEIPDB_API_KEY": "a" * 32, "VIRUSTOTAL_API_KEY": "b" * 32, "OTX_API_KEY": "c" * 32}
FEED = {"ips": {"185.3.0.13": {"source": "Feodo Tracker", "category": "QakBot", "updated_utc": "2026-12-20 00:20:50 UTC"}},
        "hosts": {"bad.example.net": {"source": "URLhaus", "category": "malware_download", "updated_utc": "2026-12-20 00:20:50 UTC"}},
        "updated_utc": "2026-12-20 00:20:50 UTC"}


class Clock:
    def __init__(self): self.now = 1_800_000_000.0
    def __call__(self): return self.now


def make(fetch, env=KEYS, **kw):
    return t.Enricher(fetch=fetch, clock=kw.pop("clock", Clock()), root=Path(tempfile.mkdtemp()), env=env, start_thread=False)


def drain(e):
    while e.step(sleep=lambda s: None):
        pass


class Parsers(unittest.TestCase):
    def test_abuseipdb_thresholds(self):
        self.assertEqual(t.parse_abuseipdb({"data": {"abuseConfidenceScore": 97, "totalReports": 5}})["strength"], "strong")
        self.assertEqual(t.parse_abuseipdb({"data": {"abuseConfidenceScore": 40}})["strength"], "weak")
        self.assertEqual(t.parse_abuseipdb({"data": {"abuseConfidenceScore": 3}})["verdict"], "clean")

    def test_virustotal_thresholds(self):
        mk = lambda m, s: {"data": {"attributes": {"last_analysis_stats": {"malicious": m, "suspicious": s, "harmless": 60, "undetected": 20}}}}
        self.assertEqual(t.parse_virustotal(mk(6, 0))["strength"], "strong")
        self.assertEqual(t.parse_virustotal(mk(2, 0))["strength"], "weak")
        self.assertEqual(t.parse_virustotal(mk(0, 0))["verdict"], "clean")

    def test_otx(self):
        self.assertEqual(t.parse_otx({"pulse_info": {"count": 4}})["strength"], "weak")
        self.assertEqual(t.parse_otx({})["verdict"], "clean")


class Labels(unittest.TestCase):
    def sig(self, verdict, strength): return {"source": "x", "verdict": verdict, "strength": strength, "detail": ""}

    def test_feed_listing_confirms(self):
        self.assertEqual(t.label_signals([self.sig("listed", "strong")])[0], "confirmed")

    def test_two_strong_confirm(self):
        self.assertEqual(t.label_signals([self.sig("high", "strong"), self.sig("high", "strong")])[0], "confirmed")

    def test_one_strong_or_weak_is_only_suspicious(self):
        self.assertEqual(t.label_signals([self.sig("high", "strong")])[0], "suspicious")
        self.assertEqual(t.label_signals([self.sig("medium", "weak")])[0], "suspicious")

    def test_clean_and_unverified(self):
        self.assertEqual(t.label_signals([self.sig("clean", "none")])[0], "clear")
        self.assertEqual(t.label_signals([])[0], "unverified")
        self.assertEqual(t.label_signals([self.sig("error", "none")])[0], "unverified")

    def test_scores_follow_the_documented_rule(self):
        self.assertEqual(t.label_signals([self.sig("listed", "strong")])[1], 80)
        self.assertEqual(t.label_signals([self.sig("medium", "weak")])[1], 10)
        self.assertEqual(t.label_signals([self.sig("high", "strong")])[1], 25)
        self.assertEqual(t.label_signals([self.sig("high", "strong"), self.sig("high", "strong")])[1], 80)

    def test_score_is_capped(self):
        self.assertLessEqual(t.label_signals([self.sig("listed", "strong")] + [self.sig("high", "strong")] * 3)[1], 100)


class Safety(unittest.TestCase):
    def test_private_and_bad_values_are_never_looked_up(self):
        for bad in ("10.0.0.1", "192.168.1.5", "127.0.0.1", "::1", "not-an-ip", "8.8.8.8/../x"):
            self.assertIsNone(t.public_ip(bad), bad)
        self.assertEqual(t.public_ip("8.8.8.8"), "8.8.8.8")
        for bad in ("localhost", "a b.com", "evil.com/../x", "1.2.3.4", "x", "http://a.com"):
            self.assertIsNone(t.clean_domain(bad), bad)
        self.assertEqual(t.clean_domain("CDN.Example.com."), "cdn.example.com")

    def test_request_urls_use_fixed_hosts_only(self):
        for pid, kind, val in (("abuseipdb", "ip", "8.8.8.8"), ("virustotal", "domain", "example.com"), ("otx", "ip", "8.8.8.8"), ("otx", "domain", "example.com")):
            url, headers, params = t.request_for(pid, kind, val, "k" * 20)
            self.assertRegex(url, r"^https://(api\.abuseipdb\.com|www\.virustotal\.com|otx\.alienvault\.com)/")

    def test_bad_key_text_is_refused(self):
        key, problem = t.read_key("virustotal", env={"VIRUSTOTAL_API_KEY": "has space/../x"}, root=Path(tempfile.mkdtemp()))
        self.assertEqual((key, problem), ("", "key looks wrong"))

    def test_key_file_comments_skipped(self):
        d = Path(tempfile.mkdtemp()); (d / "otx_key.txt").write_text("# help\n\n" + "z" * 24 + "\n")
        self.assertEqual(t.read_key("otx", env={}, root=d), ("z" * 24, None))

    def test_no_keys_means_no_lookups(self):
        calls = []
        e = make(lambda *a: calls.append(a) or {}, env={})
        self.assertFalse(e.request("ip", "8.8.8.8"))
        drain(e)
        self.assertEqual(calls, [])


class Enrichment(unittest.TestCase):
    def fake(self, pid, kind, value, key):
        return {"abuseipdb": {"data": {"abuseConfidenceScore": 97, "totalReports": 9}},
                "virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 0, "harmless": 50, "undetected": 20}}}},
                "otx": {"pulse_info": {"count": 3}}}[pid]

    def test_lookup_then_label(self):
        e = make(self.fake)
        hits = {"203.0.113.9": {"count": 5, "severity": "high", "types": Counter({"sql_injection": 5}), "last_ts": 1, "sites": {"s"}, "ok200": 0}}
        self.assertEqual(t.build_detections(hits, {}, FEED, e), [])      # documentation address: not public, never looked up
        hits = {"8.8.4.4": hits["203.0.113.9"]}
        first = t.build_detections(hits, {}, FEED, e)[0]
        self.assertTrue(first["pending"])
        drain(e)
        done = t.build_detections(hits, {}, FEED, e)[0]
        self.assertFalse(done["pending"])
        self.assertEqual(done["label"], "confirmed")                 # AbuseIPDB and VirusTotal both strong
        self.assertEqual({s["source"] for s in done["signals"]}, {"AbuseIPDB", "VirusTotal", "AlienVault OTX"})
        self.assertTrue(all(s["updated_utc"] for s in done["signals"]))
        self.assertIn("T1190", done["techniques"])

    def test_feed_listing_alone_confirms_and_shows_source_and_time(self):
        e = make(self.fake, env={})
        d = t.build_detections({"185.3.0.13": {"count": 420, "severity": "high", "types": Counter({"sensitive_file_probe": 3}), "last_ts": 1, "sites": set(), "ok200": 3}}, {}, FEED, e)[0]
        self.assertEqual(d["label"], "confirmed")
        self.assertEqual(d["signals"][0]["source"], "Feodo Tracker")
        self.assertEqual(d["signals"][0]["updated_utc"], "2026-12-20 00:20:50 UTC")
        self.assertIn("T1552.001", d["techniques"])

    def test_domain_from_scan_matches_urlhaus_host(self):
        e = make(self.fake, env={})
        d = t.build_detections({}, {"bad.example.net": {"sites": {"https://a.example"}, "pages": 2, "scripts": 3}, "cdn.fine.example": {"sites": {"https://a.example"}, "pages": 5, "scripts": 1}}, FEED, e)
        self.assertEqual([x["indicator"] for x in d], ["bad.example.net", "cdn.fine.example"])
        self.assertEqual(d[0]["label"], "confirmed"); self.assertEqual(d[1]["label"], "unverified")

    def test_daily_budget_stops_lookups(self):
        e = make(self.fake)
        t.PROVIDERS["abuseipdb"]["daily"], old = 1, t.PROVIDERS["abuseipdb"]["daily"]
        try:
            e.request("ip", "8.8.8.8"); e.request("ip", "8.8.4.4"); drain(e)
            self.assertIsNotNone(e.cached("abuseipdb", "8.8.8.8")); self.assertIsNone(e.cached("abuseipdb", "8.8.4.4"))
        finally:
            t.PROVIDERS["abuseipdb"]["daily"] = old

    def test_rejected_key_pauses_provider(self):
        def deny(pid, kind, value, key): raise PermissionError("key rejected")
        e = make(deny); e.request("ip", "8.8.8.8"); drain(e)
        st = {p["id"]: p["state"] for p in e.status()}
        self.assertEqual(st["abuseipdb"], "problem")

    def test_errors_are_cached_briefly_and_do_not_crash(self):
        def boom(*a): raise RuntimeError("rate limited")
        e = make(boom); e.request("ip", "8.8.8.8"); drain(e)
        hit = e.cached("otx", "8.8.8.8")
        self.assertEqual(hit["sig"]["verdict"], "error")


class Matrix(unittest.TestCase):
    def test_counts_and_evidence(self):
        now = 1_800_000_000
        ev = [{"ts": now - 60, "ip": "185.3.0.13", "path": "/.env", "status": 200, "types": ["sensitive_file_probe"]},
              {"ts": now - 70, "ip": "185.3.0.13", "path": "/.env", "status": 404, "types": ["sensitive_file_probe"]},
              {"ts": now - 90000, "ip": "1.1.1.1", "path": "/old", "status": 404, "types": ["scanner_tool"]},
              {"ts": now - 30, "ip": "8.8.4.4", "path": "/wp-login.php", "status": 401, "types": ["brute_force"]}]
        m = t.attack_matrix(ev, [], now, label_of=lambda ip: "confirmed" if ip == "185.3.0.13" else None)
        by = {x["id"]: x for x in m["techniques"]}
        self.assertEqual(by["T1552.001"]["count"], 2); self.assertEqual(by["T1552.001"]["answered_ok"], 1)
        self.assertEqual(by["T1595"]["count"], 0)                     # older than 24 hours
        self.assertEqual(by["T1110"]["count"], 1)
        self.assertEqual(by["T1552.001"]["top_ips"][0]["label"], "confirmed")
        self.assertIn("not proof", m["note"])
        self.assertEqual(len(m["tactics"]), 14)

    def test_malicious_third_party_domain_maps_to_drive_by(self):
        m = t.attack_matrix([], [{"type": "Domain", "label": "confirmed", "indicator": "bad.example.net"}], 1_800_000_000)
        self.assertEqual({x["id"]: x for x in m["techniques"]}["T1189"]["count"], 1)


class Feed(unittest.TestCase):
    def test_feed_index(self):
        idx = t.feed_index({"updated_utc": "u", "records": [{"type": "IPv4", "indicator": "185.3.0.13", "source": "Feodo Tracker", "category": "QakBot"},
                                                          {"type": "URL", "indicator": "http://Bad.Example.net/x.exe", "source": "URLhaus", "category": "malware_download"},
                                                          {"type": "URL", "indicator": "http://1.2.3.4/x", "source": "URLhaus"}, {"type": "CVE", "indicator": "CVE-1"}]})
        self.assertIn("185.3.0.13", idx["ips"]); self.assertIn("bad.example.net", idx["hosts"]); self.assertEqual(len(idx["hosts"]), 1)


if __name__ == "__main__":
    unittest.main()

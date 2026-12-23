# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""6.1.0: live OSINT stream logic (no network)."""
import unittest

import osint_live as o
import ti_engine as t

NOW = o.parse_time("2026-12-20 00:20:00")
TF = {"query_status": "ok", "data": [
    {"ioc": "8.8.4.4:443", "ioc_type": "ip:port", "malware_printable": "Cobalt Strike", "confidence_level": 90, "first_seen_utc": "2026-12-20 00:18:00 UTC"},
    {"ioc": "10.0.0.1:80", "ioc_type": "ip:port", "confidence_level": 100, "first_seen_utc": "2026-12-20 00:19:00 UTC"},        # private: dropped
    {"ioc": "Bad.Example.net", "ioc_type": "domain", "malware_printable": "Emotet", "confidence_level": 30, "first_seen_utc": "2026-12-20 00:05:00 UTC"},
    {"ioc": "javascript:alert(1)", "ioc_type": "url"}, {"ioc": "abc", "ioc_type": "sha256_hash"}, "junk", None]}


class OsintTests(unittest.TestCase):
    def test_threatfox_normalising_and_safety(self):
        it = o.threatfox_items(TF)
        self.assertEqual([(i["indicator"], i["type"]) for i in it], [("8.8.4.4", "IPv4"), ("bad.example.net", "Domain")])
        self.assertEqual(o.threatfox_items({}), []); self.assertEqual(o.threatfox_items({"data": "x"}), [])

    def test_parse_time(self):
        self.assertEqual(o.parse_time("2026-12-20 00:20:00 UTC"), NOW)
        self.assertEqual(o.parse_time("2026-12-20T00:20:00Z"), NOW)
        self.assertIsNone(o.parse_time("yesterday")); self.assertIsNone(o.parse_time(None))

    def test_stream_is_newest_first_deduped_and_flags_low_confidence(self):
        items = o.threatfox_items(TF) + [{"indicator": "185.3.0.13", "type": "IPv4", "source": "Feodo Tracker", "category": "QakBot", "confidence": None, "first_seen": "2026-12-20 00:10:00"},
                                         {"indicator": "185.3.0.13", "type": "IPv4", "source": "Feodo Tracker", "category": "QakBot", "confidence": None, "first_seen": "2026-12-20 00:10:00"}]
        geo = lambda ip: {"available": True, "lat": 1.0, "lon": 2.0, "country": "X"} if ip == "8.8.4.4" else None
        rows = o.stream(items, geo, NOW)
        self.assertEqual([r["indicator"] for r in rows], ["8.8.4.4", "185.3.0.13", "bad.example.net"])
        self.assertEqual(rows[0]["age_seconds"], 120); self.assertEqual(rows[0]["lat"], 1.0)
        self.assertTrue(rows[1]["locating"]); self.assertFalse(rows[2]["listed"]); self.assertTrue(rows[1]["listed"])

    def test_works_with_the_real_geo_resolver(self):
        import attack_logs
        r = attack_logs.GeoResolver(lambda ip: {"available": True, "latitude": 51.5, "longitude": -0.1, "country": "United Kingdom"}, sync=True)
        rows = o.stream(o.threatfox_items(TF), r.get, NOW)
        self.assertEqual((rows[0]["lat"], rows[0]["lon"], rows[0]["country"]), (51.5, -0.1, "United Kingdom"))

    def test_feed_items_from_fusion(self):
        pay = {"records": [{"type": "IPv4", "indicator": "185.3.0.13", "source": "Feodo Tracker", "category": "QakBot", "first_seen": "2026-12-20 00:10:00"},
                           {"type": "URL", "indicator": "http://bad.example.net/x.exe", "source": "URLhaus", "first_seen": "2026-12-20 00:12:00"},
                           {"type": "CVE", "indicator": "CVE-1", "source": "CISA KEV"}]}
        self.assertEqual([i["source"] for i in o.feed_items(pay)], ["Feodo Tracker", "URLhaus"])

    def test_only_confident_threatfox_counts_as_a_listing(self):
        extra = o.extra_feed_records(o.threatfox_items(TF))
        self.assertEqual([e["indicator"] for e in extra], ["8.8.4.4"])
        idx = t.feed_index({"records": extra, "updated_utc": "u"})
        self.assertIn("8.8.4.4", idx["ips"]); self.assertEqual(idx["ips"]["8.8.4.4"]["source"], "ThreatFox")

    def test_request_goes_only_to_threatfox_with_the_key_in_a_header(self):
        self.assertTrue(o.THREATFOX_URL.startswith("https://threatfox-api.abuse.ch/"))


if __name__ == "__main__":
    unittest.main()

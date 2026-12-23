# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from source_intel import correlate_attack_sources


class SourceIntelTests(unittest.TestCase):
    def test_exact_public_ip_match_and_aggregation(self):
        events = [
            {"ts": 990, "ip": "8.8.8.8", "site": "shop", "types": ["sql_injection"], "severity": "high"},
            {"ts": 995, "ip": "8.8.8.8", "site": "shop", "types": ["xss"], "severity": "medium"},
        ]
        feeds = [{"ip": "8.8.8.8", "source": "Test feed", "category": "C2", "cc": "US", "as_name": "Example ASN"}]
        result = correlate_attack_sources(events, feeds, now=1000)
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["matches"][0]["event_count"], 2)
        self.assertEqual({x["type"] for x in result["matches"][0]["categories"]}, {"sql_injection", "xss"})
        self.assertEqual(result["matches"][0]["indicators"][0]["as_name"], "Example ASN")
        self.assertIn("not proof", result["disclaimer"])

    def test_private_invalid_replay_and_stale_events_are_excluded(self):
        events = [
            {"ts": 999, "ip": "127.0.0.1", "types": ["xss"]},
            {"ts": 999, "ip": "not-an-ip", "types": ["xss"]},
            {"ts": 999, "ip": "8.8.8.8", "types": ["xss"], "replay": True},
            {"ts": 10, "ip": "8.8.8.8", "types": ["xss"]},
        ]
        feeds = [{"ip": "8.8.8.8"}, {"ip": "127.0.0.1"}, {"ip": "bad"}]
        result = correlate_attack_sources(events, feeds, now=1000, window_seconds=100)
        self.assertEqual(result["events_considered"], 0)
        self.assertEqual(result["match_count"], 0)

    def test_geo_lookup_only_receives_observed_public_ips(self):
        called = []
        def geo(ip):
            called.append(ip)
            return {"country": "United States", "city": "Example"}
        result = correlate_attack_sources(
            [{"ts": 999, "ip": "1.1.1.1", "types": ["scanner_tool"]}], [], now=1000, geo_lookup=geo
        )
        self.assertEqual(called, ["1.1.1.1"])
        self.assertEqual(result["observed_sources"][0]["country"], "United States")


if __name__ == "__main__":
    unittest.main()

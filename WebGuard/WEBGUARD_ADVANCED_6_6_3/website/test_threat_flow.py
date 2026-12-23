# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Tests for the live threat flow map data (WebGuard 3.13). No network: feed collection is mocked."""
import sys, time, unittest
from unittest import mock
sys.path.insert(0, '.')
import threat_flow as F
import threat_intel as T


class FlowBuildTests(unittest.TestCase):
    def test_balanced_bounded_and_complete_fields(self):
        d = F.build(T.demo_records())
        self.assertLessEqual(d['shown'], F.MAX_THREATS)
        self.assertGreater(d['shown'], 0)
        per_hub = {}
        for t in d['threats']:
            self.assertEqual(set(t), {'ip', 'cc', 'country', 'category', 'source', 'lat', 'lon', 'exact', 'dest', 'dest_cc', 'dest_country'})
            self.assertTrue(-90 <= t['lat'] <= 90 and -180 <= t['lon'] <= 180)
            self.assertTrue(0 <= t['dest'] < len(F.HUBS))
            self.assertNotEqual(t['cc'], t['dest_cc'])
            h = F.nearest_hub(t['lat'], t['lon'])
            per_hub[h] = per_hub.get(h, 0) + 1
        self.assertTrue(all(n <= F.PER_REGION for n in per_hub.values()))

    def test_deterministic_between_refreshes(self):
        recs = T.demo_records()
        self.assertEqual(F.build(recs)['threats'], F.build(list(reversed(recs)))['threats'])

    def test_exact_coordinates_kept_and_centre_marked_approximate(self):
        recs = [{'ip': '8.8.8.8', 'cc': 'US', 'category': 'x', 'source': 's', 'lat': 37.4, 'lon': -122.1},
                {'ip': '9.9.9.9', 'cc': 'DE', 'category': 'y', 'source': 's', 'lat': None, 'lon': None}]
        by_ip = {t['ip']: t for t in F.build(recs)['threats']}
        self.assertTrue(by_ip['8.8.8.8']['exact'] and by_ip['8.8.8.8']['lat'] == 37.4)
        self.assertFalse(by_ip['9.9.9.9']['exact'])
        self.assertLess(abs(by_ip['9.9.9.9']['lon'] - F.COUNTRY_CENTRES['DE'][1]), 3.5)

    def test_unknown_country_and_missing_ip_are_skipped(self):
        recs = [{'ip': '1.1.1.1', 'cc': 'ZZ', 'category': 'x', 'source': 's', 'lat': None, 'lon': None},
                {'ip': '', 'cc': 'US', 'category': 'x', 'source': 's', 'lat': None, 'lon': None}]
        self.assertEqual(F.build(recs)['shown'], 0)

    def test_feed_text_is_passed_through_as_data_not_markup(self):
        recs = [{'ip': '5.6.7.8', 'cc': 'US', 'category': '<script>alert(1)</script>', 'source': 's', 'lat': None, 'lon': None}]
        self.assertEqual(F.build(recs)['threats'][0]['category'], '<script>alert(1)</script>')   # the browser uses textContent

    def test_every_hub_and_centre_is_on_the_map(self):
        for h in F.HUBS:
            self.assertTrue(-90 <= h['lat'] <= 90 and -180 <= h['lon'] <= 180)
        for cc, (la, lo) in F.COUNTRY_CENTRES.items():
            self.assertEqual(len(cc), 2)
            self.assertTrue(-90 <= la <= 90 and -180 <= lo <= 180)


class FlowRouteTests(unittest.TestCase):
    def setUp(self):
        import server
        self.server = server
        server.THREAT_RECORDS.update({'key': None, 'expires': 0, 'records': [], 'notes': []})
        self.c = server.app.test_client()

    def test_route_returns_payload_and_uses_cache(self):
        with mock.patch.object(self.server.threat_intel_mod, 'collect', return_value=(T.demo_records(), ['note'])) as col:
            d = self.c.get('/api/threat-intel/flow').get_json()
            self.c.get('/api/threat-intel/flow')
        self.assertEqual(col.call_count, 1)
        self.assertGreater(d['shown'], 0)
        self.assertIn('not observed attacks', d['note'])
        self.assertEqual(d['notes'], ['note'])

    def test_route_reports_503_when_feeds_are_down(self):
        with mock.patch.object(self.server.threat_intel_mod, 'collect', return_value=([], ['down'])):
            r = self.c.get('/api/threat-intel/flow')
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.get_json()['notes'], ['down'])


if __name__ == '__main__':
    unittest.main()

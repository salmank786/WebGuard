# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from incident_queue import build_queue, summarize, site_key

T = [{'id': 1, 'url': 'https://shop.example.org/'}, {'id': 2, 'url': 'https://blog.example.org'}]


def mon(tid, key, sev, title='t'):
    return {'id': tid * 10, 'target_id': tid, 'key': key, 'severity': sev, 'title': title, 'detail': 'd', 'opened_utc': '2026-11-28T10:00:00Z'}


class QueueTests(unittest.TestCase):
    def test_site_key(self):
        self.assertEqual(site_key('https://Shop.Example.org:8443/x'), 'shop.example.org')
        self.assertEqual(site_key('shop.example.org'), 'shop.example.org')

    def test_ranking_by_severity(self):
        q = build_queue([mon(1, 'slow', 'medium'), mon(2, 'tls_expiry', 'critical')], T, [], [])
        self.assertEqual([i['site'] for i in q], ['blog.example.org', 'shop.example.org'])
        self.assertEqual(q[0]['rank'], 1)
        self.assertEqual(q[0]['severity'], 'High')

    def test_compound_dns_change_plus_threat_match(self):
        corr = [{'url': 'https://shop.example.org', 'ip': '203.0.113.9', 'first_seen_utc': 'x'}]
        q = build_queue([mon(1, 'dns_changed', 'high')], T, corr, [])
        top = q[0]
        self.assertEqual(top['score'], 95)
        self.assertIn('Compound rule', ' '.join(top['reasons']))
        self.assertEqual(len(q), 2)

    def test_corroboration_bonus_across_sources(self):
        scan = {'base_url': 'https://blog.example.org', 'started_utc': 's', 'findings': [{'url': '/a', 'type': 'CSP missing', 'risk_level': 'Low Risk'}],
                'orphan_candidates': []}
        q = build_queue([mon(2, 'headers_removed', 'high')], T, [], [scan])
        scores = {i['source']: i['score'] for i in q}
        self.assertEqual(scores['monitor'], 80)
        self.assertEqual(scores['scan'], 30)

    def test_scan_grouping_and_orphans(self):
        f = lambda u: {'url': u, 'type': 'Inline handler', 'risk_level': 'Low Risk'}
        scan = {'base_url': 'https://a.example', 'findings': [f('/1'), f('/2')], 'orphan_candidates': [{'url': '/o'}]}
        q = build_queue([], [], [], [scan])
        self.assertEqual(len(q), 2)
        self.assertEqual(sorted(i['count'] for i in q), [1, 2])

    def test_stable_key_survives_compound_rename(self):
        corr = [{'url': 'https://shop.example.org', 'ip': '203.0.113.9', 'first_seen_utc': 'x'}]
        q = build_queue([mon(1, 'dns_changed', 'high', 'DNS records changed')], T, corr, [])
        self.assertIn('monitor|shop.example.org|DNS records changed', [i['key'] for i in q])

    def test_empty_and_summary(self):
        self.assertEqual(build_queue(None, None, None, None), [])
        s = summarize(build_queue([mon(1, 'down', 'critical')], T, [], []))
        self.assertEqual((s['total'], s['high'], s['sites']), (1, 1, 1))


if __name__ == '__main__':
    unittest.main()

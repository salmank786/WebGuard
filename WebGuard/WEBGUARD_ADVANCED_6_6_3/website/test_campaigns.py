# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest

import campaigns as cp

T = 1_800_000_000
SQLMAP = 'sqlmap/1.7 (https://sqlmap.org)'
BROWSER = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36'


def ev(ip, path='/a', ua='', ts=T, types=('xss',), site='shop'):
    return {'ip': ip, 'path': path, 'ua': ua, 'ts': ts, 'types': list(types), 'site': site, 'status': 404, 'severity': 'medium'}


class CampaignTests(unittest.TestCase):
    def test_same_scanner_tool_in_same_range_links(self):
        out = cp.build([ev('8.8.8.1', path='/p1', ua=SQLMAP), ev('8.8.8.2', path='/p2', ua=SQLMAP), ev('9.9.9.9', path='/p3', ua='curl/8')])
        self.assertEqual(len(out['campaigns']), 1)
        c = out['campaigns'][0]
        self.assertEqual({s['ip'] for s in c['sources']}, {'8.8.8.1', '8.8.8.2'})
        self.assertEqual(c['confidence'], 'high')            # subnet 2 + tool 2 + timing 1
        self.assertEqual({e['signal'] for e in c['evidence']}, {'subnet', 'tool_ua', 'timing'})
        self.assertEqual((out['sources'], out['linked']), (3, 2))

    def test_network_and_time_alone_do_not_link(self):
        events = [ev('8.8.8.1', path='/x'), ev('8.8.8.2', path='/y')]
        self.assertEqual(cp.build(events)['campaigns'], [])   # subnet 2 + timing 1 = 3, but no content signal

    def test_same_asn_adds_a_point_when_lookup_is_cached(self):
        infos = {'1.1.1.1': {'resolved': True, 'asn': 64500, 'as_name': 'HostCo'}, '2.2.2.2': {'resolved': True, 'asn': 64500}}
        events = [ev('1.1.1.1', path='/shell.php'), ev('2.2.2.2', path='/shell.php')]
        c = cp.build(events, infos)['campaigns'][0]
        self.assertEqual(c['asns'], [64500])
        self.assertIn('asn', {e['signal'] for e in c['evidence']})   # rare_path 2 + asn 1 + timing 1 = 4 -> medium
        self.assertEqual(c['confidence'], 'medium')

    def test_common_paths_and_browser_uas_are_background_noise(self):
        ips = ['10%d.0.%d.1' % (i, i) for i in range(1, 9)]
        events = [ev('%d.%d.0.1' % (20 + i, i), path='/.env', ua=BROWSER) for i in range(8)]
        self.assertEqual(cp.build(events)['campaigns'], [])      # 8 sources share the path and UA: too common to be a fingerprint

    def test_far_apart_in_time_loses_timing_signal(self):
        events = [ev('8.8.8.1', path='/odd', ts=T), ev('8.8.8.2', path='/odd', ts=T + 86400)]
        c = cp.build(events)['campaigns'][0]
        self.assertNotIn('timing', {e['signal'] for e in c['evidence']})
        self.assertEqual(c['confidence'], 'medium')               # subnet 2 + rare_path 2 = 4

    def test_private_and_bad_events_are_ignored_and_ids_are_stable(self):
        events = [None, {}, ev('10.0.0.1', ua=SQLMAP), ev('10.0.0.2', ua=SQLMAP), {'ip': '8.8.8.1', 'ts': 'x'}, {'ip': '8.8.8.1', 'ts': True}]
        self.assertEqual(cp.build(events), {'campaigns': [], 'sources': 0, 'linked': 0, 'note': cp.build([])['note']})
        good = [ev('8.8.8.1', ua=SQLMAP), ev('8.8.8.2', ua=SQLMAP)]
        self.assertEqual(cp.build(good)['campaigns'][0]['id'], cp.build(list(reversed(good)))['campaigns'][0]['id'])

    def test_countries_and_ioc_rows(self):
        geo = {'8.8.8.1': {'available': True, 'country': 'France'}, '8.8.8.2': {'available': True, 'country': 'France'}}.get
        c = cp.build([ev('8.8.8.1', ua=SQLMAP), ev('8.8.8.2', ua=SQLMAP)], geo_peek=geo)['campaigns'][0]
        self.assertEqual(c['countries'], [{'country': 'France', 'ips': 2}])
        rows = cp.ioc_rows(c)
        self.assertEqual([r['ip'] for r in rows], ['8.8.8.1', '8.8.8.2'])
        self.assertTrue(rows[0]['first_seen_utc'].endswith('Z'))

    def test_separate_clusters_are_not_merged(self):
        events = [ev('8.8.8.1', ua=SQLMAP), ev('8.8.8.2', ua=SQLMAP), ev('5.5.5.1', path='/zz', ts=T + 90000), ev('5.5.5.2', path='/zz', ts=T + 90000)]
        out = cp.build(events)
        self.assertEqual(sorted(len(c['sources']) for c in out['campaigns']), [2, 2])
        self.assertEqual([c['name'] for c in out['campaigns']], ['Campaign A', 'Campaign B'])


if __name__ == '__main__':
    unittest.main()

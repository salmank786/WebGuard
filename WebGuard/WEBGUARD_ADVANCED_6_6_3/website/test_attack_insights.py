# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
import attack_insights as ai
from incident_queue import build_queue

NOW = 1_800_000_000
HOSTS = ['shop.example.org', 'blog.example.org']


def ev(ip='1.2.3.4', site='shop', path='/x', status=200, types=('sql_injection',), ago=60, method='GET'):
    return {'seq': 1, 'ts': NOW - ago, 'ip': ip, 'site': site, 'method': method, 'path': path, 'status': status,
            'types': list(types), 'severity': 'high', 'ua': '', 'replay': False}


SCAN = {'base_url': 'https://shop.example.org', 'findings': [{'url': 'https://shop.example.org/search', 'type': 'Reflected input indicator', 'risk_level': 'Moderate Risk'}],
        'orphan_candidates': [{'url': 'https://shop.example.org/old-promo/2019.html'}]}


class CloserLookTests(unittest.TestCase):
    def test_only_requests_that_did_not_simply_fail(self):
        rows = ai.closer_look([ev(status=200), ev(path='/a', status=403), ev(path='/b', status=404), ev(path='/c', status=301),
                               ev(path='/.env', status=200, types=('sensitive_file_probe',)),
                               ev(path='/s', status=500, types=('xss',)),
                               ev(path='/z', status=200, types=('scanner_tool',))], NOW)
        self.assertEqual(sorted((r['rule'], r['path']) for r in rows), [('payload_2xx', '/x'), ('payload_5xx', '/s'), ('sensitive_2xx', '/.env')])
        self.assertEqual([r['priority'] for r in rows], ['High', 'High', 'Medium'])

    def test_duplicates_are_grouped_and_old_events_dropped(self):
        rows = ai.closer_look([ev(ago=10), ev(ago=5), ev(ago=ai.WINDOW_SECONDS + 100)], NOW)
        self.assertEqual((len(rows), rows[0]['count']), (1, 2))
        self.assertEqual(ai.closer_look([], NOW), [])
        self.assertEqual(ai.closer_look(None, NOW), [])


class MatchTests(unittest.TestCase):
    def test_label_matches_site_and_path_normalisation(self):
        m = ai.attacks_vs_scan([ev(site='shop', path='/Search/?q=%3Cscript%3E', types=('xss',)), ev(ip='9.9.9.9', site='shop.example.org', path='/search', types=('xss',), status=403),
                                ev(path='/old-promo/2019.html', types=('scanner_tool',), status=200), ev(path='/unrelated')], [SCAN], HOSTS, NOW)
        by = {(r['kind'], r['path']): r for r in m}
        s = by[('finding', '/search')]
        self.assertEqual((s['requests'], s['ips'], s['match'], s['site']), (2, 2, 'label', 'shop.example.org'))
        self.assertIn('Reflected input indicator', s['detail'])
        self.assertTrue(s['any_2xx'] is True)
        self.assertEqual(by[('orphan', '/old-promo/2019.html')]['requests'], 1)
        self.assertEqual(len(m), 2)

    def test_unlabelled_source_matches_on_path_only_and_is_flagged(self):
        m = ai.attacks_vs_scan([ev(site='access.log', path='/search')], [SCAN], HOSTS, NOW)
        self.assertEqual((len(m), m[0]['match']), (1, 'path_only'))

    def test_label_for_other_site_does_not_borrow_this_sites_findings(self):
        blog = {'base_url': 'https://blog.example.org', 'findings': [], 'orphan_candidates': []}
        m = ai.attacks_vs_scan([ev(site='blog', path='/search')], [SCAN, blog], HOSTS, NOW)
        self.assertEqual(m, [])

    def test_site_for_label(self):
        self.assertEqual(ai.site_for_label('Shop.Example.org', HOSTS), 'shop.example.org')
        self.assertEqual(ai.site_for_label('shop', HOSTS), 'shop.example.org')
        self.assertEqual(ai.site_for_label('sho', HOSTS), 'sho')                   # too short to guess
        self.assertEqual(ai.site_for_label('example', HOSTS), 'example')           # ambiguous: two hosts contain it
        self.assertEqual(ai.site_for_label('', HOSTS), '')


class QueueItemTests(unittest.TestCase):
    def test_grouping_scores_and_keys(self):
        events = [ev(path='/a', status=200), ev(ip='5.5.5.5', path='/b', status=200), ev(path='/.env', status=200, types=('sensitive_file_probe',)),
                  ev(path='/login', status=401, types=('brute_force',), method='POST'), ev(path='/zz', status=404, types=('directory_scan',)),
                  ev(path='/blocked', status=403)]
        items = ai.queue_items(events, [], HOSTS, NOW)
        by = {i['title']: i for i in items}
        self.assertEqual(set(by), {'Attack requests received a normal response', 'Sensitive paths returned content', 'Login brute-force bursts', 'Directory scanning bursts'})
        a = by['Attack requests received a normal response']
        self.assertEqual((a['score'], a['severity'], a['count'], a['key']), (70, 'High', 2, 'attack-log|shop.example.org|Attack requests received a normal response'))
        self.assertEqual((by['Login brute-force bursts']['score'], by['Directory scanning bursts']['score']), (45, 20))
        self.assertIn('does not prove', ' '.join(a['reasons']))
        self.assertIn('burst(s) detected', by['Login brute-force bursts']['detail'])
        self.assertIn('2 request(s)', a['detail'])

    def test_scan_match_adds_bonus(self):
        matches = ai.attacks_vs_scan([ev(path='/search?q=1', status=200, types=('xss',))], [SCAN], HOSTS, NOW)
        item = ai.queue_items([ev(path='/search?q=1', status=200, types=('xss',))], matches, HOSTS, NOW)[0]
        self.assertEqual(item['score'], 80)
        self.assertIn('flagged by your scan', ' '.join(item['reasons']))

    def test_server_error_rule_and_old_events(self):
        items = ai.queue_items([ev(status=500, types=('xss',)), ev(ago=ai.WINDOW_SECONDS + 5)], [], HOSTS, NOW)
        self.assertEqual([(i['title'], i['score']) for i in items], [('Server errors after attack payloads', 45)])

    def test_flows_through_build_queue_with_corroboration(self):
        items = build_queue([], [], [], [{'base_url': 'https://shop.example.org', 'findings': [{'url': '/a', 'type': 'Inline handler', 'risk_level': 'Low Risk'}], 'orphan_candidates': []}],
                            attack_items=ai.queue_items([ev(status=200)], [], HOSTS, NOW))
        by = {i['source']: i for i in items}
        self.assertEqual(by['attack-log']['score'], 80)           # 70 + 10 corroboration (attack log + scan on the same site)
        self.assertEqual(by['scan']['score'], 30)
        self.assertEqual(build_queue([], [], [], [], attack_items=None), [])


if __name__ == '__main__':
    unittest.main()

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest

import attack_pulse as ap

NOW = 1_800_000_030  # 30 s into a minute so "5 s ago" is the same minute


def ev(ago, ip='1.1.1.1', sev='medium', types=('xss',), status=404, path='/a', site='shop'):
    return {'ts': NOW - ago, 'ip': ip, 'severity': sev, 'types': list(types), 'status': status, 'path': path, 'site': site}


GEO = {'1.1.1.1': {'available': True, 'country': 'France', 'country_code': 'FR', 'lat': 46.0, 'lon': 2.0},
       '2.2.2.2': {'available': True, 'country': 'Brazil', 'country_code': 'BR', 'lat': -10.0, 'lon': -50.0}}


class PulseTests(unittest.TestCase):
    def test_buckets_and_totals(self):
        out = ap.build([ev(5), ev(10, sev='high'), ev(130), ev(7200)], GEO.get, now=NOW, minutes=10)
        self.assertEqual(len(out['buckets']), 10)
        self.assertEqual(out['total'], 3)          # the 2-hour-old event is outside the window
        self.assertEqual(out['buckets'][-1]['total'], 2)
        self.assertEqual(out['buckets'][-1]['high'], 1)
        self.assertEqual(out['peak'], 2)

    def test_minutes_clamped_and_bad_input(self):
        self.assertEqual(len(ap.build([], now=NOW, minutes=9999)['buckets']), ap.MAX_MINUTES)
        self.assertEqual(len(ap.build([], now=NOW, minutes=1)['buckets']), ap.MIN_MINUTES)
        self.assertEqual(len(ap.build(None, now=NOW, minutes='x')['buckets']), 60)
        bad = [None, {}, {'ts': None}, {'ts': 'x'}, {'ts': True}]
        self.assertEqual(ap.build(bad, now=NOW)['total'], 0)

    def test_pressure_levels(self):
        self.assertEqual(ap.pressure(0, 50)[0], 'quiet')
        self.assertEqual(ap.pressure(12, 0)[0], 'surge')
        self.assertEqual(ap.pressure(12, 110)[0], 'steady')   # baseline 10 per block
        self.assertEqual(ap.pressure(6, 22)[0], 'elevated')   # baseline 2, ratio 3 but under surge count
        self.assertEqual(ap.pressure(2, 0)[0], 'steady')

    def test_pressure_from_events(self):
        out = ap.build([ev(30)] * 12, GEO.get, now=NOW)
        self.assertEqual((out['pressure'], out['last_5_min']), ('surge', 12))
        self.assertEqual(ap.build([], now=NOW)['pressure'], 'quiet')

    def test_countries_need_a_known_location(self):
        events = [ev(5), ev(6, sev='high'), ev(7, ip='2.2.2.2'), ev(8, ip='9.9.9.9')]
        out = ap.build(events, GEO.get, now=NOW)
        self.assertEqual([(c['country'], c['count'], c['high'], c['ips']) for c in out['countries']],
                         [('France', 2, 1, 1), ('Brazil', 1, 0, 1)])
        self.assertEqual(out['countries'][0]['code'], 'fr')
        self.assertEqual(ap.build(events, None, now=NOW)['countries'], [])

    def test_leads_only_for_2xx_3xx_on_attack_paths(self):
        events = [ev(5, types=('sql_injection',), status=200, path='/p?id=1'), ev(6, types=('sql_injection',), status=200, path='/p?id=2'),
                  ev(7, types=('sql_injection',), status=404, path='/p'), ev(8, types=('brute_force',), status=200, path='/login'),
                  ev(9, types=('sensitive_file_probe',), status=302, path='/.env'), ev(10, status='bad')]
        out = ap.build(events, GEO.get, now=NOW)
        self.assertEqual(out['leads_total'], 3)
        self.assertEqual((out['leads'][0]['path'], out['leads'][0]['count']), ('/p', 2))
        self.assertEqual({l['path'] for l in out['leads']}, {'/p', '/.env'})


if __name__ == '__main__':
    unittest.main()

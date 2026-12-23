# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import sqlite3, unittest
import health_grade as hg

OK = {k: True for k in ('a', 'b', 'c', 'd', 'e')}


def page(missing=0):
    h = dict(OK)
    for k in list(h)[:missing]:
        h[k] = False
    return {'url': '/', 'security_headers': h}


class GradeTests(unittest.TestCase):
    def test_letters(self):
        self.assertEqual([hg.letter(x) for x in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)], ['A', 'A', 'B', 'B', 'C', 'C', 'D', 'D', 'F', 'F'])

    def test_clean_site_scores_a(self):
        g = hg.grade_site('s', scan={'pages': [page(0)]}, monitor={'up': True, 'tls_days': 120, 'chain_trusted': True})
        self.assertEqual((g['score'], g['grade'], g['factors']), (100, 'A', []))

    def test_deductions_are_listed_and_add_up(self):
        items = [{'severity': 'High'}, {'severity': 'High'}, {'severity': 'Medium'}]
        g = hg.grade_site('s', scan={'pages': [page(5)], 'third_party': {'domains': [{'sri': 'none'}, {'sri': 'all'}]}},
                          monitor={'up': True, 'tls_days': 6, 'chain_trusted': True}, active_items=items)
        pts = {f['label']: f['points'] for f in g['factors']}
        self.assertEqual(pts['Security headers'], -30)
        self.assertEqual(pts['TLS certificate'], -25)
        self.assertEqual(pts['High priority items'], -24)
        self.assertEqual(pts['Medium priority items'], -5)
        self.assertEqual(pts['External scripts without integrity'], -2)
        self.assertEqual((g['score'], g['grade']), (14, 'F'))      # 100 - 30 - 25 - 24 - 5 - 2

    def test_caps_and_floor(self):
        g = hg.grade_site('s', scan={'pages': [page(5)]}, monitor={'up': False, 'tls_days': 1, 'chain_trusted': False},
                          active_items=[{'severity': 'High'}] * 10)
        self.assertGreaterEqual(g['score'], 0)
        self.assertEqual({f['label']: f['points'] for f in g['factors']}['High priority items'], -30)

    def test_monitor_only_headers(self):
        g = hg.grade_site('s', monitor={'up': True, 'missing_headers': 2, 'tls_days': None})
        self.assertEqual(g['score'], 88)

    def test_monitor_only_uses_its_own_header_total(self):
        g = hg.grade_site('s', monitor={'up': True, 'missing_headers': 6, 'tracked_headers': 6, 'tls_days': None})
        self.assertEqual(g['score'], 70)
        self.assertIn('0/6 headers present', g['summary'])
        g2 = hg.grade_site('s', monitor={'up': True, 'missing_headers': 3, 'tracked_headers': 6, 'tls_days': None})
        self.assertEqual(g2['score'], 85)

    def test_fix_first_ranks_by_points_regained(self):
        p = {'url': '/', 'security_headers': {'content-security-policy': False, 'strict-transport-security': True,
                                              'x-content-type-options': True, 'referrer-policy': True, 'permissions-policy': True}}
        g = hg.grade_site('s', scan={'pages': [p]}, monitor={'up': True, 'tls_days': 6, 'chain_trusted': True},
                          active_items=[{'severity': 'High'}, {'severity': 'Low'}])
        # 100 - 6 (headers) - 25 (TLS) - 12 (High) - 2 (Low) = 55
        self.assertEqual(g['score'], 55)
        ff = g['fix_first']
        self.assertEqual([f['action'] for f in ff],
                         ['Renew the TLS certificate', 'Resolve the 1 high-priority item(s) in the queue', 'Add the Content-Security-Policy header'])
        self.assertEqual([f['gain'] for f in ff], [25, 12, 6])
        self.assertEqual((ff[0]['grade_from'], ff[0]['grade_to'], ff[0]['score_after']), ('F', 'B', 80))

    def test_fix_first_gain_is_capped_at_100_and_empty_when_clean(self):
        g = hg.grade_site('s', scan={'pages': [page(0)]}, monitor={'up': True, 'tls_days': 120, 'chain_trusted': True})
        self.assertEqual(g['fix_first'], [])
        g = hg.grade_site('s', scan={'pages': [page(1)]}, monitor={'up': True, 'tls_days': 120, 'chain_trusted': True})
        self.assertEqual(g['fix_first'][0]['score_after'], 100)

    def test_fix_first_uses_clamped_score_when_deductions_exceed_100(self):
        g = hg.grade_site('s', scan={'pages': [page(5)]}, monitor={'up': False, 'tls_days': 1, 'chain_trusted': False},
                          active_items=[{'severity': 'High'}] * 10)
        self.assertEqual(g['score'], 0)
        self.assertTrue(all(f['score_after'] == f['gain'] for f in g['fix_first']))

    def test_fix_first_monitor_only_names_headers(self):
        g = hg.grade_site('s', monitor={'up': True, 'missing_headers': 2, 'tracked_headers': 6, 'tls_days': None,
                                        'missing_header_names': ['content-security-policy', 'permissions-policy']})
        self.assertEqual(g['score'], 90)
        self.assertEqual({f['action'] for f in g['fix_first']}, {'Add the Content-Security-Policy header', 'Add the Permissions-Policy header'})

    def test_no_data(self):
        g = hg.grade_site('s')
        self.assertIsNone(g['grade'])

    def test_trend_history(self):
        db = sqlite3.connect(':memory:')
        self.assertEqual(hg.record_and_trend(db, 's', 90, now=1000)['direction'], 'new')
        self.assertEqual(hg.record_and_trend(db, 's', 50, now=1100)['direction'], 'new')      # same hour: no new point yet
        t = hg.record_and_trend(db, 's', 70, now=1000 + 4000)
        self.assertEqual((t['direction'], t['previous_grade']), ('down', 'A'))
        self.assertEqual(db.execute('SELECT COUNT(*) FROM grade_history').fetchone()[0], 2)


if __name__ == '__main__':
    unittest.main()

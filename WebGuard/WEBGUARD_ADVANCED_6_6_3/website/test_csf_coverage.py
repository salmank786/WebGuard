# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""NIST CSF 2.0 coverage tests (3.22). Guards that the picture matches the code and never claims compliance."""
import re, sys, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import csf_coverage as C

OFFICIAL = {'GV': ['OC', 'RM', 'RR', 'PO', 'OV', 'SC'], 'ID': ['AM', 'RA', 'IM'], 'PR': ['AA', 'AT', 'DS', 'PS', 'IR'],
            'DE': ['CM', 'AE'], 'RS': ['MA', 'AN', 'CO', 'MI'], 'RC': ['RP', 'CO']}
HTML = (Path(__file__).parent / 'static' / 'index.html').read_text(encoding='utf-8')


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.d = C.build()

    def test_exactly_the_22_official_categories_in_6_functions(self):
        got = {f['id']: [c['id'].split('.')[1] for c in f['categories']] for f in self.d['functions']}
        self.assertEqual(got, OFFICIAL)
        self.assertEqual(sum(len(v) for v in got.values()), 22)

    def test_status_values_and_features_are_consistent(self):
        for f in self.d['functions']:
            for c in f['categories']:
                self.assertIn(c['status'], ('supported', 'partial', 'none'), c['id'])
                if c['status'] == 'none':
                    self.assertEqual(c['features'], [], f"{c['id']} is 'none' but lists features")
                else:
                    self.assertGreaterEqual(len(c['features']), 1, f"{c['id']} claims support without naming a feature")
                self.assertTrue(c['note'], c['id'])

    def test_every_feature_points_at_real_code_and_a_real_panel(self):
        for f in self.d['functions']:
            for c in f['categories']:
                for ft in c['features']:
                    self.assertTrue(ft['available'], f"{c['id']}: module {ft['module']} is missing")
                    if ft['module']:
                        self.assertTrue((Path(__file__).parent / ft['module']).is_file(), ft['module'])
                    self.assertRegex(HTML, r'id="%s"' % re.escape(ft['panel']), f"{c['id']}: panel {ft['panel']} not in the dashboard")

    def test_scoring_and_bands(self):
        self.assertEqual([C.band(x) for x in (1, .75, .74, .5, .49, .2, .19, 0)], ['Strong', 'Strong', 'Good', 'Good', 'Partial', 'Partial', 'Gap', 'Gap'])
        fake = [('GV.OC', 'a', 'supported', [C.F('x', None, 'wgAttention', 'Overview')], 'n'), ('GV.RM', 'b', 'partial', [C.F('y', None, 'wgAttention', 'Overview')], 'n'),
                ('GV.RR', 'c', 'none', [], 'n'), ('GV.PO', 'd', 'none', [], 'n')]
        with mock.patch.object(C, 'CATEGORIES', fake):
            gv = C.build()['functions'][0]
        self.assertEqual((gv['percent'], gv['label'], gv['counts'], gv['total']), (38, 'Partial', {'supported': 1, 'partial': 1, 'none': 2}, 4))

    def test_counts_add_up_and_known_gaps_stay_visible(self):
        for f in self.d['functions']:
            self.assertEqual(sum(f['counts'].values()), f['total'])
        by = {f['id']: f for f in self.d['functions']}
        self.assertEqual(by['GV']['label'], 'Gap')                          # WebGuard does not do governance
        self.assertEqual(by['DE']['label'], 'Strong')

    def test_it_never_claims_compliance(self):
        text = C.markdown(self.d).lower()
        self.assertIn('not a compliance statement', text)
        self.assertNotIn('compliant with', text)

    def test_markdown_is_a_table_with_all_functions(self):
        md = C.markdown(self.d)
        for name in ('Govern', 'Identify', 'Protect', 'Detect', 'Respond', 'Recover'):
            self.assertIn(name, md)
        self.assertEqual(md.count('\n| GV.') + md.count('\n| ID.'), 9)

    def test_route(self):
        import server
        c = server.app.test_client()
        d = c.get('/api/csf-coverage').get_json()
        self.assertEqual(len(d['functions']), 6); self.assertIn('disclaimer', d)
        r = c.get('/api/csf-coverage?format=md'); self.assertIn('attachment', r.headers['Content-Disposition']); self.assertIn('| Function |', r.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()

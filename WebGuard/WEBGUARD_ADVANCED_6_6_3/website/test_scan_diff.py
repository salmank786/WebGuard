# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from scan_diff import diff_scans


def scan(pages, orphans=(), findings=(), risk='Low Risk', base='https://a.example'):
    return {'base_url': base, 'started_utc': 't', 'risk': {'overall': risk}, 'crawl_complete': True,
            'pages': [{'url': u, 'status': s, 'security_headers': h} for u, s, h in pages],
            'orphan_candidates': [{'url': u} for u in orphans],
            'findings': [{'url': u, 'type': t, 'severity': 'Medium'} for u, t in findings]}


H_OK = {'csp': True, 'hsts': True}
H_BAD = {'csp': False, 'hsts': True}


class ScanDiffTests(unittest.TestCase):
    def test_pages_and_orphans(self):
        old = scan([('/a', 200, H_OK), ('/b', 200, H_OK)], orphans=['/o1'])
        new = scan([('/a', 200, H_OK), ('/c', 200, H_OK)], orphans=['/o1', '/o2'])
        d = diff_scans(old, new)
        self.assertEqual(d['pages_added'], ['/c'])
        self.assertEqual(d['pages_removed'], ['/b'])
        self.assertEqual(d['orphans_added'], ['/o2'])
        self.assertEqual(d['orphans_removed'], [])

    def test_header_regression_and_improvement(self):
        d = diff_scans(scan([('/a', 200, H_OK)]), scan([('/a', 200, H_BAD)]))
        self.assertEqual(d['header_changes'], [{'url': '/a', 'now_missing': ['csp'], 'now_present': []}])
        self.assertEqual(d['missing_headers']['delta'], 1)
        d2 = diff_scans(scan([('/a', 200, H_BAD)]), scan([('/a', 200, H_OK)]))
        self.assertEqual(d2['header_changes'][0]['now_present'], ['csp'])
        self.assertEqual(d2['missing_headers']['delta'], -1)

    def test_findings_status_and_risk(self):
        old = scan([('/a', 200, H_OK)], findings=[('/a', 'xss')], risk='Moderate Risk')
        new = scan([('/a', 404, H_OK)], findings=[('/a', 'form')], risk='Low Risk')
        d = diff_scans(old, new)
        self.assertEqual([f['type'] for f in d['findings_added']], ['form'])
        self.assertEqual([f['type'] for f in d['findings_resolved']], ['xss'])
        self.assertEqual(d['status_changes'], [{'url': '/a', 'before': 200, 'after': 404}])
        self.assertTrue(d['risk']['changed'])

    def test_third_party_changes(self):
        old = scan([('/a', 200, H_OK)]); new = scan([('/a', 200, H_OK)])
        old['third_party'] = {'domains': [{'domain': 'cdn.example', 'sri': 'all'}]}
        new['third_party'] = {'domains': [{'domain': 'cdn.example', 'sri': 'none'}, {'domain': 'new.example', 'sri': 'none'}]}
        tp = diff_scans(old, new)['third_party']
        self.assertEqual((tp['new_domains'], tp['sri_regressions']), (['new.example'], ['cdn.example']))
        self.assertFalse(diff_scans(scan([]), scan([]))['third_party']['available'])

    def test_different_sites_flagged_and_empty_inputs(self):
        d = diff_scans(scan([], base='https://a.example'), scan([], base='https://b.example'))
        self.assertFalse(d['same_site'])
        self.assertEqual(diff_scans({}, {})['pages_added'], [])


if __name__ == '__main__':
    unittest.main()

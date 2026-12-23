# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest, anomaly

class T(unittest.TestCase):
    def rows(self, extra=None):
        base = [{'html_bytes': 5000 + i * 40, 'link_count': 10, 'inbound_links': 3, 'missing_headers': 2, 'indicator_count': 0} for i in range(8)]
        return base + ([extra] if extra else [])
    def test_normal_site_has_no_flags(self):
        self.assertFalse(any(r['flagged'] for r in anomaly.score_pages(self.rows())))
    def test_outlier_page_is_flagged_with_reason(self):
        out = anomaly.score_pages(self.rows({'html_bytes': 90000, 'link_count': 10, 'inbound_links': 3, 'missing_headers': 2, 'indicator_count': 0}))
        self.assertTrue(out[-1]['flagged']); self.assertIn('html bytes', out[-1]['reason'])
    def test_too_few_pages(self):
        self.assertIsNone(anomaly.score_pages(self.rows()[:3])[0]['score'])

class Parity(unittest.TestCase):
    def test_research_scoring_uses_scanner_methods(self):
        src = open('../research_reference/score_pages.py', encoding='utf-8').read()
        self.assertIn('from orphan_steps import', src)
        self.assertIn('scanner_orphan_score(', src)

if __name__ == '__main__':
    unittest.main()

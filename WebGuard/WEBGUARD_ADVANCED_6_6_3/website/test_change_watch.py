# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""5.9.0: Change Watch tab is wired in, read-only and honest."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).parent / 'static'
HTML = (ROOT / 'index.html').read_text(encoding='utf-8')
JS = (ROOT / 'js' / 'change_watch.js').read_text(encoding='utf-8')
MODERN = (ROOT / 'js' / 'modern.js').read_text(encoding='utf-8')


class ChangeWatchTests(unittest.TestCase):
    def test_assets_panel_and_nav(self):
        self.assertIn('/static/js/change_watch.js', HTML)
        self.assertIn('/static/css/change_watch.css', HTML)
        self.assertRegex(HTML, r'id="changeWatchPanel"')
        self.assertRegex(HTML, r'data-tab="changes"[^>]*>Change Watch')
        self.assertIn("changeWatchPanel:'changes'", MODERN)
        self.assertIn("changes:'Change Watch'", MODERN)

    def test_only_reads_existing_scan_history_endpoints(self):
        self.assertEqual(set(re.findall(r"'(/api/[^'?]+)", JS)), {'/api/history', '/api/history/compare'})
        for bad in ("method: 'POST'", "'DELETE'", "'PUT'"):
            self.assertNotIn(bad, JS)

    def test_safe_rendering(self):
        self.assertNotIn('innerHTML', JS)
        self.assertNotIn('eval(', JS)
        self.assertNotIn('document.write', JS)

    def test_honest_wording(self):
        self.assertIn('A change is not an attack', JS)
        self.assertIn('did not finish crawling', JS)

    def test_marks_are_local_and_guarded(self):
        self.assertIn('localStorage', JS)
        self.assertIn('wg_cw_ack_v1', JS)


if __name__ == '__main__':
    unittest.main()

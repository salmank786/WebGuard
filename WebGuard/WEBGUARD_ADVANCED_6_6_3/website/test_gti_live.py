# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""5.7.0: Global Threat Intelligence tabs, attacks-on-your-sites number and the Your sites tab are wired into the page."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).parent / 'static'
HTML = (ROOT / 'index.html').read_text(encoding='utf-8')
JS = (ROOT / 'js' / 'gti_live.js').read_text(encoding='utf-8')
CSS = (ROOT / 'css' / 'gti_live.css').read_text(encoding='utf-8')


class GtiLiveTests(unittest.TestCase):
    def test_assets_are_loaded(self):
        self.assertIn('/static/js/gti_live.js', HTML)
        self.assertIn('/static/css/gti_live.css', HTML)

    def test_script_loads_after_the_panel_scripts_and_investigate_pivot(self):
        self.assertGreater(HTML.index('gti_live.js'), HTML.index('threat_flow.js'))
        self.assertGreater(HTML.index('gti_live.js'), HTML.index('modern.js'))

    def test_uses_only_existing_read_only_endpoints(self):
        urls = set(re.findall(r"'(/api/[^'?]+)", JS))
        self.assertEqual(urls, {'/api/attack-logs/live', '/api/health-grades', '/api/threat-intel/fusion', '/api/threat-intel/correlations'})
        self.assertNotIn("method: 'POST'", JS)

    def test_no_innerhtml_and_no_simulated_data(self):
        self.assertNotIn('innerHTML', JS)
        self.assertNotIn('Math.random', JS)

    def test_five_tabs(self):
        for label in ('Overview map', 'Your sites', 'IOC search', 'Analytics', 'Sources'):
            self.assertIn("'" + label + "'", JS)

    def test_version_label(self):
        self.assertIn('WEBGUARD / 6.1.0', HTML)
        self.assertIn('hidden', CSS)


if __name__ == '__main__':
    unittest.main()


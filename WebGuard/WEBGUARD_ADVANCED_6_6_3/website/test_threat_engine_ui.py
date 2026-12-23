# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""6.0.0: Threat Engine screen is wired in, read-only and honest."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).parent / 'static'
HTML = (ROOT / 'index.html').read_text(encoding='utf-8')
JS = (ROOT / 'js' / 'threat_engine.js').read_text(encoding='utf-8')
MODERN = (ROOT / 'js' / 'modern.js').read_text(encoding='utf-8')


class ThreatEngineUiTests(unittest.TestCase):
    def test_wired_in(self):
        self.assertIn('/static/js/threat_engine.js', HTML)
        self.assertIn('/static/css/threat_engine.css', HTML)
        self.assertRegex(HTML, r'id="threatEnginePanel"')
        self.assertRegex(HTML, r'data-tab="engine"[^>]*>Threat Engine')
        self.assertIn("threatEnginePanel:'engine'", MODERN)
        self.assertIn("engine:'Threat Engine'", MODERN)

    def test_only_reads_known_endpoints(self):
        self.assertEqual(set(re.findall(r"'(/api/[^'?]+)", JS)), {'/api/ti/detections', '/api/ti/attack-matrix', '/api/ti/osint-live'})
        for bad in ("method: 'POST'", "'DELETE'", "'PUT'"):
            self.assertNotIn(bad, JS)

    def test_safe_rendering(self):
        for bad in ('innerHTML', 'eval(', 'document.write'):
            self.assertNotIn(bad, JS)
        self.assertEqual(JS.count("target = '_blank'"), JS.count("rel = 'noopener noreferrer'"))

    def test_honest_wording_and_labels(self):
        for text in ('near real time', 'hxxp', 'Confirmed', 'Suspicious', 'Unverified', 'Clear', 'never contacts', 'not attacks on you', 'a guide, not a verdict'):
            self.assertTrue(text in JS or text in HTML, text)

    def test_key_files_ship_without_keys(self):
        root = Path(__file__).parent.parent
        for name in ('abuseipdb_key.txt', 'virustotal_key.txt', 'otx_key.txt', 'urlhaus_key.txt'):
            lines = [l.strip() for l in (root / name).read_text(encoding='utf-8').splitlines()]
            self.assertEqual([l for l in lines if l and not l.startswith('#')], [], name)


if __name__ == '__main__':
    unittest.main()

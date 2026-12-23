# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Regression (3.25): browsers ignore code inside a <script src=...> tag, which silently disabled the SSL panel."""
import re
import unittest
from pathlib import Path

HTML = (Path(__file__).parent / 'static' / 'index.html').read_text(encoding='utf-8')


class IndexScriptTests(unittest.TestCase):
    def test_no_script_tag_has_both_src_and_inline_code(self):
        bad = [m.group(0)[:90] for m in re.finditer(r'<script\b[^>]*\bsrc=[^>]*>([^<]*)</script>', HTML) if m.group(1).strip()]
        self.assertEqual(bad, [])

    def test_ssl_panel_script_is_loaded_from_its_own_file(self):
        self.assertIn('<script src="/static/js/cert.js"></script>', HTML)
        self.assertTrue((Path(__file__).parent / 'static' / 'js' / 'cert.js').is_file())

    def test_every_local_script_exists(self):
        root = Path(__file__).parent
        for src in re.findall(r'<script src="(/static/[^"?]+)', HTML):
            self.assertTrue((root / src.lstrip('/')).is_file(), src)


class CombinedOverviewTests(unittest.TestCase):
    """3.27: Command view and Overview are one tab. A missing piece would hide the home screen or lose a panel silently."""
    ROOT = Path(__file__).parent / 'static'

    def setUp(self):
        self.cmd = (self.ROOT / 'js' / 'command.js').read_text(encoding='utf-8')
        self.modern = (self.ROOT / 'js' / 'modern.js').read_text(encoding='utf-8')

    def test_section_and_script_exist_and_no_separate_tab(self):
        self.assertIn('id="commandView"', HTML)
        self.assertIn('<script src="/static/js/command.js"></script>', HTML)
        self.assertNotIn('data-tab="command"', HTML)

    def test_section_is_routed_to_overview(self):
        self.assertIn("commandView:'overview'", self.modern)
        self.assertNotIn("command:'Command view'", self.modern)          # an old saved 'command' tab falls back to Overview

    def test_overview_panels_exist_exactly_once(self):
        for pid in ('setupChecklistPanel', 'wgAttention', 'wgCsf', 'wgChanges', 'wgBlockSummary', 'wgBento'):
            self.assertEqual(HTML.count(f'id="{pid}"'), 1, pid)
        for pid in ('wgChanges', 'wgBlockSummary'):
            self.assertIn(f"adopt('{pid}'", self.cmd, pid)                # moved into the layout, never copied
        self.assertIn("root.append(checklist)", self.cmd)                  # the checklist stays in the page (hidden), so the banner keeps updating
        self.assertIn("document.getElementById('ckList')", self.cmd)

    def test_every_link_target_is_a_real_panel(self):
        targets = set(re.findall(r"'(\w+Panel|wgBento|wgAttention|wgCsf)'", self.cmd))
        self.assertTrue(targets)
        for t in targets:
            self.assertIn(f'id="{t}"', HTML, t)

    def test_only_existing_endpoints_and_no_innerhtml(self):
        server = (Path(__file__).parent / 'server.py').read_text(encoding='utf-8')
        for url in re.findall(r"get\('(/api/[a-z/-]+)", self.cmd):
            self.assertIn(f"'{url}", server, url)
        self.assertNotIn('innerHTML', self.cmd)


if __name__ == '__main__':
    unittest.main()

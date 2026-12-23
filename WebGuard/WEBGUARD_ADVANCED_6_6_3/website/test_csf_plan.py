# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""5.8.0: the CSF action plan tab is wired in and stays honest."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).parent / 'static'
HTML = (ROOT / 'index.html').read_text(encoding='utf-8')
JS = (ROOT / 'js' / 'csf_plan.js').read_text(encoding='utf-8')
GTI = (ROOT / 'js' / 'gti_live.js').read_text(encoding='utf-8')


class CsfPlanTests(unittest.TestCase):
    def test_assets_and_section_exist(self):
        self.assertIn('/static/js/csf_plan.js', HTML)
        self.assertIn('/static/css/csf_plan.css', HTML)
        self.assertRegex(HTML, r'id="gtiCsfPlan"')
        self.assertRegex(HTML, r'id="gtCsfPlanBody"')

    def test_tab_is_registered_in_the_threat_intel_tab_bar(self):
        self.assertIn("'CSF action plan'", GTI)

    def test_only_reads_the_existing_csf_endpoint(self):
        self.assertEqual(set(re.findall(r"'(/api/[^'?]+)", JS)), {'/api/csf-coverage'})
        self.assertNotIn("method: 'POST'", JS)

    def test_safe_rendering(self):
        self.assertNotIn('innerHTML', JS)
        self.assertNotIn('eval(', JS)
        self.assertIn('function esc(', JS)          # the PDF window is built from escaped text

    def test_user_confirmation_needs_proof_and_stays_separate(self):
        self.assertIn("e.status === 'done' && e.proof", JS)
        self.assertIn('not a compliance certificate', JS)
        self.assertIn('never mixed', JS)

    def test_templates_for_the_weak_areas(self):
        for cid in ('GV.PO', 'GV.RR', 'GV.RM', 'RC.RP'):
            self.assertIn("'" + cid + "'", JS)

    def test_storage_is_local_and_guarded(self):
        self.assertIn('localStorage', JS)
        self.assertEqual(JS.count('try {'), JS.count('catch (e)') + JS.count('catch (x)') - 0)


if __name__ == '__main__':
    unittest.main()

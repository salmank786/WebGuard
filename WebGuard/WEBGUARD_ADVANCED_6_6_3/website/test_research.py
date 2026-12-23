# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest, server

class ResearchIntegration(unittest.TestCase):
    def test_pipeline_runs_through_dashboard_api(self):
        r = server.app.test_client().post('/api/research/run')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])
        d = r.get_json()
        self.assertIn('local test site only', d['mode'])
        self.assertEqual(d['accuracy_as_expected'], d['accuracy_total'])
        self.assertEqual(d['funnel'][-1]['step'], 'likely orphaned')
        self.assertTrue(d['funnel_chart'].startswith('data:image/png'))

if __name__ == '__main__':
    unittest.main()

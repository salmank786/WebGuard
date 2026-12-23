# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import sqlite3
import unittest
from unittest import mock

import audit_log as al


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')

    def test_record_and_recent_newest_first(self):
        al.record(self.db, 'investigation_run', 'shop.example.org', {'modules': ['dns'], 'authorized': False}, actor_name='sam@pc', now=1_800_000_000)
        al.record(self.db, 'verify_fix', 'shop.example.org', 'email: verified_fixed', actor_name='sam@pc', now=1_800_000_100)
        rows = al.recent(self.db, 10)
        self.assertEqual([r['action'] for r in rows], ['verify_fix', 'investigation_run'])
        self.assertEqual((rows[1]['actor'], rows[1]['ts_utc'], rows[1]['action_label']), ('sam@pc', '2027-01-15T08:00:00Z', 'Investigation run'))
        self.assertEqual(rows[1]['detail'], '{"authorized":false,"modules":["dns"]}')

    def test_actor_falls_back_safely(self):
        with mock.patch.object(al.getpass, 'getuser', side_effect=OSError('no user')):
            self.assertEqual(al.actor(), 'unknown')
        self.assertIn('@', al.actor() if al.actor() != 'unknown' else 'x@y')

    def test_prune_and_limits(self):
        with mock.patch.object(al, 'MAX_ROWS', 5):
            for n in range(9):
                al.record(self.db, 'queue_status', f't{n}', 'x', now=1_800_000_000 + n)
            rows = al.recent(self.db, 100)
        self.assertEqual((len(rows), rows[0]['target'], rows[-1]['target']), (5, 't8', 't4'))
        al.record(self.db, 'x' * 100, 'y' * 500, 'z' * 900)
        r = al.recent(self.db, 1)[0]
        self.assertEqual((len(r['action']), len(r['target']), len(r['detail'])), (60, 200, 500))

    def test_csv_export_blocks_formula_injection_and_orders_oldest_first(self):
        al.record(self.db, 'investigation_run', '=HYPERLINK("http://x")', '+cmd', actor_name='a@b', now=1_800_000_000)
        al.record(self.db, 'verify_fix', 'ok', 'fine', actor_name='a@b', now=1_800_000_050)
        out = al.to_csv(al.recent(self.db))
        lines = out.strip().split('\n')
        self.assertEqual(lines[0], 'time_utc,actor,action,target,detail')
        self.assertIn("'=HYPERLINK", lines[1])
        self.assertIn("'+cmd", lines[1])
        self.assertIn('Verify fix re-check', lines[2])


if __name__ == '__main__':
    unittest.main()

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import sqlite3, unittest
from datetime import datetime, timezone
import incident_workflow as w

T0 = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)


def at(day, hour=12):
    return datetime(2026, 11, day, hour, 0, 0, tzinfo=timezone.utc)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        w.init(self.db)

    def test_parse_time_styles(self):
        for v in ('2026-11-28T10:00:00Z', '2026-11-28 10:00:00 UTC', '2026-11-28 10:00:00', '2026-11-28'):
            self.assertIsNotNone(w.parse_time(v), v)
        self.assertIsNone(w.parse_time('not a date'))
        self.assertIsNone(w.parse_time(None))

    def test_lifecycle_and_timestamps(self):
        w.change_status(self.db, 'k', 'assigned', opened_utc='2026-11-26T12:00:00Z', now=at(27))
        w.change_status(self.db, 'k', 'resolved', now=at(28))
        row = w.change_status(self.db, 'k', 'closed', now=at(29))
        self.assertEqual((row['status'], row['opened_utc']), ('closed', '2026-11-26T12:00:00Z'))
        self.assertEqual(row['assigned_utc'], '2026-11-27T12:00:00Z')

    def test_invalid_transitions(self):
        with self.assertRaises(ValueError): w.change_status(self.db, 'k', 'closed')      # open -> closed
        with self.assertRaises(ValueError): w.change_status(self.db, 'k', 'bogus')
        with self.assertRaises(ValueError): w.change_status(self.db, 'k', 'open')        # already open
        w.change_status(self.db, 'k', 'resolved')
        with self.assertRaises(ValueError): w.change_status(self.db, 'k', 'assigned')    # resolved -> assigned

    def test_reopen_clears_later_stages_but_keeps_opened(self):
        w.change_status(self.db, 'k', 'assigned', opened_utc='2026-11-20T00:00:00Z', now=at(21))
        w.change_status(self.db, 'k', 'resolved', now=at(22))
        row = w.change_status(self.db, 'k', 'open', now=at(23))
        self.assertEqual((row['assigned_utc'], row['resolved_utc'], row['opened_utc']), (None, None, '2026-11-20T00:00:00Z'))

    def test_metrics(self):
        w.change_status(self.db, 'a', 'assigned', opened_utc='2026-11-26T12:00:00Z', now=at(27))
        w.change_status(self.db, 'a', 'resolved', now=at(28))          # 2 days to resolve
        w.change_status(self.db, 'b', 'resolved', opened_utc='2026-11-27T12:00:00Z', now=at(28))  # 1 day
        flow = w.load(self.db)
        items = [{'key': 'c', 'site': 's1', 'score': 80, 'since': '2026-11-23T12:00:00Z', 'status': 'open'},
                 {'key': 'd', 'site': 's2', 'score': 30, 'since': '2026-11-27T12:00:00Z', 'status': 'assigned'},
                 {'key': 'a', 'site': 's1', 'score': 99, 'since': '2026-11-26T12:00:00Z', 'status': 'resolved'}]
        m = w.metrics(items, flow, [{'status': 'resolved', 'title': 'x', 'resolved_utc': '2026-11-28T09:00:00Z', 'opened_utc': '2026-11-28T08:00:00Z'},
                                    {'status': 'open', 'title': 'y', 'opened_utc': '2026-11-28T10:00:00Z'}], now=T0)
        self.assertEqual(m['overall_risk'], 80)                         # resolved item excluded
        self.assertEqual(m['mean_days_to_resolve'], 1.5)
        self.assertEqual(m['lifecycle'], {'open': 1, 'assigned': 1, 'resolved': 2, 'closed': 0})
        self.assertEqual(m['open_share_percent'], 50)                   # 2 active of 4 tracked
        self.assertEqual(m['aging'][0]['site'], 's1')
        self.assertEqual(m['aging'][0]['oldest_days'], 5.0)
        self.assertEqual(m['stage_days']['assigned_to_resolved'], 1.0)
        self.assertEqual([t['state'] for t in m['ticker']], ['Open', 'Completed'])

    def test_verification_records_and_closes(self):
        w.change_status(self.db, 'k', 'resolved', opened_utc='2026-11-26T12:00:00Z', now=at(27))
        still = w.record_verification(self.db, 'k', 'still_detected', now=at(28))
        self.assertEqual((still['status'], still['verify_result']), ('resolved', 'still_detected'))
        fixed = w.record_verification(self.db, 'k', 'verified_fixed', now=at(29))
        self.assertEqual((fixed['status'], fixed['closed_utc']), ('closed', '2026-11-29T12:00:00Z'))
        self.assertEqual(fixed['resolved_utc'], '2026-11-27T12:00:00Z')              # earlier resolve time kept
        reopened = w.change_status(self.db, 'k', 'open', now=at(30))
        self.assertIsNone(reopened['verify_result'])
        with self.assertRaises(ValueError): w.record_verification(self.db, 'k', 'bogus')

    def test_verification_without_prior_row_and_old_table_upgrade(self):
        row = w.record_verification(self.db, 'new', 'inconclusive', opened_utc='2026-11-20T00:00:00Z', now=at(28))
        self.assertEqual((row['status'], row['opened_utc']), ('open', '2026-11-20T00:00:00Z'))
        old = sqlite3.connect(':memory:')
        old.execute('CREATE TABLE incident_workflow (item_key TEXT PRIMARY KEY, status TEXT NOT NULL, opened_utc TEXT, assigned_utc TEXT, resolved_utc TEXT, closed_utc TEXT, updated_utc TEXT NOT NULL)')
        old.execute("INSERT INTO incident_workflow VALUES ('x','resolved','a',NULL,'b',NULL,'c')")
        w.init(old)
        self.assertEqual(w.load(old)['x']['verify_result'], None)

    def test_metrics_empty(self):
        m = w.metrics([], {}, [], now=T0)
        self.assertEqual((m['overall_risk'], m['open_share_percent'], m['mean_days_to_resolve']), (0, None, None))


if __name__ == '__main__':
    unittest.main()

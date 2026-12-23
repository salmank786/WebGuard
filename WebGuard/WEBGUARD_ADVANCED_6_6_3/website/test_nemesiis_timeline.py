# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Live NemesIIS chart (3.24). Log lines are inert synthetic fixtures; temporary files and database only."""
import calendar, json, sqlite3, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import nemesiis_timeline as nt

HEADER = ('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) '
          'cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n')
NOW = calendar.timegm(time.strptime('2026-12-11 10:30:30', '%Y-%m-%d %H:%M:%S'))


def row(hhmmss, stem='/default.aspx', status='200'):
    return f'2026-12-11 {hhmmss} 10.0.0.5 GET {stem} - 80 - 203.0.113.7 TestAgent - {status} 0 0 12\n'


BAD = '/(S(abc))/..%252f..%252fa%3Fb.aspx'      # stacked indicators -> HIGH in the detector tests


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / 'u_ex261211.log'
        self.tl = nt.Timeline()

    def tearDown(self):
        self.tmp.cleanup()

    def test_counts_per_minute_and_severity(self):
        self.log.write_text(HEADER + row('10:29:05') + row('10:29:10', '/app/..%2fx.aspx') + row('10:29:20', BAD, '500'))
        self.tl.refresh([str(self.log)])
        d = self.tl.buckets(60, 3, now=NOW)
        self.assertTrue(d['live'])
        b = [x for x in d['buckets'] if x['requests']][0]
        self.assertEqual((b['requests'], b['total'], b['high']), (3, 2, 1))
        self.assertEqual(len(d['buckets']), 60)

    def test_incremental_reads_only_new_lines(self):
        self.log.write_text(HEADER + row('10:29:05', BAD))
        self.tl.refresh([str(self.log)])
        off = self.tl.files[str(self.log)]['offset']
        with open(self.log, 'a') as fh:
            fh.write(row('10:30:01', BAD))
        with mock.patch.object(nt.nd, 'evaluate', wraps=nt.nd.evaluate) as ev:
            self.tl.refresh([str(self.log)])
            self.assertEqual(ev.call_count, 1)                    # only the new line was evaluated
        self.assertGreater(self.tl.files[str(self.log)]['offset'], off)
        self.assertEqual(self.tl.buckets(60, 3, now=NOW)['total'], 2)

    def test_partial_line_waits(self):
        self.log.write_text(HEADER + row('10:29:05', BAD).rstrip('\n'))
        self.tl.refresh([str(self.log)])
        self.assertEqual(self.tl.buckets(60, 3, now=NOW)['requests'], 0)
        with open(self.log, 'a') as fh:
            fh.write('\n')
        self.tl.refresh([str(self.log)])
        self.assertEqual(self.tl.buckets(60, 3, now=NOW)['requests'], 1)

    def test_rotation_resets_offset(self):
        self.log.write_text(HEADER + row('10:20:00') * 5)
        self.tl.refresh([str(self.log)])
        self.log.write_text(HEADER + row('10:29:00', BAD))          # smaller file = rotated
        self.tl.refresh([str(self.log)])
        self.assertEqual(self.tl.buckets(60, 3, now=NOW)['total'], 1)

    def test_old_logs_show_newest_part_not_live(self):
        self.log.write_text(HEADER + row('10:29:05', BAD))
        self.tl.refresh([str(self.log)])
        d = self.tl.buckets(60, 3, now=NOW + 3 * 86400)
        self.assertFalse(d['live'])
        self.assertEqual(d['total'], 1)
        self.assertEqual(d['latest_utc'], '2026-12-11T10:29:05Z')

    def test_threshold_filters_and_windows(self):
        self.log.write_text(HEADER + row('10:29:10', '/app/..%2fx.aspx'))      # score 4
        self.tl.refresh([str(self.log)])
        self.assertEqual(self.tl.buckets(60, 5, now=NOW)['total'], 0)
        self.assertEqual(self.tl.buckets(60, 3, now=NOW)['total'], 1)
        self.assertEqual(self.tl.buckets(360, 3, now=NOW)['bucket_seconds'], 300)
        self.assertEqual(len(self.tl.buckets(1440, 3, now=NOW)['buckets']), 72)
        self.assertEqual(self.tl.buckets(999, 3, now=NOW)['minutes'], 60)

    def test_large_new_file_starts_near_end(self):
        with mock.patch.object(nt, 'INITIAL_BYTES', 2000):
            self.log.write_text(HEADER + row('10:00:00') * 200 + row('10:29:05', BAD))
            self.tl.refresh([str(self.log)])
        d = self.tl.buckets(60, 3, now=NOW)
        self.assertLess(d['requests'], 201)
        self.assertEqual(d['total'], 1)


class RouteTests(unittest.TestCase):
    def test_pulse_route(self):
        import server
        with tempfile.TemporaryDirectory() as t:
            log = Path(t) / 'u_ex261211.log'
            log.write_text(HEADER + row('10:29:05', BAD))
            with mock.patch.object(server, 'HISTORY_DB', Path(t) / 'h.sqlite3'), mock.patch.object(server, 'BACKUP_DIR', Path(t) / 'b'), \
                 mock.patch.object(server, 'NEMESIIS_TIMELINE', nt.Timeline()):
                server.init_history()
                c = server.app.test_client()
                self.assertFalse(c.get('/api/nemesiis/pulse').get_json()['enabled'])
                with sqlite3.connect(server.HISTORY_DB) as db:
                    db.execute(server.ATTACK_SCHEMA)
                    db.execute('INSERT OR REPLACE INTO attack_log_config (id, enabled, sources_json) VALUES (1,0,?)',
                               (json.dumps([{'path': str(log), 'label': 'iis'}]),))
                d = c.get('/api/nemesiis/pulse?minutes=60&threshold=3').get_json()
        self.assertTrue(d['enabled'])
        self.assertEqual(d['total'], 1)
        self.assertEqual(d['high'], 1)


if __name__ == '__main__':
    unittest.main()

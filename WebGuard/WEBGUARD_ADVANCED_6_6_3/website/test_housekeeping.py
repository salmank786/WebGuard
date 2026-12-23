# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import sqlite3, tempfile, time, unittest
from pathlib import Path
import housekeeping as hk

NOW = 1_800_000_000          # fixed clock
ISO = lambda days_ago: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(NOW - days_ago * 86400))


def make_db(path):
    db = sqlite3.connect(path)
    db.execute('CREATE TABLE scans (scan_id TEXT PRIMARY KEY, started_utc TEXT NOT NULL, base_url TEXT NOT NULL, mode TEXT, pages INT, findings INT, orphan_candidates INT, duration_seconds REAL, result_json TEXT NOT NULL)')
    db.execute('CREATE TABLE monitor_checks (id INTEGER PRIMARY KEY, target_id INT, ts_epoch REAL, up INT, status INT, latency_ms REAL)')
    rows = [('a', ISO(100), 'https://a.example', 'x'), ('b', ISO(50), 'https://a.example', 'x'), ('c', ISO(5), 'https://a.example', 'x'),
            ('d', ISO(200), 'https://b.example', 'x')]          # d is old but the newest scan of b.example
    for sid, ts, base, js in rows:
        db.execute('INSERT INTO scans VALUES (?,?,?,?,1,0,0,1.0,?)', (sid, ts, base, 'fast', js))
    for days in (1, 10, 40):
        db.execute('INSERT INTO monitor_checks (target_id, ts_epoch, up) VALUES (1, ?, 1)', (NOW - days * 86400,))
    db.commit()
    return db


class HousekeepingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / 'h.sqlite3'
        self.backups = self.dir / 'backups'
        self.db = make_db(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_defaults_keep_everything(self):
        self.assertEqual(hk.get_settings(self.db)['scan_keep_days'], 0)
        self.assertEqual(hk.prune(self.db, NOW), {'scans': 0, 'monitor_checks': 0})
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM scans').fetchone()[0], 4)

    def test_prune_removes_old_but_keeps_newest_scan_per_site(self):
        hk.set_settings(self.db, 30, 30)
        out = hk.prune(self.db, NOW)
        self.assertEqual(out, {'scans': 2, 'monitor_checks': 1})
        self.assertEqual({r[0] for r in self.db.execute('SELECT scan_id FROM scans')}, {'c', 'd'})
        self.assertIn('removed 2 scan', hk.get_settings(self.db)['last_prune_summary'])

    def test_settings_validation(self):
        for bad in (-1, 'abc', 99999, None):
            with self.assertRaises(ValueError):
                hk.set_settings(self.db, bad, 0)

    def test_stats(self):
        s = hk.stats(self.db, self.path, self.backups)
        self.assertEqual(s['row_counts']['scans'], 4)
        self.assertEqual(s['row_counts']['monitor_checks'], 3)
        self.assertGreater(s['db_bytes'], 0)
        self.assertEqual(s['backups'], [])

    def test_backup_and_restore_round_trip(self):
        b = hk.create_backup(self.path, self.backups, now=NOW)
        self.db.execute("DELETE FROM scans"); self.db.commit()
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM scans').fetchone()[0], 0)
        r = hk.restore_backup(self.path, self.backups, b['name'], now=NOW + 60)
        self.assertTrue(r['safety_copy'].startswith('webguard-before-restore-'))
        fresh = sqlite3.connect(self.path)
        self.assertEqual(fresh.execute('SELECT COUNT(*) FROM scans').fetchone()[0], 4)
        fresh.close()
        names = {x['name']: x['kind'] for x in hk.list_backups(self.backups)}
        self.assertEqual(names[r['safety_copy']], 'safety copy')

    def test_restore_rejects_bad_names_and_foreign_files(self):
        for bad in ('../h.sqlite3', 'h.sqlite3', 'webguard-backup-20260101-000000.sqlite3', '', None, 5):
            with self.assertRaises(ValueError):
                hk.restore_backup(self.path, self.backups, bad)
        self.backups.mkdir(exist_ok=True)
        junk = self.backups / 'webguard-backup-20260101-000000.sqlite3'
        junk.write_bytes(b'not a database at all' * 50)
        with self.assertRaises(ValueError):
            hk.restore_backup(self.path, self.backups, junk.name)
        other = sqlite3.connect(self.backups / 'webguard-backup-20260102-000000.sqlite3')
        other.execute('CREATE TABLE unrelated (x)'); other.commit(); other.close()
        with self.assertRaisesRegex(ValueError, 'WebGuard'):
            hk.restore_backup(self.path, self.backups, 'webguard-backup-20260102-000000.sqlite3')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM scans').fetchone()[0], 4)      # live data untouched

    def test_same_second_backups_do_not_overwrite_and_old_ones_are_trimmed(self):
        a = hk.create_backup(self.path, self.backups, now=NOW)
        b = hk.create_backup(self.path, self.backups, now=NOW)
        self.assertNotEqual(a['name'], b['name'])
        for i in range(hk.KEEP_BACKUPS + 3):
            hk.create_backup(self.path, self.backups, now=NOW + 100 + i)
        self.assertLessEqual(len([x for x in hk.list_backups(self.backups) if x['kind'] == 'backup']), hk.KEEP_BACKUPS)

    def test_vacuum_runs(self):
        self.db.commit()
        hk.vacuum(self.path)


if __name__ == '__main__':
    unittest.main()

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Data housekeeping: database size, retention, backup and restore (standard library only).

Retention never deletes the newest saved scan of each website, and 0 means "keep forever" (the default).
Backups use SQLite's online backup API, so they are consistent even while monitoring is writing.
Restore only accepts a file from the backups folder, checks it is a WebGuard database, and takes a safety
backup of the current data first.
"""
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

CONFIG_SCHEMA = ('CREATE TABLE IF NOT EXISTS housekeeping_config (id INTEGER PRIMARY KEY CHECK (id=1), '
                 'scan_keep_days INTEGER NOT NULL DEFAULT 0, check_keep_days INTEGER NOT NULL DEFAULT 0, last_prune_utc TEXT, last_prune_summary TEXT)')
COUNTED_TABLES = ('scans', 'monitor_targets', 'monitor_checks', 'monitor_incidents', 'monitor_incident_events', 'grade_history')
REQUIRED_TABLES = ('scans',)             # a restored file must at least look like a WebGuard history database
BACKUP_RE = re.compile(r'^webguard-(?:backup|before-restore)-\d{8}-\d{6}(?:-\d+)?\.sqlite3$')
MAX_KEEP_DAYS = 3650
KEEP_BACKUPS = 20


def _utc(ts=None):
    return datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc)


def _exists(db, table):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def init(db):
    db.execute(CONFIG_SCHEMA)
    db.execute('INSERT OR IGNORE INTO housekeeping_config (id) VALUES (1)')


def get_settings(db):
    init(db)
    row = db.execute('SELECT scan_keep_days, check_keep_days, last_prune_utc, last_prune_summary FROM housekeeping_config WHERE id=1').fetchone()
    return {'scan_keep_days': row[0], 'check_keep_days': row[1], 'last_prune_utc': row[2], 'last_prune_summary': row[3]}


def _days(value, name):
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise ValueError(f'{name} must be a whole number of days (0 keeps everything).')
    if n < 0 or n > MAX_KEEP_DAYS:
        raise ValueError(f'{name} must be between 0 and {MAX_KEEP_DAYS} days.')
    return n


def set_settings(db, scan_keep_days, check_keep_days):
    scan_days, check_days = _days(scan_keep_days, 'Scan retention'), _days(check_keep_days, 'Monitor check retention')
    init(db)
    db.execute('UPDATE housekeeping_config SET scan_keep_days=?, check_keep_days=? WHERE id=1', (scan_days, check_days))
    return get_settings(db)


def stats(db, db_path, backup_dir):
    path = Path(db_path)
    counts = {t: db.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0] for t in COUNTED_TABLES if _exists(db, t)}
    scan_bytes = db.execute('SELECT COALESCE(SUM(LENGTH(result_json)),0) FROM scans').fetchone()[0] if _exists(db, 'scans') else 0
    oldest = {}
    if _exists(db, 'scans'):
        oldest['scan'] = db.execute('SELECT MIN(started_utc) FROM scans').fetchone()[0]
    if _exists(db, 'monitor_checks'):
        ts = db.execute('SELECT MIN(ts_epoch) FROM monitor_checks').fetchone()[0]
        oldest['check'] = None if ts is None else _utc(ts).strftime('%Y-%m-%dT%H:%M:%SZ')
    wal = sum(p.stat().st_size for p in (Path(str(path) + '-wal'),) if p.exists())
    return {'db_bytes': (path.stat().st_size if path.exists() else 0) + wal, 'scan_json_bytes': scan_bytes, 'row_counts': counts,
            'oldest': oldest, 'backups': list_backups(backup_dir)}


def prune(db, now=None):
    """Apply the saved retention settings. Returns what was removed. Run VACUUM separately (see vacuum())."""
    now = time.time() if now is None else now
    s = get_settings(db)
    removed = {'scans': 0, 'monitor_checks': 0}
    if s['scan_keep_days'] and _exists(db, 'scans'):
        cutoff = (_utc(now) - timedelta(days=s['scan_keep_days'])).strftime('%Y-%m-%dT%H:%M:%SZ')
        cur = db.execute("""DELETE FROM scans WHERE started_utc < ? AND scan_id NOT IN (
            SELECT s.scan_id FROM scans s JOIN (SELECT base_url, MAX(started_utc) m FROM scans GROUP BY base_url) l
            ON s.base_url = l.base_url AND s.started_utc = l.m)""", (cutoff,))
        removed['scans'] = cur.rowcount
    if s['check_keep_days'] and _exists(db, 'monitor_checks'):
        cur = db.execute('DELETE FROM monitor_checks WHERE ts_epoch < ?', (now - s['check_keep_days'] * 86400,))
        removed['monitor_checks'] = cur.rowcount
    summary = f"removed {removed['scans']} scan(s) and {removed['monitor_checks']} monitor check(s)"
    db.execute('UPDATE housekeeping_config SET last_prune_utc=?, last_prune_summary=? WHERE id=1',
               (_utc(now).strftime('%Y-%m-%dT%H:%M:%SZ'), summary))
    return removed


def vacuum(db_path):
    """Return freed disk space to the OS. Needs its own connection with no open transaction."""
    con = sqlite3.connect(str(db_path), timeout=30, isolation_level=None)
    try:
        con.execute('VACUUM')
    finally:
        con.close()


def _name(kind, now):
    return f"webguard-{kind}-{_utc(now).strftime('%Y%m%d-%H%M%S')}"


def create_backup(db_path, backup_dir, kind='backup', now=None):
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    base, n = _name(kind, now), 0
    while True:
        dest = backup_dir / (base + (f'-{n}' if n else '') + '.sqlite3')
        if not dest.exists():
            break
        n += 1
    src, dst = sqlite3.connect(str(db_path), timeout=30), sqlite3.connect(str(dest))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    if kind == 'backup':
        _trim(backup_dir)
    return {'name': dest.name, 'bytes': dest.stat().st_size}


def _trim(backup_dir, keep=KEEP_BACKUPS):
    """Keep the newest `keep` manual backups; safety copies made before a restore are never deleted automatically."""
    manual = sorted((p for p in Path(backup_dir).glob('webguard-backup-*.sqlite3')), key=lambda p: p.name, reverse=True)
    for old in manual[keep:]:
        old.unlink(missing_ok=True)


def list_backups(backup_dir):
    d = Path(backup_dir)
    if not d.is_dir():
        return []
    rows = [{'name': p.name, 'bytes': p.stat().st_size, 'modified_utc': _utc(p.stat().st_mtime).strftime('%Y-%m-%dT%H:%M:%SZ'),
             'kind': 'safety copy' if '-before-restore-' in p.name else 'backup'}
            for p in d.iterdir() if p.is_file() and BACKUP_RE.match(p.name)]
    return sorted(rows, key=lambda r: r['name'], reverse=True)


def backup_path(backup_dir, name):
    """Resolve a backup name from the user, refusing anything that is not a file WebGuard itself created."""
    if not isinstance(name, str) or not BACKUP_RE.match(name):
        raise ValueError('Unknown backup name.')
    p = Path(backup_dir) / name
    if not p.is_file():
        raise ValueError('That backup file no longer exists.')
    return p


def restore_backup(db_path, backup_dir, name, now=None):
    src_path = backup_path(backup_dir, name)
    check = sqlite3.connect(f'file:{src_path.as_posix()}?mode=ro', uri=True)
    try:
        try:
            ok = check.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
            tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.DatabaseError:
            raise ValueError('That file is not a valid SQLite database.')
    finally:
        check.close()
    if not ok:
        raise ValueError('The backup failed its integrity check and was not restored.')
    if not set(REQUIRED_TABLES) <= tables:
        raise ValueError('That file does not look like a WebGuard history database.')
    safety = create_backup(db_path, backup_dir, kind='before-restore', now=now)
    src, dst = sqlite3.connect(f'file:{src_path.as_posix()}?mode=ro', uri=True), sqlite3.connect(str(db_path), timeout=30)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    return {'restored': name, 'safety_copy': safety['name']}

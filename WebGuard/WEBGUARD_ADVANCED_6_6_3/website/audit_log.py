# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Local audit log: who ran which investigation or action, and when (standard library only).

WebGuard has no user accounts. The "actor" is the operating-system account (and computer name) that is running the
program, so the log shows which workstation login performed an action, not an authenticated person. Entries are
append-only through the application (no edit or delete route), the table keeps the newest 5,000 rows, and the CSV
export neutralises spreadsheet formula injection. Detail text is short and never contains secrets or log content.
"""
import getpass
import json
import platform
import time

SCHEMA = """CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '')"""
MAX_ROWS = 5000
ACTIONS = {'investigation_run': 'Investigation run', 'investigation_deleted': 'Investigation case deleted', 'verify_fix': 'Verify fix re-check',
           'attacker_lookup': 'Attacker network lookup', 'attacker_networks_bulk': 'Bulk attacker network lookup', 'source_selftest': 'Source self-test',
           'link_map_lookup': 'Link map network lookup', 'queue_status': 'Queue item status change',
           'nemesiis_log_check': 'NemesIIS log check', 'nemesiis_host_check': 'NemesIIS host check', 'nemesiis_report': 'NemesIIS report download',
           'log_source_add': 'Log source added'}


def actor():
    try:
        return f'{getpass.getuser()}@{platform.node() or "this-computer"}'
    except Exception:
        return 'unknown'


def init(db):
    db.execute(SCHEMA)


def record(db, action, target='', detail=None, actor_name=None, now=None):
    init(db)
    text = detail if isinstance(detail, str) else json.dumps(detail or {}, separators=(',', ':'), sort_keys=True)
    db.execute('INSERT INTO audit_log (ts_utc, actor, action, target, detail) VALUES (?,?,?,?,?)',
               (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() if now is None else now)), (actor_name or actor())[:120],
                str(action)[:60], str(target or '')[:200], text[:500]))
    db.execute('DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT ?)', (MAX_ROWS,))


def recent(db, limit=100):
    init(db)
    cols = ('id', 'ts_utc', 'actor', 'action', 'target', 'detail')
    rows = db.execute('SELECT id, ts_utc, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?', (max(1, min(int(limit), MAX_ROWS)),)).fetchall()
    out = []
    for r in rows:
        d = dict(zip(cols, r))
        d['action_label'] = ACTIONS.get(d['action'], d['action'])
        out.append(d)
    return out


def _safe_cell(value):
    text = str(value)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def to_csv(rows):
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\n')
    w.writerow(['time_utc', 'actor', 'action', 'target', 'detail'])
    for r in reversed(rows):                       # oldest first in the export
        w.writerow([_safe_cell(r[k]) for k in ('ts_utc', 'actor', 'action_label', 'target', 'detail')])
    return buf.getvalue()

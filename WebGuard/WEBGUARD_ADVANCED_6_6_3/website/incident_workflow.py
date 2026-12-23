# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Incident workflow (Open -> Assigned -> Resolved -> Closed) and dashboard metrics.

Status changes are made by the person using the dashboard and stored locally in SQLite.
Marking an item resolved does not fix anything: if the monitor, feed or scan still reports
it, the queue keeps showing it (flagged as still detected). Metrics are computed only from
timestamps stored here and in the monitor; nothing is estimated.
"""
import sqlite3
from datetime import datetime, timezone

STATUSES = ('open', 'assigned', 'resolved', 'closed')
ALLOWED = {'open': {'assigned', 'resolved'}, 'assigned': {'resolved', 'open'},
           'resolved': {'closed', 'open'}, 'closed': {'open'}}
SCHEMA = """CREATE TABLE IF NOT EXISTS incident_workflow (
  item_key TEXT PRIMARY KEY, status TEXT NOT NULL, opened_utc TEXT, assigned_utc TEXT,
  resolved_utc TEXT, closed_utc TEXT, updated_utc TEXT NOT NULL, verified_utc TEXT, verify_result TEXT)"""
VERIFY_RESULTS = ('verified_fixed', 'still_detected', 'inconclusive')


def now_iso(now=None):
    return (now or datetime.now(timezone.utc)).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_time(value):
    """Parse the timestamp styles used in WebGuard storage; return aware UTC datetime or None."""
    if not value:
        return None
    text = str(value).strip().replace(' UTC', '').replace('Z', '').replace('T', ' ')
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return datetime.strptime(text[:19] if fmt.endswith('%S') else text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def days_between(a, b):
    x, y = parse_time(a), parse_time(b)
    return None if not x or not y else max(0.0, (y - x).total_seconds() / 86400)


def init(db):
    db.execute(SCHEMA)
    cols = {r[1] for r in db.execute('PRAGMA table_info(incident_workflow)')}      # upgrade tables made by version 2.8
    for col in ('verified_utc', 'verify_result'):
        if col not in cols:
            db.execute(f'ALTER TABLE incident_workflow ADD COLUMN {col} TEXT')


def load(db):
    db.row_factory = sqlite3.Row
    return {r['item_key']: dict(r) for r in db.execute('SELECT * FROM incident_workflow')}


def change_status(db, key, new_status, opened_utc=None, now=None):
    """Apply one allowed transition; return the stored row. Raises ValueError for invalid requests."""
    if new_status not in STATUSES:
        raise ValueError('Status must be one of: ' + ', '.join(STATUSES) + '.')
    init(db)
    db.row_factory = sqlite3.Row
    row = db.execute('SELECT * FROM incident_workflow WHERE item_key=?', (key,)).fetchone()
    current = row['status'] if row else 'open'
    if new_status == current:
        raise ValueError(f'Item is already {current}.')
    if new_status not in ALLOWED[current]:
        raise ValueError(f"An item that is {current} cannot move to {new_status}. Allowed: {', '.join(sorted(ALLOWED[current]))}.")
    stamp = now_iso(now)
    data = dict(row) if row else {'item_key': key, 'opened_utc': opened_utc or stamp, 'assigned_utc': None,
                                  'resolved_utc': None, 'closed_utc': None, 'verified_utc': None, 'verify_result': None}
    if new_status == 'open':                     # reopen: clear later stages and verification, keep the opened time
        data.update(assigned_utc=None, resolved_utc=None, closed_utc=None, verified_utc=None, verify_result=None)
    elif new_status == 'assigned':
        data['assigned_utc'] = stamp
    elif new_status == 'resolved':
        data['resolved_utc'] = stamp
    elif new_status == 'closed':
        data['closed_utc'] = stamp
    data.update(status=new_status, updated_utc=stamp)
    _store(db, data)
    return data


def _store(db, data):
    db.execute('INSERT OR REPLACE INTO incident_workflow (item_key,status,opened_utc,assigned_utc,resolved_utc,closed_utc,updated_utc,'
               'verified_utc,verify_result) VALUES (:item_key,:status,:opened_utc,:assigned_utc,:resolved_utc,:closed_utc,:updated_utc,'
               ':verified_utc,:verify_result)', data)


def record_verification(db, key, result, opened_utc=None, now=None):
    """Store the outcome of a re-check. 'verified_fixed' closes the item (the fresh check no longer reports it);
    other outcomes leave the status unchanged and only record what was observed."""
    if result not in VERIFY_RESULTS:
        raise ValueError('Unknown verification result.')
    init(db)
    db.row_factory = sqlite3.Row
    row = db.execute('SELECT * FROM incident_workflow WHERE item_key=?', (key,)).fetchone()
    stamp = now_iso(now)
    data = dict(row) if row else {'item_key': key, 'status': 'open', 'opened_utc': opened_utc or stamp, 'assigned_utc': None,
                                  'resolved_utc': None, 'closed_utc': None}
    data.update(verified_utc=stamp, verify_result=result, updated_utc=stamp)
    if result == 'verified_fixed':
        data.update(status='closed', resolved_utc=data.get('resolved_utc') or stamp, closed_utc=stamp)
    _store(db, data)
    return data


def apply_status(items, workflow):
    for i in items:
        w = workflow.get(i['key'])
        i['status'] = w['status'] if w else 'open'
        i['still_detected'] = i['status'] in ('resolved', 'closed')
        i['verify_result'] = w.get('verify_result') if w else None
        i['verified_utc'] = w.get('verified_utc') if w else None
    return items


def _avg(values):
    values = [v for v in values if v is not None]
    return round(sum(values) / len(values), 2) if values else None


def metrics(items, workflow, monitor_recent, now=None):
    """Dashboard numbers: risk, open share, resolve time, per-site ageing, lifecycle counts, ticker."""
    current = now or datetime.now(timezone.utc)
    active = [i for i in items if i.get('status', 'open') in ('open', 'assigned')]
    counts = {s: 0 for s in STATUSES}
    for w in workflow.values():
        counts[w['status']] = counts.get(w['status'], 0) + 1
    counts['open'] = len(active) - sum(1 for i in active if i['status'] == 'assigned')
    counts['assigned'] = sum(1 for i in active if i['status'] == 'assigned')
    tracked = sum(counts.values())

    done = [w for w in workflow.values() if w['status'] in ('resolved', 'closed')]
    ttr = [days_between(w['opened_utc'], w['resolved_utc']) for w in done]
    ages = {}
    for i in active:
        age = days_between(i.get('since'), now_iso(current))
        if age is not None:
            a = ages.setdefault(i['site'], {'site': i['site'], 'oldest_days': 0.0, 'items': 0})
            a['oldest_days'] = round(max(a['oldest_days'], age), 1)
            a['items'] += 1
    aging = sorted(ages.values(), key=lambda a: -a['oldest_days'])[:8]

    ticker = []
    for m in monitor_recent or []:
        resolved = m.get('status') == 'resolved'
        ticker.append({'state': 'Completed' if resolved else 'Open', 'time': (m.get('resolved_utc') if resolved else m.get('opened_utc')) or '',
                       'text': m.get('title') or 'Monitor incident', 'site_id': m.get('target_id'), 'severity': m.get('severity')})
    ticker.sort(key=lambda t: t['time'], reverse=True)

    return {
        'overall_risk': max((i['score'] for i in active), default=0),
        'open_share_percent': round(100 * len(active) / tracked) if tracked else None,
        'mean_days_to_resolve': _avg(ttr),
        'resolved_samples': len([v for v in ttr if v is not None]),
        'stage_days': {'open_to_assigned': _avg([days_between(w['opened_utc'], w['assigned_utc']) for w in workflow.values()]),
                       'assigned_to_resolved': _avg([days_between(w['assigned_utc'], w['resolved_utc']) for w in workflow.values()]),
                       'resolved_to_closed': _avg([days_between(w['resolved_utc'], w['closed_utc']) for w in workflow.values()])},
        'lifecycle': counts, 'aging': aging, 'ticker': ticker[:12],
        'note': 'Resolve time uses the time you mark an item resolved, so it measures your handling time, not when the underlying issue was fixed.',
    }

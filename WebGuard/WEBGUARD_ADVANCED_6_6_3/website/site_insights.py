# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Change timeline, certificate expiry calendar and weekly summary (read-only, standard library only).

Everything here is computed from data WebGuard already stores: monitor incidents and their events,
saved scans, incident workflow rows and grade history. Nothing makes a network request and nothing
is estimated. A timeline entry is an observation of what WebGuard recorded, not proof of cause.
"""
from datetime import datetime, timedelta, timezone
from html import escape

from incident_workflow import parse_time
from scan_diff import diff_scans

EXPIRY_WINDOW_DAYS = 90
BUCKETS = (('expired', None, -1), ('7 days', 0, 7), ('14 days', 8, 14), ('30 days', 15, 30),
           ('60 days', 31, 60), ('90 days', 61, 90))

# monitor condition key -> (timeline kind, plain-language label)
MONITOR_LABELS = {
    'down': ('outage', 'Outage'), 'slow': ('performance', 'Slow response'),
    'http_status': ('http', 'HTTP status'), 'dns_changed': ('dns', 'DNS change'),
    'headers_removed': ('headers', 'Security header lost'), 'headers_changed': ('headers', 'Security header changed'),
    'headers_missing': ('headers', 'Security headers missing'), 'content_changed': ('content', 'Content changed'),
    'tls_expiry': ('certificate', 'Certificate expiry'), 'tls_changed': ('certificate', 'Certificate renewed or replaced'),
    'tls_error': ('certificate', 'TLS handshake failed'), 'tls_trust': ('certificate', 'Certificate trust problem'),
}


def _iso(value):
    dt = parse_time(value)
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ') if dt else None


def _now(now):
    return now or datetime.now(timezone.utc)


def build_timeline(site, monitor_incidents, target_hosts, scans, workflow, limit=150):
    """One newest-first history for `site` (a hostname).

    monitor_incidents: list of incident dicts with an `events` list (from Monitor.incidents).
    target_hosts: {target_id: hostname}.   scans: saved scan result dicts for this site.
    workflow: {item_key: workflow row}; keys look like 'source|site|title'.
    """
    events = []

    def add(ts, kind, label, detail='', severity=None, source='monitor'):
        stamp = _iso(ts)
        if stamp:
            events.append({'ts': stamp, 'kind': kind, 'label': label, 'detail': detail or '',
                           'severity': severity, 'source': source})

    for inc in monitor_incidents or []:
        if target_hosts.get(inc.get('target_id')) != site:
            continue
        kind, label = MONITOR_LABELS.get(inc.get('key'), ('monitor', inc.get('title') or 'Monitor condition'))
        for ev in inc.get('events') or []:
            if ev.get('kind') == 'opened':
                add(ev.get('ts_utc'), kind, label, ev.get('detail'), inc.get('severity'))
            elif ev.get('kind') == 'changed':
                add(ev.get('ts_utc'), kind, label + ' (updated)', ev.get('detail'), inc.get('severity'))
            elif ev.get('kind') == 'recovered':
                add(ev.get('ts_utc'), 'recovered', label + ' cleared', ev.get('detail'), None)

    ordered = sorted((s for s in scans or [] if s.get('started_utc')), key=lambda s: _iso(s['started_utc']) or '')
    for i, scan in enumerate(ordered):
        risk = (scan.get('risk') or {}).get('overall')
        summary = scan.get('summary') or {}
        bits = [f"{summary.get('pages', len(scan.get('pages', [])))} pages"]
        if risk:
            bits.append(f'risk {risk}')
        add(scan['started_utc'], 'scan', 'Scan completed', ', '.join(bits), None, 'scan')
        if i == 0:
            continue
        d = diff_scans(ordered[i - 1], scan)
        lost = sorted({h for c in d['header_changes'] for h in c['now_missing']})
        gained = sorted({h for c in d['header_changes'] for h in c['now_present']})
        if lost:
            add(scan['started_utc'], 'headers', 'Security headers lost between scans', ', '.join(lost), 'medium', 'scan')
        if gained:
            add(scan['started_utc'], 'improved', 'Security headers added between scans', ', '.join(gained), None, 'scan')
        if d['findings_added']:
            add(scan['started_utc'], 'finding', f"{len(d['findings_added'])} new review indicator(s)",
                ', '.join(sorted({f['type'] for f in d['findings_added'] if f.get('type')})), 'medium', 'scan')
        if d['findings_resolved']:
            add(scan['started_utc'], 'improved', f"{len(d['findings_resolved'])} review indicator(s) no longer seen", '', None, 'scan')
        if d['risk']['changed']:
            add(scan['started_utc'], 'risk', 'Overall risk label changed', f"{d['risk']['before']} -> {d['risk']['after']}", None, 'scan')
        new_domains = (d.get('third_party') or {}).get('new_domains') or []
        if new_domains:
            add(scan['started_utc'], 'script', 'New external script domain(s)', ', '.join(map(str, new_domains))[:200], 'low', 'scan')

    stages = (('assigned_utc', 'Item assigned'), ('resolved_utc', 'Item marked resolved'), ('closed_utc', 'Item closed'))
    for key, row in (workflow or {}).items():
        parts = key.split('|', 2)
        if len(parts) < 3 or parts[1] != site:
            continue
        for col, label in stages:
            add(row.get(col), 'workflow', label, parts[2], None, 'workflow')
        if row.get('verified_utc'):
            add(row['verified_utc'], 'workflow', 'Fix check: ' + str(row.get('verify_result') or '').replace('_', ' '), parts[2], None, 'workflow')

    events.sort(key=lambda e: e['ts'], reverse=True)
    return events[:max(1, min(limit, 500))]


def expiry_calendar(targets, now=None, window_days=EXPIRY_WINDOW_DAYS):
    """Certificate expiry dates from each monitor's last stored TLS reading. No domain registration data is used."""
    current = _now(now)
    rows, unknown, later = [], [], 0
    for t in targets or []:
        days, checked = t.get('tls_days'), parse_time(t.get('last_check_utc'))
        if days is None or not checked:
            if str(t.get('url', '')).lower().startswith('https'):
                unknown.append(t.get('url'))
            continue
        expires = checked + timedelta(days=days)
        left = (expires.date() - current.date()).days
        if left > window_days:
            later += 1
            continue
        bucket = next((name for name, lo, hi in BUCKETS if (left <= hi if lo is None else lo <= left <= hi)), '90 days')
        rows.append({'url': t.get('url'), 'expires': expires.strftime('%Y-%m-%d'), 'days_left': left, 'bucket': bucket,
                     'checked_utc': _iso(t.get('last_check_utc'))})
    rows.sort(key=lambda r: r['days_left'])
    counts = {name: sum(1 for r in rows if r['bucket'] == name) for name, _, _ in BUCKETS}
    return {'window_days': window_days, 'items': rows, 'counts': counts, 'beyond_window': later,
            'no_reading': sorted(set(unknown)),
            'note': 'Dates come from the last certificate reading of each website monitor (expiry = reading date + days remaining). '
                    'Domain registration expiry is not covered because it needs an extra lookup service.'}


def weekly_report(now, grades, old_scores, scans, monitor_incidents, target_hosts, active_items, workflow, expiry):
    """Numbers for the one-page summary. `grades` are health-grade dicts; `old_scores` is {site: score a week ago}."""
    current = _now(now)
    since = current - timedelta(days=7)

    def recent(value):
        dt = parse_time(value)
        return bool(dt and dt >= since)

    sites = []
    for g in grades or []:
        old = (old_scores or {}).get(g['site'])
        change = None if old is None or g.get('score') is None else g['score'] - old
        sites.append({'site': g['site'], 'grade': g.get('grade'), 'score': g.get('score'), 'week_ago_score': old,
                      'change': change, 'direction': 'no earlier data' if change is None else 'better' if change > 0 else 'worse' if change < 0 else 'same'})
    opened = [i for i in monitor_incidents or [] if recent(i.get('opened_utc'))]
    cleared = [i for i in monitor_incidents or [] if recent(i.get('resolved_utc'))]
    done = [(k, w) for k, w in (workflow or {}).items() if recent(w.get('resolved_utc'))]
    oldest = None
    for i in active_items or []:
        dt = parse_time(i.get('since'))
        if dt and (oldest is None or dt < oldest[0]):
            oldest = (dt, i)
    oldest_item = None if oldest is None else {'site': oldest[1]['site'], 'title': oldest[1]['title'], 'severity': oldest[1].get('severity'),
                                                'days_open': round((current - oldest[0]).total_seconds() / 86400, 1)}
    return {
        'generated_utc': current.strftime('%Y-%m-%d %H:%M UTC'), 'period_start_utc': since.strftime('%Y-%m-%d'),
        'sites': sites, 'scans_this_week': sum(1 for s in scans or [] if recent(s.get('started_utc'))),
        'incidents_opened': len(opened), 'incidents_cleared': len(cleared), 'items_resolved_by_you': len(done),
        'open_items': len(active_items or []),
        'open_by_severity': {sev: sum(1 for i in active_items or [] if i.get('severity') == sev) for sev in ('High', 'Medium', 'Low')},
        'top_open': [{'site': i['site'], 'title': i['title'], 'score': i['score'], 'severity': i.get('severity')} for i in (active_items or [])[:8]],
        'oldest_open': oldest_item,
        'expiring_30_days': [r for r in (expiry or {}).get('items', []) if r['days_left'] <= 30],
        'host_count': len(set((target_hosts or {}).values())),
    }


def render_report_html(r):
    """Self-contained, printable one-page HTML. Every dynamic value is escaped."""
    e = lambda v: escape(str(v if v is not None else '-'))
    rows = ''.join(
        f"<tr><td>{e(s['site'])}</td><td>{e(s['grade'])}</td><td>{e(s['score'])}</td>"
        f"<td>{'-' if s['change'] is None else format(s['change'], '+d')}</td><td>{e(s['direction'])}</td></tr>" for s in r['sites']
    ) or '<tr><td colspan="5">No sites tracked yet.</td></tr>'
    top = ''.join(f"<li><b>{e(i['severity'])}</b> {e(i['site'])}: {e(i['title'])} (score {e(i['score'])})</li>" for i in r['top_open']) or '<li>Nothing open.</li>'
    exp = ''.join(f"<li>{e(x['url'])}: {e(x['expires'])} ({'expired' if x['days_left'] < 0 else str(x['days_left']) + ' days'})</li>" for x in r['expiring_30_days']) or '<li>None in the next 30 days.</li>'
    o = r['oldest_open']
    oldest = 'No open items.' if not o else f"{e(o['title'])} on {e(o['site'])}, open for {e(o['days_open'])} days."
    sev = ', '.join(f'{k} {v}' for k, v in r['open_by_severity'].items() if v) or 'none'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebGuard weekly summary</title><style>body{{font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif;max-width:820px;margin:28px auto;padding:0 18px;color:#14213d}}
h1{{font-size:24px;margin:0}}h2{{font-size:16px;border-bottom:2px solid #1fa8ff;padding-bottom:3px;margin-top:22px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #c8d3e6;padding:6px 9px;text-align:left}}th{{background:#eef3fb}}.k{{display:flex;gap:10px;flex-wrap:wrap}}.k div{{flex:1;min-width:120px;border:1px solid #c8d3e6;padding:8px 10px}}
.k b{{display:block;font-size:22px}}small{{color:#556}}@media print{{body{{margin:0}}}}</style></head><body>
<h1>WebGuard weekly summary</h1><small>Period from {e(r['period_start_utc'])} · generated {e(r['generated_utc'])}</small>
<div class="k" style="margin-top:14px"><div><b>{e(r['scans_this_week'])}</b>scans</div><div><b>{e(r['incidents_opened'])}</b>monitor incidents opened</div>
<div><b>{e(r['incidents_cleared'])}</b>monitor incidents cleared</div><div><b>{e(r['open_items'])}</b>items still open</div></div>
<h2>Grades: better or worse than a week ago</h2><table><tr><th>Site</th><th>Grade</th><th>Score</th><th>Change</th><th>Direction</th></tr>{rows}</table>
<h2>Items still open ({e(sev)})</h2><ol>{top}</ol><h2>Oldest unresolved item</h2><p>{oldest}</p>
<h2>Certificates expiring within 30 days</h2><ul>{exp}</ul>
<p><small>Built from data WebGuard stored on this computer. Grades and scores summarise observed hygiene and are not a security guarantee; change is measured against the closest stored grade point at least a week old.</small></p></body></html>"""


def changes_since(events, grade_changes, since, now=None, limit=10):
    """Summarise what happened after `since` (a datetime) for the "since your last visit" banner.

    events: timeline events (dicts with ts, kind, label, severity, source, site). grade_changes: [{'site','before','after'}].
    Counts are of recorded observations, not a judgement of cause.
    """
    fresh = [e for e in events or [] if (parse_time(e.get('ts')) or since) > since]
    fresh.sort(key=lambda e: e['ts'], reverse=True)
    problems = [e for e in fresh if e.get('severity') and e.get('kind') not in ('recovered', 'improved', 'scan')]
    cleared = [e for e in fresh if e.get('kind') in ('recovered', 'improved')]
    resolved = [e for e in fresh if e.get('label') == 'Item marked resolved']
    scans = [e for e in fresh if e.get('kind') == 'scan']
    worse = [g for g in grade_changes or [] if g['after'] > g['before']]       # letters: later in the alphabet = worse
    better = [g for g in grade_changes or [] if g['after'] < g['before']]
    return {'since_utc': since.strftime('%Y-%m-%dT%H:%M:%SZ'), 'new_problems': len(problems), 'cleared': len(cleared),
            'items_resolved': len(resolved), 'scans': len(scans), 'grades_worse': worse, 'grades_better': better,
            'events': [e for e in fresh if e.get('kind') != 'scan'][:max(1, limit)],
            'quiet': not (problems or cleared or resolved or scans or worse or better)}

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Attack pulse: per-minute rate, pressure level, country leaderboard and "lead" counts for the live attack map.

Read-only and standard library only. Built purely from the attack-like requests already held in memory by the log
watcher (attack_logs.AttackMonitor) plus cached IP locations. Nothing is simulated: a minute with no recorded event is 0.
Pressure is a plain, explainable rule on request counts, not a prediction. A 2xx/3xx answer to an injection or file-probe
request is a LEAD to review, never proof that the attack worked.
"""
import time

MIN_MINUTES, MAX_MINUTES = 5, 180
LEAD_TYPES = ('sql_injection', 'xss', 'path_traversal', 'command_injection', 'sensitive_file_probe')


def _status(e):
    try:
        return int(e.get('status'))
    except (TypeError, ValueError):
        return None


def pressure(last5, previous):
    """Compare the last 5 minutes with the average 5-minute block before them. Returns (level, reason)."""
    if last5 == 0:
        return 'quiet', 'No attack-like requests in the last 5 minutes.'
    base = previous / 11 if previous else 0  # up to 55 earlier minutes = 11 blocks of 5
    if last5 >= 10 and (base == 0 or last5 >= 3 * base):
        return 'surge', '%d requests in 5 minutes, at least 3x the earlier hourly pace (%.1f per 5 min).' % (last5, base)
    if last5 >= 5 and (base == 0 or last5 >= 1.5 * base):
        return 'elevated', '%d requests in 5 minutes, above the earlier hourly pace (%.1f per 5 min).' % (last5, base)
    return 'steady', '%d requests in 5 minutes, in line with the earlier hourly pace (%.1f per 5 min).' % (last5, base)


def build(events, geo_peek=None, now=None, minutes=60):
    now = time.time() if now is None else now
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 60
    minutes = max(MIN_MINUTES, min(MAX_MINUTES, minutes))
    end = int(now // 60)
    first = end - minutes + 1
    buckets = [{'t': (first + i) * 60, 'total': 0, 'high': 0} for i in range(minutes)]
    countries, leads, total = {}, {}, 0
    last5 = prev = 0
    for e in events or []:
        ts = e.get('ts') if isinstance(e, dict) else None
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            continue
        m = int(ts // 60)
        if m < first or m > end:
            continue
        b = buckets[m - first]
        b['total'] += 1
        if e.get('severity') == 'high':
            b['high'] += 1
        total += 1
        age = now - ts
        if age <= 300:
            last5 += 1
        elif age <= 3600:
            prev += 1
        g = (geo_peek(e.get('ip')) if geo_peek else None) or {}
        if g.get('available'):
            key = g.get('country') or 'Unknown'
            c = countries.setdefault(key, {'country': key, 'code': (g.get('country_code') or '').lower(), 'lat': g.get('lat'),
                                           'lon': g.get('lon'), 'count': 0, 'high': 0, 'ips': set()})
            c['count'] += 1
            c['high'] += e.get('severity') == 'high'
            c['ips'].add(e.get('ip'))
        st = _status(e)
        if st is not None and 200 <= st < 400 and any(t in LEAD_TYPES for t in e.get('types') or ()):
            k = (e.get('site'), (e.get('path') or '').split('?')[0][:120])
            l = leads.setdefault(k, {'site': k[0], 'path': k[1], 'count': 0, 'status': st, 'last_ts': 0, 'ips': set()})
            l['count'] += 1
            l['last_ts'] = max(l['last_ts'], ts)
            l['ips'].add(e.get('ip'))
    level, reason = pressure(last5, prev)
    top = sorted(countries.values(), key=lambda c: (-c['count'], c['country']))[:8]
    for c in top:
        c['ips'] = len(c['ips'])
    lead_list = sorted(leads.values(), key=lambda l: (-l['count'], -l['last_ts']))[:5]
    for l in lead_list:
        l['ips'] = len(l['ips'])
    return {'minutes': minutes, 'buckets': buckets, 'total': total, 'peak': max((b['total'] for b in buckets), default=0),
            'last_5_min': last5, 'pressure': level, 'pressure_reason': reason, 'countries': top, 'leads': lead_list,
            'leads_total': sum(l['count'] for l in leads.values()), 'now': int(now)}

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Explainable A-F health grade per website (standard library only).

The grade combines what WebGuard has actually observed: security headers (latest scan, or the monitor if the
site was never scanned), TLS certificate state and reachability (monitor), active incident-queue items and
external scripts without integrity attributes (latest scan). Every deduction is listed. A grade is a summary
of observed hygiene, not a security guarantee: an A does not mean a site is free of vulnerabilities.
"""
import time

HEADER_COUNT = 5
HEADER_MAX = 30
SEVERITY_POINTS = {'High': (12, 30), 'Medium': (5, 15), 'Low': (2, 6)}   # per item, cap
SRI_POINTS, SRI_CAP = 2, 8
SCHEMA = 'CREATE TABLE IF NOT EXISTS grade_history (site TEXT NOT NULL, ts_epoch REAL NOT NULL, score INTEGER NOT NULL)'
HISTORY_GAP_SECONDS = 3300          # record at most one history point per ~hour per site


def letter(score):
    return 'A' if score >= 90 else 'B' if score >= 80 else 'C' if score >= 70 else 'D' if score >= 60 else 'F'


HEADER_NAMES = {'content-security-policy': 'Content-Security-Policy', 'strict-transport-security': 'Strict-Transport-Security',
                'x-content-type-options': 'X-Content-Type-Options', 'referrer-policy': 'Referrer-Policy',
                'permissions-policy': 'Permissions-Policy'}
FIX_FIRST_COUNT = 3


def _header_name(key):
    return HEADER_NAMES.get(key, key)


def rank_fixes(raw_score, candidates, count=FIX_FIRST_COUNT):
    """Top `count` candidate fixes by points regained. Each candidate is {'action','gain','detail'}.

    Each fix is evaluated on its own against the current score (not cumulatively), so the gains can
    overlap only where the same deduction is rounded in two places; the panel says "up to".
    """
    now = max(0, min(100, raw_score))
    out = []
    for c in candidates:
        after = min(100, now + c['gain'])
        if after <= now:
            continue
        out.append({'action': c['action'], 'gain': after - now, 'detail': c['detail'],
                    'grade_from': letter(now), 'grade_to': letter(after), 'score_after': after})
    out.sort(key=lambda c: (-c['gain'], c['action']))
    return out[:count]


def grade_site(site, scan=None, monitor=None, active_items=None):
    factors, score = [], 100
    fixes = []

    def deduct(label, points, detail):
        nonlocal score
        if points > 0:
            score -= points
            factors.append({'label': label, 'points': -points, 'detail': detail})

    pages = [p for p in (scan or {}).get('pages', []) if p.get('security_headers')]
    if pages:
        missing = sum(1 for p in pages for ok in p['security_headers'].values() if not ok)
        total = len(pages) * HEADER_COUNT
        ded = round(HEADER_MAX * missing / total)
        deduct('Security headers', ded, f'{missing} of {total} header checks missing across {len(pages)} page(s)')
        per_header = {}
        for p in pages:
            for key, ok in p['security_headers'].items():
                if not ok:
                    per_header[key] = per_header.get(key, 0) + 1
        for key, n in per_header.items():
            fixes.append({'action': f'Add the {_header_name(key)} header', 'gain': ded - round(HEADER_MAX * (missing - n) / total),
                          'detail': f'missing on {n} of {len(pages)} scanned page(s)'})
        header_text = f'{total - missing}/{total} header checks present'
    elif monitor and monitor.get('up') is not None and monitor.get('missing_headers') is not None:
        missing = monitor['missing_headers']
        tracked = max(1, monitor.get('tracked_headers') or HEADER_COUNT, missing)
        ded = round(HEADER_MAX * missing / tracked)
        deduct('Security headers', ded, f'{missing} of {tracked} tracked headers missing on the home page')
        for key in monitor.get('missing_header_names') or []:
            fixes.append({'action': f'Add the {_header_name(key)} header', 'gain': ded - round(HEADER_MAX * (missing - 1) / tracked),
                          'detail': 'missing on the home page'})
        header_text = f'{tracked - missing}/{tracked} headers present'
    else:
        header_text = None

    tls_text = None
    if monitor:
        days = monitor.get('tls_days')
        if days is not None:
            tls_text = f'cert {days} days'
            pts = 25 if days <= 7 else 10 if days <= 30 else 0
            deduct('TLS certificate', pts, f'certificate expires in {days} day(s)')
            if pts:
                fixes.append({'action': 'Renew the TLS certificate', 'gain': pts, 'detail': f'expires in {days} day(s)'})
        if monitor.get('chain_trusted') is False:
            deduct('TLS trust', 20, 'certificate chain not trusted')
            fixes.append({'action': 'Fix the certificate chain', 'gain': 20, 'detail': 'the chain is not trusted'})
        if monitor.get('up') is False:
            deduct('Availability', 25, 'site did not respond at the last check')
            fixes.append({'action': 'Bring the site back online', 'gain': 25, 'detail': 'no response at the last check'})

    active = active_items or []
    for level, (per_item, cap) in SEVERITY_POINTS.items():
        n = sum(1 for i in active if i.get('severity') == level)
        ded = min(cap, per_item * n)
        deduct(f'{level} priority items', ded, f'{n} active item(s) at {level.lower()} priority')
        if ded:
            fixes.append({'action': f'Resolve the {n} {level.lower()}-priority item(s) in the queue', 'gain': ded,
                          'detail': 'clears every active item at this priority'})

    domains = [d for d in ((scan or {}).get('third_party') or {}).get('domains', []) if d.get('sri') in ('none', 'partial')]
    sri = min(SRI_CAP, SRI_POINTS * len(domains))
    deduct('External scripts without integrity', sri, f'{len(domains)} external domain(s) load scripts without SRI')
    if sri:
        fixes.append({'action': 'Add integrity (SRI) attributes to external scripts', 'gain': sri,
                      'detail': f'{len(domains)} external domain(s) load scripts without SRI'})

    if not pages and not monitor:
        return {'site': site, 'score': None, 'grade': None, 'factors': [], 'summary': 'No scan or monitor data yet',
                'active_items': len(active), 'has_scan': False, 'has_monitor': False, 'fix_first': []}
    raw_score = score
    score = max(0, min(100, score))
    parts = [t for t in (header_text, tls_text, f'{len(active)} active') if t]
    return {'site': site, 'score': score, 'grade': letter(score), 'factors': factors, 'summary': ' · '.join(parts),
            'active_items': len(active), 'has_scan': bool(pages), 'has_monitor': bool(monitor),
            'fix_first': rank_fixes(raw_score, fixes)}


def record_and_trend(db, site, score, now=None):
    """Store a history point (at most hourly) and compare with the previous recorded grade."""
    db.execute(SCHEMA)
    now = time.time() if now is None else now
    prev = db.execute('SELECT score FROM grade_history WHERE site=? AND ts_epoch<=? ORDER BY ts_epoch DESC LIMIT 1',
                      (site, now - HISTORY_GAP_SECONDS)).fetchone()
    recent = db.execute('SELECT 1 FROM grade_history WHERE site=? AND ts_epoch>?', (site, now - HISTORY_GAP_SECONDS)).fetchone()
    if not recent and score is not None:
        db.execute('INSERT INTO grade_history VALUES (?,?,?)', (site, now, score))
        db.execute('DELETE FROM grade_history WHERE site=? AND ts_epoch NOT IN '
                   '(SELECT ts_epoch FROM grade_history WHERE site=? ORDER BY ts_epoch DESC LIMIT 100)', (site, site))
    if prev is None or score is None:
        return {'direction': 'new', 'previous_grade': None}
    p = prev[0]
    return {'direction': 'up' if score > p else 'down' if score < p else 'same', 'previous_grade': letter(p)}

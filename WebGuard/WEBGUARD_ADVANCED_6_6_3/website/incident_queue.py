# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Unified, explainable incident queue (read-only, standard library only).

Merges three evidence sources into one ranked list:
  * open website-monitor incidents (uptime, TLS, DNS, headers, content ...)
  * open threat-feed correlations (monitored DNS IP matches a public indicator)
  * review findings and orphan candidates from the latest saved scan per site
  * grouped attack-log items (attack-like requests that got a normal response, login bursts, scanning)

The score (0-100) is a triage priority, not a measure of confirmed compromise.
Every item lists the reasons that produced its score so it can be checked.
"""
from urllib.parse import urlsplit

MONITOR_BASE = {'critical': 90, 'high': 70, 'medium': 45, 'low': 20, 'info': 5}
SCAN_BASE = {'high risk': 70, 'moderate risk': 45, 'low risk': 20}
CORRELATION_BASE = 60
COMPOUND_SCORE = 95
CORROBORATION_BONUS = 10


def site_key(url):
    """Hostname used to relate evidence from different sources to one website."""
    try:
        return (urlsplit(url if '//' in str(url) else '//' + str(url)).hostname or str(url)).lower()
    except ValueError:
        return str(url).lower()


def label(score):
    return 'High' if score >= 70 else 'Medium' if score >= 40 else 'Low'


def _item(source, site, title, detail, score, since, reasons, count=1, ref=None):
    return {'key': f'{source}|{site}|{title}', 'source': source, 'site': site, 'title': title, 'detail': detail, 'score': min(100, int(score)),
            'severity': label(min(100, int(score))), 'since': since, 'reasons': reasons, 'count': count, 'ref': ref}


def build_queue(monitor_incidents, targets, correlations, scans, attack_items=None, investigation_items=None):
    """Return ranked queue items.

    monitor_incidents: open rows with target_id, key, severity, title, detail, opened_utc
    targets: monitor targets with id and url
    correlations: open rows with url, ip, first_seen_utc, last_seen_utc (evidence_json optional)
    scans: latest scan result dict per site
    """
    url_by_target = {t.get('id'): t.get('url') for t in targets or []}
    items = []

    for inc in monitor_incidents or []:
        site = site_key(url_by_target.get(inc.get('target_id'), '') or 'unknown')
        sev = str(inc.get('severity', 'low')).lower()
        base = MONITOR_BASE.get(sev, 20)
        items.append(_item('monitor', site, inc.get('title') or 'Monitor incident', inc.get('detail') or '', base,
                           inc.get('opened_utc'), [f'Monitor severity {sev} (base {base})'],
                           ref={'key': inc.get('key'), 'id': inc.get('id'), 'target_id': inc.get('target_id')}))

    for row in correlations or []:
        site = site_key(row.get('url', ''))
        items.append(_item('threat-feed', site, 'Monitored IP matches a threat-feed indicator',
                           f"{row.get('ip')} appears in a public feed. A match is an investigation lead, not proof of compromise "
                           '(shared hosting, CDN and reused IPs cause false positives).',
                           CORRELATION_BASE, row.get('first_seen_utc'),
                           [f'Exact public-IP match (base {CORRELATION_BASE})'], ref={'ip': row.get('ip')}))

    for scan in scans or []:
        site = site_key(scan.get('base_url', ''))
        started = scan.get('started_utc')
        grouped = {}
        for f in scan.get('findings') or []:
            grouped.setdefault((f.get('type'), str(f.get('risk_level', '')).lower()), []).append(f)
        for (kind, level), group in grouped.items():
            base = SCAN_BASE.get(level, 20)
            items.append(_item('scan', site, f'{kind}', f'{len(group)} page(s), latest scan {started}. Indicator only; verify manually.',
                               base, started, [f"Scan risk level '{level or 'unspecified'}' (base {base})"], count=len(group)))
        orphans = scan.get('orphan_candidates') or []
        if orphans:
            items.append(_item('scan', site, 'Orphan page candidates', f'{len(orphans)} archive-backed candidate(s) in latest scan {started}. '
                               'Candidates only; the crawl may not prove orphan status.', 20, started,
                               ['Orphan candidates are discovery leads (base 20)'], count=len(orphans)))

    items.extend(investigation_items or [])  # findings from saved Investigation Engine cases (investigation/queue_bridge.py)
    items.extend(attack_items or [])         # grouped attack-log items (see attack_insights.py)

    # Compound rule: a DNS change on a site whose IP also matches a threat indicator.
    corr_sites = {i['site'] for i in items if i['source'] == 'threat-feed'}
    for i in items:
        if i['source'] == 'monitor' and i['ref'] and i['ref'].get('key') == 'dns_changed' and i['site'] in corr_sites:
            i['score'] = COMPOUND_SCORE
            i['severity'] = label(COMPOUND_SCORE)
            i['title'] = 'DNS records changed and a monitored IP matches a threat indicator'
            i['reasons'].append(f'Compound rule: DNS change plus threat-feed match on the same site (score {COMPOUND_SCORE})')

    # Corroboration: evidence from more than one source for the same site.
    sources = {}
    for i in items:
        sources.setdefault(i['site'], set()).add(i['source'])
    for i in items:
        if len(sources[i['site']]) > 1 and i['score'] < COMPOUND_SCORE:
            i['score'] = min(100, i['score'] + CORROBORATION_BONUS)
            i['severity'] = label(i['score'])
            i['reasons'].append(f"Corroborated by another source on this site (+{CORROBORATION_BONUS})")

    items.sort(key=lambda i: (-i['score'], i['site'], str(i['since'])))
    for n, i in enumerate(items, 1):
        i['rank'] = n
    return items


def summarize(items):
    return {'total': len(items), 'high': sum(i['severity'] == 'High' for i in items),
            'medium': sum(i['severity'] == 'Medium' for i in items),
            'low': sum(i['severity'] == 'Low' for i in items),
            'sites': len({i['site'] for i in items})}

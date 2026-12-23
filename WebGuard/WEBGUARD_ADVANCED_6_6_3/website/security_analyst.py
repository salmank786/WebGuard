# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Explainable, evidence-led security analyst for WebGuard.

This is a deterministic rules engine, not a hosted LLM. It analyses only attack
indicators already parsed from configured access logs, latest saved scans and
incident queue records. It performs no network requests and takes no actions.
"""
from collections import Counter, defaultdict
import time

LABELS = {
    'sql_injection': 'SQL injection', 'xss': 'Cross-site scripting',
    'path_traversal': 'Path traversal', 'command_injection': 'Command injection',
    'sensitive_file_probe': 'Sensitive-file probe', 'scanner_tool': 'Scanner tool',
    'brute_force': 'Login brute force', 'directory_scan': 'Directory scanning',
}


def _insight(key, title, severity, confidence, summary, evidence, actions, first_ts, last_ts, site=None, source_ip=None):
    return {
        'key': key, 'title': title, 'severity': severity, 'confidence': confidence,
        'summary': summary, 'evidence': evidence[:6], 'recommended_actions': actions[:4],
        'first_seen': int(first_ts), 'last_seen': int(last_ts), 'site': site or 'Unassigned site',
        'source_ip': source_ip,
    }


def analyze(events, scans=None, incidents=None, now=None, window=3600, limit=30):
    """Create explainable investigation leads from existing evidence only."""
    now = time.time() if now is None else now
    recent = [e for e in (events or []) if 0 <= now - float(e.get('ts', 0)) <= window and not e.get('replay')]
    by_source = defaultdict(list)
    by_site = defaultdict(list)
    category_counts = Counter()
    for e in recent:
        ip, site = str(e.get('ip') or 'Unknown'), str(e.get('site') or 'Unassigned site')
        by_source[(site, ip)].append(e)
        by_site[site].append(e)
        category_counts.update(e.get('types') or [])

    insights = []
    for (site, ip), rows in by_source.items():
        rows.sort(key=lambda x: float(x.get('ts', 0)))
        types = sorted({t for e in rows for t in (e.get('types') or [])})
        paths = list(dict.fromkeys(str(e.get('path') or '/') for e in rows))
        first, last = float(rows[0].get('ts', now)), float(rows[-1].get('ts', now))
        statuses = sorted({int(e.get('status') or 0) for e in rows})
        payload_types = {'sql_injection', 'xss', 'path_traversal', 'command_injection'}
        payload_rows = [e for e in rows if payload_types.intersection(e.get('types') or [])]
        successful_status_rows = [e for e in payload_rows if 200 <= int(e.get('status') or 0) < 300]
        server_error_rows = [e for e in payload_rows if int(e.get('status') or 0) >= 500]
        if len(rows) >= 5:
            insights.append(_insight(
                f'burst|{site}|{ip}', 'Concentrated suspicious request burst', 'High' if len(rows) >= 15 else 'Medium',
                'High' if len(rows) >= 10 else 'Moderate',
                f'{len(rows)} attack-like request indicators from one source against this log source in the last hour.',
                [f'{len(rows)} classified requests', f'{len(types)} distinct categories: {", ".join(LABELS.get(t, t) for t in types[:4])}',
                 f'{len(paths)} distinct paths', f'HTTP statuses observed: {", ".join(map(str, statuses))}'],
                ['Review the source IP and request paths in the access logs.', 'Check rate-limiting and authentication controls.',
                 'Compare the timestamps with application and reverse-proxy logs.'], first, last, site, ip))
        if len(types) >= 2 and len(rows) >= 2:
            insights.append(_insight(
                f'multi|{site}|{ip}', 'Multiple attack techniques from one source', 'High' if len(types) >= 3 else 'Medium',
                'Moderate', f'The same source produced indicators across {len(types)} attack categories.',
                [f'Categories: {", ".join(LABELS.get(t, t) for t in types)}', f'{len(rows)} classified requests',
                 f'Paths observed: {", ".join(paths[:3])}'],
                ['Review the full request sequence and user-agent context.', 'Check whether the source reached sensitive application routes.',
                 'Apply defensive controls only after validating legitimate traffic impact.'], first, last, site, ip))
        if successful_status_rows:
            insights.append(_insight(
                f'payload2xx|{site}|{ip}', 'Attack payload received an HTTP success response', 'High', 'Moderate',
                f'{len(successful_status_rows)} payload request(s) received a 2xx response. This does not establish that the payload executed.',
                [f'Payload categories: {", ".join(sorted({LABELS.get(t, t) for e in successful_status_rows for t in e.get("types", []) if t in payload_types}))}',
                 f'Paths: {", ".join(dict.fromkeys(e.get("path", "/") for e in successful_status_rows))[:240]}',
                 f'Status codes: {", ".join(sorted({str(e.get("status")) for e in successful_status_rows}))}'],
                ['Inspect the application response and server-side logs.', 'Check the targeted route for input handling weaknesses.',
                 'Validate safely in an authorised test environment; do not infer exploitation from HTTP 2xx alone.'],
                min(float(e.get('ts', now)) for e in successful_status_rows),
                max(float(e.get('ts', now)) for e in successful_status_rows), site, ip))
        if server_error_rows:
            insights.append(_insight(
                f'payload5xx|{site}|{ip}', 'Server errors followed attack payloads', 'Medium', 'Moderate',
                f'{len(server_error_rows)} payload request(s) were followed by HTTP 5xx responses; this may indicate an application error, not successful compromise.',
                [f'Paths: {", ".join(dict.fromkeys(e.get("path", "/") for e in server_error_rows))[:240]}',
                 f'HTTP statuses: {", ".join(sorted({str(e.get("status")) for e in server_error_rows}))}'],
                ['Correlate timestamps with application error logs.', 'Check whether the errors are reproducible and affect normal users.',
                 'Review input validation and exception handling.'],
                min(float(e.get('ts', now)) for e in server_error_rows),
                max(float(e.get('ts', now)) for e in server_error_rows), site, ip))

    # Cross-reference attack paths with findings in the latest scan for the same host.
    scan_index = defaultdict(set)
    for scan in scans or []:
        base = str(scan.get('base_url') or '')
        host = base.split('://')[-1].split('/')[0].lower()
        for finding in scan.get('findings') or []:
            url = str(finding.get('url') or '')
            path = '/' + url.split('://')[-1].split('/', 1)[1] if '://' in url and '/' in url.split('://', 1)[-1] else '/'
            if host and url:
                scan_index[host].add(path.split('?')[0].rstrip('/') or '/')
        for orphan in scan.get('orphan_candidates') or []:
            url = str(orphan.get('url') or '')
            path = '/' + url.split('://')[-1].split('/', 1)[1] if '://' in url and '/' in url.split('://', 1)[-1] else '/'
            if host and url:
                scan_index[host].add(path.split('?')[0].rstrip('/') or '/')
    for site, rows in by_site.items():
        host = site.lower().split('|')[0].strip()
        flagged = scan_index.get(host, set())
        matched = [e for e in rows if (str(e.get('path') or '/').split('?')[0].rstrip('/') or '/') in flagged]
        if matched:
            paths = list(dict.fromkeys(str(e.get('path') or '/') for e in matched))
            insights.append(_insight(
                f'scanmatch|{site}', 'Attacked paths overlap saved scan indicators', 'High', 'Moderate',
                f'{len(matched)} attack-like request(s) targeted {len(paths)} path(s) also listed in the latest saved scan for this site.',
                [f'Matched paths: {", ".join(paths[:4])}', 'The scan and access-log observations are separate evidence sources.',
                 'A path overlap is an investigation lead, not proof that the weakness was exploited.'],
                ['Open the latest scan and review the matched finding details.', 'Inspect the affected routes and relevant server logs.',
                 'Prioritise remediation if the scan finding is confirmed.'],
                min(float(e.get('ts', now)) for e in matched), max(float(e.get('ts', now)) for e in matched), site))

    # Summarise active incidents without duplicating their workflow or changing status.
    active = [i for i in (incidents or []) if i.get('status') in ('open', 'assigned')]
    if active:
        high = sum(str(i.get('severity', '')).lower() == 'high' for i in active)
        insights.append(_insight(
            'queue|active', 'Active incident queue needs review', 'High' if high else 'Medium', 'High',
            f'{len(active)} incident(s) remain open or assigned, including {high} high-priority item(s).',
            [f'{len(active)} active queue items', f'{high} high-priority items',
             'Incident priority is a triage score based on available evidence.'],
            ['Review the highest-priority items in Incident Queue.', 'Assign an owner and record investigation notes.',
             'Resolve or close items only after checking the underlying evidence.'], now, now))

    rank = {'High': 0, 'Medium': 1, 'Low': 2}
    insights.sort(key=lambda x: (rank.get(x['severity'], 3), -x['last_seen'], x['title']))
    return {
        'generated_at': int(now), 'window_seconds': int(window), 'events_analysed': len(recent),
        'sources_analysed': len(by_source), 'categories_observed': [
            {'type': k, 'label': LABELS.get(k, k), 'count': v} for k, v in category_counts.most_common()],
        'summary': {'insights': len(insights), 'high': sum(x['severity'] == 'High' for x in insights),
                    'medium': sum(x['severity'] == 'Medium' for x in insights), 'low': sum(x['severity'] == 'Low' for x in insights),
                    'active_incidents': len(active)},
        'insights': insights[:limit],
        'data_policy': 'Deterministic, explainable rules using existing access-log indicators, saved scans and incident records. No external AI service, new network requests, synthetic events or automatic defensive actions.',
        'limitations': 'Indicators are not proof of compromise. HTTP 2xx does not prove payload execution. IP attribution and geolocation may identify an intermediary. Access-log events are held in memory and clear on restart.'
    }

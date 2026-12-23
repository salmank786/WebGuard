# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Turn parsed attack events into things worth acting on (standard library only).

Three read-only views over the events WebGuard already holds in memory:
  * closer_look      - attack-like requests that did NOT simply fail (HTTP 2xx or 5xx after a payload);
  * attacks_vs_scan  - attacked paths that your latest scans already flagged (findings or orphan candidates);
  * queue_items      - grouped Incident Queue items built from the above plus login-burst and scanning activity.

Rules are fixed and explainable. A 2xx status does NOT prove an attack worked (many applications return 200 for
error pages), and a path match is a lead, not proof of compromise. Events live in memory only, so items disappear
after a restart or when events age out of the window.
"""
import time
from urllib.parse import unquote, urlsplit

import incident_queue as iq

PAYLOAD_TYPES = {'sql_injection', 'xss', 'path_traversal', 'command_injection'}
LABELS = {'sql_injection': 'SQL injection', 'xss': 'Cross-site scripting', 'path_traversal': 'Path traversal',
          'command_injection': 'Command injection', 'sensitive_file_probe': 'Sensitive file probe',
          'scanner_tool': 'Scanner tool', 'brute_force': 'Login brute force', 'directory_scan': 'Directory scanning'}
WINDOW_SECONDS = 24 * 3600
MATCH_BONUS = 10
# rule -> (title used in the queue, base score, priority label on the closer-look list)
RULES = {'payload_2xx': ('Attack requests received a normal response', 70, 'High'),
         'sensitive_2xx': ('Sensitive paths returned content', 70, 'High'),
         'payload_5xx': ('Server errors after attack payloads', 45, 'Medium')}
BURST_RULES = {'brute_force': ('Login brute-force bursts', 45), 'directory_scan': ('Directory scanning bursts', 20)}


def iso(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts))


def norm_path(path):
    p = unquote(unquote(str(path or '').split('?')[0].split('#')[0]))[:300].lower()
    return p.rstrip('/') or '/'


def site_for_label(label, known_hosts):
    """Map a log-source label to a known hostname when it clearly names one; otherwise keep the label itself."""
    low = (label or '').strip().lower()
    hosts = sorted({h.lower() for h in known_hosts or [] if h})
    if low in hosts:
        return low
    if len(low) >= 4:
        hits = [h for h in hosts if low in h or h in low]
        if len(hits) == 1:
            return hits[0]
    return low


def _rule_for(event):
    types, status = set(event.get('types') or []), event.get('status') or 0
    if types & PAYLOAD_TYPES and 200 <= status < 300:
        return 'payload_2xx'
    if 'sensitive_file_probe' in types and 200 <= status < 300:
        return 'sensitive_2xx'
    if types & PAYLOAD_TYPES and status >= 500:
        return 'payload_5xx'
    return None


def closer_look(events, now=None, window=WINDOW_SECONDS, limit=50):
    now = time.time() if now is None else now
    grouped = {}
    for e in events or []:
        if now - e['ts'] > window:
            continue
        rule = _rule_for(e)
        if not rule:
            continue
        key = (e['ip'], e['path'], e['status'], rule)
        g = grouped.get(key)
        if g is None:
            title, _base, priority = RULES[rule]
            reason = {'payload_2xx': f"Attack payload got a normal response (HTTP {e['status']}); this does not prove it worked",
                      'sensitive_2xx': f"Sensitive path returned content (HTTP {e['status']}); check what was served",
                      'payload_5xx': f"Server error after an attack payload (HTTP {e['status']}); the input may have reached the application"}[rule]
            g = grouped[key] = {'ts': e['ts'], 'last_ts': e['ts'], 'ip': e['ip'], 'site': e['site'], 'method': e['method'], 'path': e['path'],
                                'status': e['status'], 'types': [LABELS.get(t, t) for t in e['types']], 'rule': rule,
                                'priority': priority, 'reason': reason, 'count': 0}
        g['count'] += 1
        g['ts'], g['last_ts'] = min(g['ts'], e['ts']), max(g['last_ts'], e['ts'])
    rows = sorted(grouped.values(), key=lambda g: (g['priority'] != 'High', -g['last_ts']))
    return rows[:limit]


def _scan_index(scans):
    index = {}
    for scan in scans or []:
        host = iq.site_key(scan.get('base_url', ''))
        paths = index.setdefault(host, {})
        for f in scan.get('findings') or []:
            if f.get('url'):
                paths.setdefault(norm_path(urlsplit(f['url']).path), []).append(
                    ('finding', f"{f.get('type', 'Finding')} ({f.get('risk_level', 'unrated')})"))
        for o in scan.get('orphan_candidates') or []:
            if o.get('url'):
                paths.setdefault(norm_path(urlsplit(o['url']).path), []).append(('orphan', 'Orphan page candidate'))
    return index


def attacks_vs_scan(events, scans, known_hosts, now=None, window=WINDOW_SECONDS, limit=30):
    now = time.time() if now is None else now
    index = _scan_index(scans)
    grouped = {}
    for e in events or []:
        if now - e['ts'] > window:
            continue
        site = site_for_label(e['site'], known_hosts)
        hosts, how = ([site], 'label') if site in index else (list(index), 'path_only')
        p = norm_path(e['path'])
        for host in hosts:
            for kind, detail in index[host].get(p, []):
                g = grouped.setdefault((host, p, kind, detail), {'site': host, 'path': p, 'kind': kind, 'detail': detail, 'requests': 0,
                                                                  'ips': set(), 'types': set(), 'last_ts': 0, 'any_2xx': False, 'match': how})
                g['requests'] += 1
                g['ips'].add(e['ip'])
                g['types'].update(LABELS.get(t, t) for t in e['types'])
                g['last_ts'] = max(g['last_ts'], e['ts'])
                g['any_2xx'] = g['any_2xx'] or 200 <= e['status'] < 300
                if how == 'path_only':
                    g['match'] = 'path_only'
    rows = []
    for g in grouped.values():
        rows.append({**g, 'ips': len(g['ips']), 'types': sorted(g['types'])})
    rows.sort(key=lambda g: (g['kind'] != 'finding', not g['any_2xx'], -g['requests']))
    return rows[:limit]


def queue_items(events, matches, known_hosts, now=None, window=WINDOW_SECONDS):
    """Incident Queue items grouped per site and rule. Keys are stable (source|site|title) for the workflow."""
    now = time.time() if now is None else now
    matched = {}
    for m in matches or []:
        matched.setdefault(m['site'], set()).add(m['path'])
    groups = {}
    for e in events or []:
        if now - e['ts'] > window:
            continue
        site = site_for_label(e['site'], known_hosts)
        rule = _rule_for(e)
        entries = [(rule, RULES[rule][0], RULES[rule][1])] if rule else []
        for t in e.get('types') or []:
            if t in BURST_RULES:
                entries.append((t, *BURST_RULES[t]))
        for rule_id, title, base in entries:
            g = groups.setdefault((site, rule_id), {'title': title, 'base': base, 'n': 0, 'ips': set(), 'paths': [], 'first': e['ts'], 'last': e['ts']})
            g['n'] += 1
            g['ips'].add(e['ip'])
            p = norm_path(e['path'])
            if p not in g['paths']:
                g['paths'].append(p)
            g['first'], g['last'] = min(g['first'], e['ts']), max(g['last'], e['ts'])
    items = []
    for (site, rule_id), g in groups.items():
        score, reasons = g['base'], [f"Attack-log rule '{rule_id}' (base {g['base']})"]
        hits = [p for p in g['paths'] if any(p == m or (m != '/' and p.startswith(m + '/')) for m in matched.get(site, ()))]
        if hits:
            score += MATCH_BONUS
            reasons.append(f"Targeted path is also flagged by your scan: {hits[0]} (+{MATCH_BONUS})")
        if rule_id in RULES:
            reasons.append('A normal HTTP status does not prove an attack worked; the application may serve a page for any input')
        examples = ', '.join(g['paths'][:3])
        noun = 'burst(s) detected' if rule_id in BURST_RULES else 'request(s)'
        detail = f"{g['n']} {noun} from {len(g['ips'])} source(s), latest {iso(g['last'])}. Examples: {examples}. Based on your access logs, which are held in memory."
        items.append({'key': f"attack-log|{site}|{g['title']}", 'source': 'attack-log', 'site': site, 'title': g['title'], 'detail': detail,
                      'score': min(100, score), 'severity': iq.label(min(100, score)), 'since': iso(g['first']), 'reasons': reasons,
                      'count': g['n'], 'ref': {'rule': rule_id}})
    return items

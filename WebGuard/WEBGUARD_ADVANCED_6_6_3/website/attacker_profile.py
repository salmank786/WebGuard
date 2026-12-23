# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Attacker profiles and network grouping from observed attack events (standard library; read-only on the events).

* summarize_ip      - what one source IP did, from the in-memory attack events;
* info_from_results - network facts (ASN, owner, reverse DNS, location, feed match) from an Investigation Engine run;
* network_groups    - observed attacker IPs grouped by network, so "5 attackers" can become "1 hosting network".

Looking up a network sends the IP to public services (Cloudflare DNS-over-HTTPS, Team Cymru, rdap.org, the shared
geolocation provider), so the caller must ask the user first. A shared network is a lead, not proof of one actor:
hosting, cloud and VPN networks carry many unrelated customers. Lookups are cached in one NEW table
(attacker_networks); existing tables, the attack-event store and the investigation case store are never changed.
"""
import ipaddress
import json
import time
from collections import Counter

LABELS = {'sql_injection': 'SQL injection', 'xss': 'Cross-site scripting', 'path_traversal': 'Path traversal',
          'command_injection': 'Command injection', 'sensitive_file_probe': 'Sensitive file probe', 'scanner_tool': 'Scanner tool',
          'brute_force': 'Login brute force', 'directory_scan': 'Directory scanning'}
SCHEMA = 'CREATE TABLE IF NOT EXISTS attacker_networks (ip TEXT PRIMARY KEY, looked_up_utc TEXT NOT NULL, info_json TEXT NOT NULL)'
MAX_ROWS = 500
LOOKUP_MODULES = ('ip_asn', 'geo', 'threat')
BULK_LIMIT = 12


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def attacker_ips(events, limit=None):
    """Observed public source IPs, most active first."""
    counts = Counter(e['ip'] for e in events or [] if is_public(e.get('ip', '')))
    ips = [ip for ip, _ in counts.most_common()]
    return ips[:limit] if limit else ips


def summarize_ip(events, ip):
    evs = [e for e in events or [] if e.get('ip') == ip]
    if not evs:
        return None
    payload = {'sql_injection', 'xss', 'path_traversal', 'command_injection'}
    types = Counter(LABELS.get(t, t) for e in evs for t in e.get('types', []))
    return {'ip': ip, 'requests': len(evs), 'first_ts': min(e['ts'] for e in evs), 'last_ts': max(e['ts'] for e in evs),
            'types': dict(types.most_common()), 'statuses': dict(Counter(str(e['status']) for e in evs).most_common()),
            'payload_got_2xx': any(set(e.get('types', [])) & payload and 200 <= e['status'] < 300 for e in evs),
            'sites': sorted({e.get('site', '') for e in evs if e.get('site')}),
            'paths': [p for p, _ in Counter(e['path'] for e in evs).most_common(5)],
            'user_agents': [u for u, _ in Counter(e.get('ua', '') for e in evs if e.get('ua')).most_common(3)]}


def info_from_results(results, ip):
    """Collapse a run of ip_asn / geo / threat modules for one IP into a small, storable record."""
    by = {r.get('module'): r for r in results or []}
    asn = by.get('ip_asn') or {}
    row = next((r for r in (asn.get('data') or {}).get('ips', []) if r.get('ip') == ip), {})
    names = row.get('as_names') or {}
    asns = row.get('asns') or []
    loc = ((by.get('geo') or {}).get('data') or {}).get('locations') or []
    threat = by.get('threat') or {}
    errors = list(asn.get('errors') or [])
    return {'ip': ip, 'resolved': bool(asns), 'asn': asns[0] if asns else None, 'asns': asns,
            'as_name': (names.get(asns[0]) or names.get(str(asns[0]))) if asns else None, 'prefix': row.get('prefix'),
            'country': row.get('country'), 'registry': row.get('registry'), 'shared_infrastructure': row.get('shared_infrastructure'),
            'ptr': row.get('ptr'), 'network_name': (row.get('network') or {}).get('name'),
            'location': {k: loc[0].get(k) for k in ('country', 'city', 'country_code')} if loc else None,
            'feed_match': any('threat feed' in f.get('title', '') for f in threat.get('findings', [])),
            'errors': errors[:3]}


def init(db):
    db.execute(SCHEMA)


def save_info(db, ip, info, stamp):
    init(db)
    db.execute('INSERT OR REPLACE INTO attacker_networks VALUES (?,?,?)', (ip, stamp, json.dumps(dict(info, looked_up_utc=stamp), separators=(',', ':'))))
    db.execute('DELETE FROM attacker_networks WHERE ip NOT IN (SELECT ip FROM attacker_networks ORDER BY looked_up_utc DESC LIMIT ?)', (MAX_ROWS,))


def load_infos(db, ips=None):
    init(db)
    rows = db.execute('SELECT ip, info_json FROM attacker_networks').fetchall()
    out = {}
    for ip, blob in rows:
        if ips is None or ip in ips:
            try:
                out[ip] = json.loads(blob)
            except ValueError:
                continue
    return out


def network_groups(events, infos):
    """Group observed attacker IPs by origin ASN. Only IPs with a resolved lookup are grouped."""
    per_ip = {ip: summarize_ip(events, ip) for ip in attacker_ips(events)}
    groups, unresolved = {}, 0
    for ip, s in per_ip.items():
        info = (infos or {}).get(ip)
        if not info or not info.get('resolved'):
            unresolved += 1
            continue
        g = groups.setdefault(info['asn'], {'asn': info['asn'], 'as_name': info.get('as_name'), 'country': info.get('country'),
                                            'prefixes': set(), 'provider': info.get('shared_infrastructure'), 'ips': [], 'requests': 0, 'types': Counter()})
        g['prefixes'].add(info.get('prefix'))
        g['ips'].append({'ip': ip, 'requests': s['requests']})
        g['requests'] += s['requests']
        g['types'].update(s['types'])
    rows = [dict(g, prefixes=sorted(p for p in g['prefixes'] if p), types=[t for t, _ in g['types'].most_common()],
                 shared=len(g['ips']) >= 2) for g in groups.values()]
    rows.sort(key=lambda g: (-len(g['ips']), -g['requests']))
    return {'groups': rows, 'attackers': len(per_ip), 'resolved': len(per_ip) - unresolved, 'unresolved': unresolved,
            'note': 'Attackers on one network are a lead, not proof of one actor: hosting, cloud and VPN networks carry many unrelated customers.'}


def run_lookup(ip, ctx, investigate, parse_target, modules=LOOKUP_MODULES):
    """Passive investigation of one IP; returns (case, info). Never contacts the IP itself (no active modules)."""
    case = investigate(parse_target(ip), ctx, set(modules), authorized=False)
    return case, info_from_results(case['results'], ip)


def stamp(now=None):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() if now is None else now))

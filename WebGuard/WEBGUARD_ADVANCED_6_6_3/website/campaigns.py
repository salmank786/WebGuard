# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Campaign correlator: groups observed attacker IPs into likely campaigns using only data WebGuard already holds.

OSINT in the defensive sense: it correlates the attack-like requests in your OWN access logs (held in memory) with network facts
already cached by the attacker-profile lookups. It makes NO network request and never contacts any IP.

Every link between two IPs is built from named, weighted signals and the evidence is returned, so an analyst can see exactly why
sources were grouped. A campaign is a LEAD, not attribution: shared hosting, VPNs, carrier-grade NAT and popular scanners put
unrelated people on the same network, tool or path. Nothing here identifies a person.
"""
import hashlib
import ipaddress
import re
import time
from collections import Counter, defaultdict
from itertools import combinations

MAX_IPS = 200                 # most active sources considered
LINK_SCORE = 3                # minimum pair score to link two sources
HIGH_SCORE = 5                # cluster confidence "high" when its strongest link reaches this
ACTIVE_GAP = 300              # seconds: "active at about the same time"
GENERIC_PATH_IPS = 6          # a path probed by more sources than this is background noise, not a fingerprint
GENERIC_UA_IPS = 6            # same for a user-agent string
SCANNER_UA = re.compile(r'sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|dirbuster|gobuster|wpscan|havij|burpsuite|\bffuf\b|feroxbuster|whatweb|metasploit', re.I)
LABELS = {'sql_injection': 'SQL injection', 'xss': 'Cross-site scripting', 'path_traversal': 'Path traversal',
          'command_injection': 'Command injection', 'sensitive_file_probe': 'Sensitive file probe', 'scanner_tool': 'Scanner tool',
          'brute_force': 'Login brute force', 'directory_scan': 'Directory scanning'}
WEIGHTS = {'subnet': 2, 'asn': 1, 'tool_ua': 2, 'same_ua': 1, 'rare_path': 2, 'timing': 1}
CONTENT = ('tool_ua', 'same_ua', 'rare_path')   # a link needs at least one signal about WHAT was done, not only where/when from


def _public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _subnet(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return str(ipaddress.ip_network((ip, 24 if a.version == 4 else 48), strict=False))


def _path(e):
    return (e.get('path') or '').split('?')[0][:120]


def _profiles(events):
    per = {}
    for e in events or []:
        if not isinstance(e, dict):
            continue
        ip, ts = e.get('ip'), e.get('ts')
        if not ip or isinstance(ts, bool) or not isinstance(ts, (int, float)) or not _public(ip):
            continue
        p = per.setdefault(ip, {'ip': ip, 'requests': 0, 'first': ts, 'last': ts, 'paths': Counter(), 'uas': Counter(),
                                'types': Counter(), 'sites': set()})
        p['requests'] += 1
        p['first'], p['last'] = min(p['first'], ts), max(p['last'], ts)
        if _path(e):
            p['paths'][_path(e)] += 1
        if e.get('ua'):
            p['uas'][e['ua']] += 1
        p['types'].update(e.get('types') or [])
        if e.get('site'):
            p['sites'].add(e['site'])
    top = sorted(per.values(), key=lambda p: (-p['requests'], p['ip']))[:MAX_IPS]
    return {p['ip']: p for p in top}


def _pair_signals(a, b, ctx):
    sig = []
    if ctx['subnet'].get(a['ip']) and ctx['subnet'][a['ip']] == ctx['subnet'].get(b['ip']):
        sig.append(('subnet', 'both in ' + ctx['subnet'][a['ip']]))
    ia, ib = ctx['infos'].get(a['ip']) or {}, ctx['infos'].get(b['ip']) or {}
    if ia.get('resolved') and ib.get('resolved') and ia.get('asn') == ib.get('asn'):
        sig.append(('asn', 'same network AS%s%s' % (ia['asn'], ' (%s)' % ia['as_name'] if ia.get('as_name') else '')))
    for ua in set(a['uas']) & set(b['uas']):
        if SCANNER_UA.search(ua):
            sig.append(('tool_ua', ua[:60]))
        elif ctx['ua_ips'][ua] <= GENERIC_UA_IPS and len(ua) >= 20:
            sig.append(('same_ua', ua[:60]))
    shared = [p for p in set(a['paths']) & set(b['paths']) if 2 <= ctx['path_ips'][p] <= GENERIC_PATH_IPS]
    if shared:
        sig.append(('rare_path', 'both requested ' + ', '.join(sorted(shared)[:3]) + (' +%d more' % (len(shared) - 3) if len(shared) > 3 else '')))
    if a['first'] <= b['last'] + ACTIVE_GAP and b['first'] <= a['last'] + ACTIVE_GAP:
        sig.append(('timing', 'active within %d min of each other' % (ACTIVE_GAP // 60)))
    # one point per kind of signal: three shared paths are still one kind of evidence
    seen, kept = set(), []
    for k, d in sig:
        if k not in seen:
            seen.add(k)
            kept.append((k, d))
    score = sum(WEIGHTS[k] for k, _ in kept)
    return score, kept


def build(events, infos=None, geo_peek=None):
    """Return {'campaigns': [...], 'sources': n, 'linked': n, 'note': ...}. Pure function, no I/O."""
    infos = infos or {}
    prof = _profiles(events)
    ctx = {'subnet': {ip: _subnet(ip) for ip in prof}, 'infos': infos, 'path_ips': Counter(), 'ua_ips': Counter()}
    for p in prof.values():
        ctx['path_ips'].update(p['paths'].keys())
        ctx['ua_ips'].update(p['uas'].keys())
    parent = {ip: ip for ip in prof}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    links = defaultdict(list)
    for a, b in combinations(sorted(prof), 2):
        score, sig = _pair_signals(prof[a], prof[b], ctx)
        if score >= LINK_SCORE and any(k in CONTENT for k, _ in sig):
            parent[find(a)] = find(b)
            links[(a, b)] = (score, sig)
    clusters = defaultdict(list)
    for ip in prof:
        clusters[find(ip)].append(ip)
    out = []
    for members in clusters.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda ip: (-prof[ip]['requests'], ip))
        mset = set(members)
        evid, best = {}, 0
        for (a, b), (score, sig) in links.items():
            if a in mset and b in mset:
                best = max(best, score)
                for k, d in sig:
                    evid.setdefault(k, Counter())[d] += 1
        evidence = [{'signal': k, 'detail': d, 'pairs': n} for k in WEIGHTS if k in evid for d, n in evid[k].most_common(3)]
        types = Counter()
        for ip in members:
            types.update(prof[ip]['types'])
        asns = sorted({(infos.get(ip) or {}).get('asn') for ip in members if (infos.get(ip) or {}).get('resolved')} - {None})
        countries = Counter()
        for ip in members:
            g = (geo_peek(ip) if geo_peek else None) or {}
            if g.get('available') and g.get('country'):
                countries[g['country']] += 1
        out.append({'id': hashlib.sha1(','.join(sorted(members)).encode()).hexdigest()[:8],
                    'confidence': 'high' if best >= HIGH_SCORE else 'medium', 'best_link_score': best,
                    'sources': [{'ip': ip, 'requests': prof[ip]['requests'], 'first_ts': prof[ip]['first'], 'last_ts': prof[ip]['last']} for ip in members],
                    'requests': sum(prof[ip]['requests'] for ip in members),
                    'first_ts': min(prof[ip]['first'] for ip in members), 'last_ts': max(prof[ip]['last'] for ip in members),
                    'types': [{'type': t, 'label': LABELS.get(t, t), 'count': n} for t, n in types.most_common()],
                    'sites': sorted(set().union(*(prof[ip]['sites'] for ip in members))),
                    'asns': asns, 'countries': [{'country': c, 'ips': n} for c, n in countries.most_common()],
                    'evidence': evidence})
    out.sort(key=lambda c: (c['confidence'] != 'high', -len(c['sources']), -c['requests']))
    for i, c in enumerate(out):
        c['name'] = 'Campaign %s' % chr(65 + i) if i < 26 else 'Campaign %d' % (i + 1)
    return {'campaigns': out, 'sources': len(prof), 'linked': sum(len(c['sources']) for c in out),
            'note': 'Sources are grouped from your own logs by named signals (same network range, same tool or user-agent, the same uncommon path, '
                    'overlapping activity). A campaign is a lead, not attribution: shared hosting, VPNs and popular scanners put unrelated parties '
                    'together. No network request is made to build this view.'}


def ioc_rows(campaign):
    """Rows for a CSV/blocklist export of one campaign."""
    iso = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
    return [{'campaign': campaign['name'], 'ip': s['ip'], 'requests': s['requests'], 'first_seen_utc': iso(s['first_ts']),
             'last_seen_utc': iso(s['last_ts']), 'confidence': campaign['confidence']} for s in campaign['sources']]

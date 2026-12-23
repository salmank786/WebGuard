# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard block list (3.18): a MARKING list only.

Nothing in this module blocks or changes any traffic, firewall or server. Entries are IPs, IP networks or websites the owner has
marked; the dashboard highlights and counts them, and the owner can export the public IPs/networks as text to review and apply
elsewhere. Private, loopback and other non-public addresses are never exported, so a list can not lock the owner out by accident.
All values are validated with the `ipaddress` module (or a strict hostname pattern) and exports are built only from those parsed
values, never from free text, so an entry can not inject lines into a firewall or server rule file.
"""
import csv
import io
import ipaddress
import re
import time

SCHEMA = ("CREATE TABLE IF NOT EXISTS block_list (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL UNIQUE, "
          "kind TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', created_utc TEXT NOT NULL)")
MAX_ENTRIES = 5000
MAX_REASON = 200
MIN_V4_PREFIX = 16      # a network wider than /16 (65,536 addresses) is refused: almost certainly a typo
MIN_V6_PREFIX = 32
HOSTNAME = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$')
CIDR_TEXT = re.compile(r'^[0-9a-f:.]+/\d{1,3}$')
FORMATS = {
    'txt': ('Plain list (one per line)', 'webguard-blocklist.txt'),
    'nginx': ('nginx (deny rules)', 'webguard-blocklist-nginx.conf'),
    'apache': ('Apache 2.4 (Require not ip)', 'webguard-blocklist-apache.conf'),
    'iptables': ('iptables / ip6tables commands', 'webguard-blocklist-iptables.txt'),
    'ufw': ('ufw commands', 'webguard-blocklist-ufw.txt'),
    'domains': ('Websites only (one per line)', 'webguard-blocklist-domains.txt'),
    'csv': ('CSV (everything, with reasons)', 'webguard-blocklist.csv'),
}


def init(db):
    db.execute(SCHEMA)


def clean_reason(text):
    text = re.sub(r'[\x00-\x1f\x7f]+', ' ', str(text or '')).strip()
    return text[:MAX_REASON]


def normalize(raw):
    """Return (kind, value) where kind is 'ip', 'cidr' or 'domain'; raise ValueError with a plain-language message."""
    v = str(raw or '').strip().lower()
    if not v or len(v) > 300:
        raise ValueError('Enter an IP address, an IP network such as 203.0.113.0/24, or a website such as example.org.')
    if CIDR_TEXT.match(v):
        try:
            net = ipaddress.ip_network(v, strict=True)
        except ValueError as exc:
            if 'host bits' in str(exc):
                suggestion = ipaddress.ip_network(v, strict=False)
                raise ValueError(f'That network has host bits set. Did you mean {suggestion}?')
            raise ValueError('That is not a valid IP network.')
        min_prefix = MIN_V4_PREFIX if net.version == 4 else MIN_V6_PREFIX
        if net.prefixlen < min_prefix:
            raise ValueError(f'That network is too wide (smaller than /{min_prefix}). Mark a narrower range.')
        if net.prefixlen == net.max_prefixlen:
            return 'ip', str(net.network_address)
        return 'cidr', str(net)
    v = re.sub(r'^[a-z][a-z0-9+.-]*://', '', v)           # remove a scheme such as https://
    v = re.split(r'[/?#]', v, maxsplit=1)[0]               # drop any path, query or fragment
    v = v.rsplit('@', 1)[-1]                                # drop user info
    if v.startswith('[') and ']' in v:
        v = v[1:v.index(']')]                               # [2001:db8::1]:443 -> 2001:db8::1
    elif v.count(':') == 1:
        v = v.split(':')[0]                                 # host:port -> host
    v = v.rstrip('.')
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_unspecified or ip.is_multicast:
            raise ValueError('That address (unspecified or multicast) can not be listed.')
        return 'ip', str(ip)
    if HOSTNAME.match(v):
        return 'domain', v
    raise ValueError('That is not a valid IP address, network or website name.')


def _row(r):
    return {'id': r[0], 'value': r[1], 'kind': r[2], 'reason': r[3], 'created_utc': r[4]}


def add(db, raw, reason='', now=None):
    """Add an entry. Returns (entry, created); adding the same value again returns the existing entry."""
    init(db)
    kind, value = normalize(raw)
    row = db.execute('SELECT id,value,kind,reason,created_utc FROM block_list WHERE value=?', (value,)).fetchone()
    if row:
        return _row(row), False
    if db.execute('SELECT COUNT(*) FROM block_list').fetchone()[0] >= MAX_ENTRIES:
        raise ValueError(f'The list is full ({MAX_ENTRIES} entries). Remove some first.')
    stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now if now is not None else time.time()))
    cur = db.execute('INSERT INTO block_list (value,kind,reason,created_utc) VALUES (?,?,?,?)', (value, kind, clean_reason(reason), stamp))
    return {'id': cur.lastrowid, 'value': value, 'kind': kind, 'reason': clean_reason(reason), 'created_utc': stamp}, True


def entries(db):
    init(db)
    return [_row(r) for r in db.execute('SELECT id,value,kind,reason,created_utc FROM block_list ORDER BY id DESC')]


def remove(db, entry_id):
    init(db)
    return db.execute('DELETE FROM block_list WHERE id=?', (int(entry_id),)).rowcount > 0


def is_public(entry):
    """True for a public IP or network that is safe to put in a firewall rule file."""
    try:
        if entry['kind'] == 'ip':
            return ipaddress.ip_address(entry['value']).is_global
        if entry['kind'] == 'cidr':
            net = ipaddress.ip_network(entry['value'])
            return net.network_address.is_global and net.broadcast_address.is_global
    except ValueError:
        pass
    return False


def match_ip(entry_list, ip_text):
    """Entries (ip or cidr) that contain ip_text."""
    try:
        ip = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return []
    out = []
    for e in entry_list:
        try:
            if e['kind'] == 'ip' and ipaddress.ip_address(e['value']) == ip:
                out.append(e)
            elif e['kind'] == 'cidr' and ip in ipaddress.ip_network(e['value']):
                out.append(e)
        except ValueError:
            continue
    return out


def hits(entry_list, events, since_ts):
    """Count attack-like events since since_ts whose source IP is on the list. -> ({entry_id: n}, total_requests, distinct_sources)"""
    per, total, sources = {}, 0, set()
    for ev in events:
        if ev.get('ts', 0) < since_ts:
            continue
        found = match_ip(entry_list, ev.get('ip', ''))
        if found:
            total += 1
            sources.add(ev.get('ip'))
            for e in found:
                per[e['id']] = per.get(e['id'], 0) + 1
    return per, total, len(sources)


def _csv_cell(text):
    text = str(text)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text      # stop spreadsheets reading it as a formula


def export(entry_list, fmt, now=None):
    """-> (filename, text, skipped). Only public IP/network entries go into rule formats; skipped counts the rest."""
    if fmt not in FORMATS:
        raise ValueError('Unknown format. Choose one of: ' + ', '.join(FORMATS) + '.')
    stamp = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(now if now is not None else time.time()))
    name = FORMATS[fmt][1]
    if fmt == 'csv':
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator='\n')
        w.writerow(['value', 'kind', 'reason', 'added_utc'])
        for e in entry_list:
            w.writerow([_csv_cell(e['value']), e['kind'], _csv_cell(e['reason']), e['created_utc']])
        return name, buf.getvalue(), 0
    if fmt == 'domains':
        doms = sorted(e['value'] for e in entry_list if e['kind'] == 'domain')
        head = [f'# WebGuard block list: websites ({len(doms)}), exported {stamp}', '# For DNS filters, proxies or hosts-style lists. WebGuard itself blocks nothing.']
        return name, '\n'.join(head + doms) + '\n', sum(1 for e in entry_list if e['kind'] != 'domain')
    ips = [e for e in entry_list if e['kind'] in ('ip', 'cidr') and is_public(e)]
    skipped = len(entry_list) - len(ips)
    values = sorted({e['value'] for e in ips}, key=lambda s: (ipaddress.ip_network(s, strict=False).version, ipaddress.ip_network(s, strict=False)))
    head = [f'# WebGuard block list, exported {stamp}: {len(values)} public IP address(es)/network(s).',
            f'# {skipped} other entr{"y" if skipped == 1 else "ies"} skipped (websites, private, loopback or reserved addresses are never exported).',
            '# REVIEW BEFORE USE. WebGuard does not apply this. A wrong entry can lock out you or your visitors; test from a trusted address.']
    v6 = lambda s: ipaddress.ip_network(s, strict=False).version == 6
    if fmt == 'txt':
        body = values
    elif fmt == 'nginx':
        body = [f'deny {v};' for v in values]
    elif fmt == 'apache':
        body = ['<RequireAll>', '    Require all granted'] + [f'    Require not ip {v}' for v in values] + ['</RequireAll>']
    elif fmt == 'iptables':
        body = [f'{"ip6tables" if v6(v) else "iptables"} -A INPUT -s {v} -j DROP' for v in values]
    else:  # ufw
        body = [f'ufw deny from {v} to any' for v in values]
    return name, '\n'.join(head + body) + '\n', skipped

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""IIS Log Intelligence: reads real W3C logs. Nothing is simulated."""
import collections, html, ipaddress, os, re
from pathlib import Path
from urllib.parse import unquote_plus

FOLDER = Path(os.environ.get('WEBGUARD_IIS_DIR') or r'C:\inetpub\logs\LogFiles')
RULES = [('SQL injection', 'T1190', r"union[\s/*]+select|\bor\s+1=1|sleep\(\d|information_schema"),
         ('Cross-site scripting', 'T1190', r'<script|javascript:|onerror='),
         ('Path traversal', 'T1190', r'\.\./|\.\.\\|/etc/passwd'),
         ('Sensitive file probe', 'T1595', r'\.env\b|\.git/|wp-config|web\.config|phpmyadmin'),
         ('Scanner tool', 'T1595', r'sqlmap|nikto|nmap|masscan|gobuster|dirbuster')]


def read():
    rows = []
    for f in sorted(FOLDER.rglob('*.log'), key=lambda p: p.stat().st_mtime)[-5:]:
        fields = []
        with open(f, 'rb') as h:
            head = h.read(2000).decode('utf-8', 'replace')
            h.seek(max(0, f.stat().st_size - 3_000_000))
            text = h.read().decode('utf-8', 'replace')
        for line in head.splitlines():
            if line.startswith('#Fields:'):
                fields = line.split()[1:]
        for line in text.splitlines():
            if line.startswith('#Fields:'):
                fields = line.split()[1:]
            elif not line.startswith('#') and len(line.split()) == len(fields) > 0:
                rows.append(dict(zip(fields, line.split())))
    return rows


def public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def analyse(rows):
    status, ips, agents, fails, hits, logins = (collections.Counter() for _ in range(6))
    attacks = []
    for r in rows:
        code, ip, path = r.get('sc-status', '?'), r.get('c-ip', '?'), r.get('cs-uri-stem', '')
        status[code] += 1
        ips[ip] += 1
        agents[r.get('cs(User-Agent)', '-').replace('+', ' ')[:90]] += 1
        if code[0] in '45':
            fails[f"{r.get('date', '')} {r.get('time', '')[:2]}:00"] += 1
        if code in ('401', '403'):
            logins[ip] += 1
        text = unquote_plus(' '.join((path, r.get('cs-uri-query', ''), r.get('cs(User-Agent)', ''))))
        for name, mitre, rule in RULES:
            if re.search(rule, text, re.I):
                hits[name] += 1
                attacks.append((f"{r.get('date')} {r.get('time')}", ip, name, mitre, path, code))
                break
    alerts = [f'{n} suspicious requests: {k}' for k, n in hits.items()]
    alerts += [f'{n} refused requests (401/403) from {ip}: possible login brute force (T1110)' for ip, n in logins.items() if n >= 10]
    return status, ips, agents, fails, attacks[-30:], alerts


def table(title, head, rows):
    cells = ''.join('<tr>' + ''.join(f'<td>{html.escape(str(c))}</td>' for c in r) + '</tr>' for r in rows)
    return (f'<section><h2>{title}</h2><table><tr>' + ''.join(f'<th>{h}</th>' for h in head) + '</tr>'
            + (cells or f'<tr><td colspan="{len(head)}">Nothing found</td></tr>') + '</table></section>')


def render():
    try:
        rows, problem = read(), ''
    except OSError as exc:
        rows, problem = [], f'Cannot read {FOLDER}: {exc}'
    status, ips, agents, fails, attacks, alerts = analyse(rows)
    top = max(status.values(), default=1)
    bars = ''.join(f'<p>{html.escape(k)} <b style="width:{v * 60 // top + 1}%"></b> {v}</p>' for k, v in sorted(status.items()))
    body = (f'<p>{len(rows)} requests from recent log files. Times are UTC. Refreshes every 10 seconds.</p>'
            + (f'<p>{html.escape(problem)}</p>' if problem else '')
            + table('Security alerts', ['Alert'], [[a] for a in alerts])
            + f'<section><h2>HTTP status codes</h2>{bars or "No data"}</section>'
            + table('Failed requests per hour', ['Hour', 'Failed'], sorted(fails.items())[-24:])
            + table('Source IPs', ['IP', 'Type', 'Requests'], [(i, 'Public' if public(i) else 'Local/private', n) for i, n in ips.most_common(10)])
            + table('User agents', ['User agent', 'Requests'], agents.most_common(8))
            + table('Attack classification', ['Time', 'IP', 'Type', 'MITRE', 'Path', 'Status'], reversed(attacks))
            + '<p>Map of public IPs: use <a href="/">Live attack map</a>. A match is a sign to check, not proof of an attack.</p>')
    return ('<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="10"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>IIS Log Intelligence</title><style>body{font-family:system-ui;background:#08111f;color:#e6f1ff;margin:20px}a{color:#7ab6ff}'
            'section{background:#101d33;border-radius:10px;padding:14px;margin:12px 0;overflow-x:auto}td,th{padding:4px 12px;text-align:left}'
            'b{display:inline-block;height:12px;background:#05d69a}</style><h1>IIS Log Intelligence</h1>' + body)

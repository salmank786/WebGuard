# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Evidence-led IDS summary and explicitly confirmed Windows Firewall IPS actions.

IDS consumes WebGuard's existing parsed access-log events. IPS is manual-only: no
automatic blocks, no packet interception, and no claim of network IDS coverage.
"""
from __future__ import annotations
import hashlib, ipaddress, json, os, platform, sqlite3, subprocess, time
from pathlib import Path


def validate_public_ip(value: str, check_allowlist: bool = True) -> str:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError('Enter a valid IPv4 or IPv6 address.') from exc
    if not ip.is_global:
        raise ValueError('Only globally routable public IP addresses can be blocked.')
    allow = {x.strip() for x in os.environ.get('WEBGUARD_IPS_ALLOWLIST', '').split(',') if x.strip()}
    if check_allowlist and str(ip) in allow:
        raise ValueError('This IP is on the WebGuard administrator allowlist.')
    return str(ip)


def is_admin() -> bool:
    if platform.system() == 'Windows':
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return False


def rule_name(ip: str) -> str:
    return 'WebGuard-IPS-' + hashlib.sha256(ip.encode()).hexdigest()[:16]


def firewall_enabled() -> bool:
    if platform.system() != 'Windows':
        return False
    try:
        result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                                capture_output=True, text=True, timeout=10, shell=False)
        if result.returncode:
            return False
        states = [line.strip().lower() for line in (result.stdout or '').splitlines()
                  if line.strip().lower().startswith('state')]
        return len(states) >= 3 and all('on' in line for line in states[:3])
    except Exception:
        return False


def firewall_block(ip: str):
    if platform.system() != 'Windows':
        raise RuntimeError('Windows Defender Firewall integration is supported on Windows only.')
    if not is_admin():
        raise PermissionError('Run WebGuard in an elevated Administrator terminal to apply firewall rules.')
    name = rule_name(ip)
    cmd = ['netsh', 'advfirewall', 'firewall', 'add', 'rule', f'name={name}', 'dir=in', 'action=block', f'remoteip={ip}', 'enable=yes', 'profile=any']
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15, shell=False)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or 'Windows Firewall rejected the rule.')[:500])
    return name


def firewall_unblock(ip: str):
    if platform.system() != 'Windows':
        raise RuntimeError('Windows Defender Firewall integration is supported on Windows only.')
    if not is_admin():
        raise PermissionError('Run WebGuard in an elevated Administrator terminal to remove firewall rules.')
    name = rule_name(ip)
    result = subprocess.run(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={name}'], capture_output=True, text=True, timeout=15, shell=False)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or 'Windows Firewall rejected the removal.')[:500])
    return name


def init_db(db_path):
    with sqlite3.connect(db_path) as db:
        db.execute('''CREATE TABLE IF NOT EXISTS ips_actions (
          id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, action TEXT NOT NULL,
          rule_name TEXT NOT NULL, actor TEXT NOT NULL, created_utc TEXT NOT NULL,
          result TEXT NOT NULL, detail TEXT)''')


def snapshot(attack_snapshot, db_path):
    init_db(db_path)
    events = attack_snapshot.get('events') or []
    events = [e for e in events if not e.get('replay')]
    enabled = bool(attack_snapshot.get('enabled'))
    sources = attack_snapshot.get('sources') or []
    configured = enabled and any(int(s.get('files') or 0) > 0 and not s.get('error') for s in sources)
    with sqlite3.connect(db_path) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute('SELECT * FROM ips_actions ORDER BY id DESC LIMIT 100').fetchall()
    actions = [dict(r) for r in rows]
    return {
      'ids': {'state': 'ACTIVE' if configured else ('NO DATA' if not enabled else 'UNAVAILABLE'),
              'source': 'Configured Apache/Nginx, IIS, Cloudflare Logpush or custom JSON access logs',
              'events': events[-100:], 'event_count': len(events),
              'last_hour': int(attack_snapshot.get('last_hour') or 0),
              'unique_ips_hour': int(attack_snapshot.get('unique_ips_hour') or 0),
              'by_type': attack_snapshot.get('by_type') or [], 'sources': sources},
      'ips': {'state': ('READY' if is_admin() and firewall_enabled() else ('FIREWALL DISABLED / UNVERIFIED' if is_admin() else 'ELEVATION REQUIRED')) if platform.system() == 'Windows' else 'UNAVAILABLE',
              'mode': 'MANUAL CONFIRMATION ONLY', 'automatic_blocking': False,
              'firewall': 'Windows Defender Firewall' if platform.system() == 'Windows' else 'Unsupported platform',
              'actions': actions}
    }


def record_action(db_path, ip, action, rule, result, detail=''):
    init_db(db_path)
    actor = os.environ.get('USERNAME') or os.environ.get('USER') or 'local-user'
    with sqlite3.connect(db_path) as db:
        db.execute('INSERT INTO ips_actions(ip,action,rule_name,actor,created_utc,result,detail) VALUES(?,?,?,?,?,?,?)',
                   (ip, action, rule, actor, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), result, detail[:500]))

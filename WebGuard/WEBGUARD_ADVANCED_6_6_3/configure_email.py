#!/usr/bin/env python3
# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Interactive, local SMTP setup and connection test for WebGuard."""
import getpass
import json
import smtplib
import ssl
import sys
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / 'email_settings.json'


def read_existing():
    try:
        value = json.loads(CONFIG.read_text(encoding='utf-8'))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def main():
    old = read_existing()
    print('\nWebGuard SMTP configuration')
    print('Credentials are entered locally and are never sent to ChatGPT or printed.')
    print('SMTP is optional. For Gmail, use an App Password (not your normal account password).')
    print('For Gmail/Microsoft OAuth, do not run this wizard; connect under Account > Email delivery settings.')
    print('Enter a hostname only, e.g. smtp.gmail.com (no https://, URL path, or /login).\n')

    host = input(f"SMTP host [{old.get('host') or 'smtp.gmail.com'}]: ").strip() or str(old.get('host') or 'smtp.gmail.com')
    # Reject web URLs and paths: SMTP host must be a DNS name or IP address.
    if ('://' in host or '/' in host or '\\' in host or any(ch.isspace() for ch in host)
            or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', host)):
        print('ERROR: Enter an SMTP hostname only, such as smtp.gmail.com. Do not enter a website URL or /login path.')
        print('For Gmail OAuth, cancel this wizard and use Account > Email delivery settings > Connect Gmail.')
        return 2
    port_text = input(f"SMTP port [{old.get('port') or 587}]: ").strip() or str(old.get('port') or 587)
    try:
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        print('ERROR: Port must be a number from 1 to 65535.')
        return 2

    sender = input(f"Sender email [{old.get('email') or ''}]: ").strip() or str(old.get('email') or '')
    if '@' not in sender or '.' not in sender.rsplit('@', 1)[-1]:
        print('ERROR: Enter a valid sender email address.')
        return 2
    password = getpass.getpass('SMTP password / app password: ').strip()
    if not password:
        print('ERROR: SMTP password cannot be blank. Nothing was saved.')
        return 2

    print(f'\nTesting SMTP connection to {host}:{port} ...')
    try:
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(sender, password)
    except Exception as exc:
        print(f'ERROR: SMTP test failed: {type(exc).__name__}: {exc}')
        print('Settings were not changed. Check host, port, app password, and provider SMTP AUTH policy.')
        return 1

    payload = {'host': host, 'port': port, 'email': sender, 'password': password}
    temp = CONFIG.with_suffix('.json.tmp')
    temp.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
    temp.replace(CONFIG)
    print('\nSUCCESS: SMTP authentication passed and email_settings.json was saved.')
    print('Restart WebGuard, then test registration or password reset.')
    if sys.platform == 'win32':
        print('Security: restrict this file to the Windows account running WebGuard and administrators.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
import security_controls as sc

class SecurityControlsTests(unittest.TestCase):
    def test_public_ipv4_and_ipv6_are_normalised(self):
        self.assertEqual(sc.validate_public_ip('8.8.8.8'), '8.8.8.8')
        self.assertEqual(sc.validate_public_ip('2001:4860:4860::8888'), '2001:4860:4860::8888')

    def test_private_and_non_global_addresses_are_rejected(self):
        for value in ('127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.1.1', '203.0.113.8', 'bad'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sc.validate_public_ip(value)

    def test_admin_allowlist_blocks_new_block_but_not_unblock_validation(self):
        old = os.environ.get('WEBGUARD_IPS_ALLOWLIST')
        os.environ['WEBGUARD_IPS_ALLOWLIST'] = '8.8.8.8'
        try:
            with self.assertRaises(ValueError): sc.validate_public_ip('8.8.8.8')
            self.assertEqual(sc.validate_public_ip('8.8.8.8', check_allowlist=False), '8.8.8.8')
        finally:
            if old is None: os.environ.pop('WEBGUARD_IPS_ALLOWLIST', None)
            else: os.environ['WEBGUARD_IPS_ALLOWLIST'] = old

    def test_snapshot_reports_no_data_and_manual_only_ips(self):
        with tempfile.TemporaryDirectory() as td:
            d = sc.snapshot({'enabled': False, 'events': [], 'sources': []}, Path(td)/'test.sqlite3')
            self.assertEqual(d['ids']['state'], 'NO DATA')
            self.assertFalse(d['ips']['automatic_blocking'])
            self.assertEqual(d['ips']['mode'], 'MANUAL CONFIRMATION ONLY')

    def test_snapshot_active_when_real_source_is_readable(self):
        with tempfile.TemporaryDirectory() as td:
            d = sc.snapshot({'enabled': True, 'events':[{'seq':1,'ts':1,'ip':'8.8.8.8','types':['sql_injection'],'severity':'high','replay':False}], 'sources':[{'files':1,'error':None}], 'last_hour':1, 'unique_ips_hour':1}, Path(td)/'test.sqlite3')
            self.assertEqual(d['ids']['state'], 'ACTIVE')
            self.assertEqual(d['ids']['event_count'], 1)

    def test_action_audit_persists(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td)/'test.sqlite3'
            sc.record_action(db, '8.8.8.8', 'BLOCK', 'WebGuard-IPS-test', 'SUCCESS', 'test')
            with sqlite3.connect(db) as conn:
                row = conn.execute('select ip,action,result from ips_actions').fetchone()
            self.assertEqual(row, ('8.8.8.8','BLOCK','SUCCESS'))

if __name__ == '__main__': unittest.main()

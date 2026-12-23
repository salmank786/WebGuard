# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""5.9.1: the URLhaus Auth-Key can come from urlhaus_key.txt and is validated."""
import os
import tempfile
import unittest
from pathlib import Path

import intel_fusion as f


class UrlhausKeyTests(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.pop('URLHAUS_AUTH_KEY', None)
        self._file = f.KEY_FILE
        self.tmp = Path(tempfile.mkdtemp()) / 'k.txt'
        f.KEY_FILE = self.tmp

    def tearDown(self):
        f.KEY_FILE = self._file
        os.environ.pop('URLHAUS_AUTH_KEY', None)
        if self._env is not None:
            os.environ['URLHAUS_AUTH_KEY'] = self._env

    def test_no_key_anywhere(self):
        self.assertEqual(f.urlhaus_key(), '')

    def test_comments_and_blank_lines_are_skipped(self):
        self.tmp.write_text('# help\n\n  abcDEF123_-xyz  \n', encoding='utf-8')
        self.assertEqual(f.urlhaus_key(), 'abcDEF123_-xyz')

    def test_environment_variable_wins(self):
        self.tmp.write_text('fromfile12345\n', encoding='utf-8')
        os.environ['URLHAUS_AUTH_KEY'] = 'fromenv12345'
        self.assertEqual(f.urlhaus_key(), 'fromenv12345')

    def test_unsafe_key_is_refused(self):
        for bad in ('abc/../evil?x=1', 'short', 'has space in it', 'a' * 200):
            self.tmp.write_text(bad + '\n', encoding='utf-8')
            with self.assertRaises(LookupError):
                f.urlhaus_key()

    def test_shipped_placeholder_file_has_no_key(self):
        f.KEY_FILE = self._file
        self.assertEqual(f.urlhaus_key(), '')


if __name__ == '__main__':
    unittest.main()

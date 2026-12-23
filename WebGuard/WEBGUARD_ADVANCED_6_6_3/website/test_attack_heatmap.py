# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest

import attack_heatmap as hm

NOW = 1_800_000_000  # a fixed instant; its UTC day/hour are derived below so the test stays correct


class HeatmapTests(unittest.TestCase):
    def test_counts_land_in_the_right_day_and_hour(self):
        day0 = int(NOW // 86400) * 86400
        events = [{'ts': day0 + 3 * 3600 + 5}, {'ts': day0 + 3 * 3600 + 3599}, {'ts': day0 - 86400 + 23 * 3600}]
        out = hm.build(events, now=NOW, days=3)
        self.assertEqual(len(out['grid']), 3)
        self.assertEqual(out['grid'][2][3], 2)       # today, hour 03
        self.assertEqual(out['grid'][1][23], 1)      # yesterday, hour 23
        self.assertEqual((out['total'], out['max']), (3, 2))
        self.assertEqual(out['peak'], {'day': out['days'][2], 'hour': 3, 'count': 2})
        self.assertEqual(out['by_hour'][3], 2)

    def test_old_future_and_bad_events_are_ignored(self):
        day0 = int(NOW // 86400) * 86400
        events = [{'ts': day0 - 10 * 86400}, {'ts': day0 + 2 * 86400}, {'ts': None}, {'ts': 'x'}, {'ts': True}, {}, None]
        out = hm.build(events, now=NOW, days=7)
        self.assertEqual((out['total'], out['peak']), (0, None))

    def test_empty_gives_all_zero_grid_and_days_are_clamped(self):
        out = hm.build([], now=NOW, days=999)
        self.assertEqual((len(out['grid']), out['total'], out['max']), (30, 0, 0))
        self.assertTrue(all(len(r) == 24 and not any(r) for r in out['grid']))
        self.assertEqual(len(hm.build(None, now=NOW, days='bad')['grid']), 7)
        self.assertEqual(len(hm.build([], now=NOW, days=0)['grid']), 1)


if __name__ == '__main__':
    unittest.main()

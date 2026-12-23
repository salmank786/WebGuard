# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""
Regression tests. The log lines below are INERT, synthetic TEST FIXTURES
used only to check rule logic. They are not exploit payloads and must not
be loaded into the WebGuard dashboard as demo data.
"""
import os
import tempfile
import unittest

import nemesiis_detector as nd

HEADER = ("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port "
          "cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus "
          "sc-win32-status time-taken\n")


def row(stem, status="200", ip="203.0.113.7"):
    return (f"2026-12-10 09:00:00 10.0.0.5 GET {stem} - 80 - {ip} "
            f"TestAgent - {status} 0 0 12\n")


def run(*rows, threshold=3):
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
        fh.write(HEADER + "".join(rows))
        name = fh.name
    try:
        return nd.analyse([name], threshold)
    finally:
        os.unlink(name)


class Rules(unittest.TestCase):
    def test_benign_requests_do_not_alert(self):
        alerts, stats = run(row("/default.aspx"), row("/images/a%20b.png"))
        self.assertEqual(alerts, [])
        self.assertEqual(stats["rows"], 2)

    def test_cookieless_session_alone_is_not_alert(self):
        alerts, _ = run(row("/(S(abc123))/default.aspx"))
        self.assertEqual(alerts, [])

    def test_encoded_traversal_alerts(self):
        alerts, _ = run(row("/app/..%2f..%2fx.aspx"))
        self.assertEqual(len(alerts), 1)
        self.assertIn("PATH_TRAVERSAL",
                      [h["rule"] for h in alerts[0].hits])

    def test_encoded_separator_in_path_alerts(self):
        alerts, _ = run(row("/default.aspx%3Fx"))
        self.assertTrue(any(h["rule"] == "ENCODED_QUERY_SEPARATOR"
                            for h in alerts[0].hits))

    def test_stacked_indicators_raise_severity(self):
        alerts, _ = run(row("/(S(abc))/..%252f..%252fa%3Fb.aspx", "500"))
        self.assertEqual(alerts[0].severity, "HIGH")

    def test_malformed_rows_counted_not_crashing(self):
        _, stats = run("garbage line\n")
        self.assertEqual(stats["malformed"], 1)

    def test_decode_passes_stops(self):
        self.assertEqual(nd.decode_passes("abc"), ["abc"])
        self.assertEqual(len(nd.decode_passes("%252e")), 3)


class HostChecks(unittest.TestCase):
    def test_expected_vs_suspicious_sets_disjoint(self):
        self.assertFalse(nd.EXPECTED_CHILDREN & nd.SUSPICIOUS_CHILDREN)

    def test_patch_status_unknown_off_windows(self):
        if not nd.sys.platform.startswith("win"):
            self.assertEqual(nd.patch_status(["KB0"])["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()

# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from integration_core import build_overview

class UnifiedCoreTests(unittest.TestCase):
    def test_registry_contains_all_modules(self):
        result = build_overview()
        self.assertEqual(result["summary"]["modules"], 14)
        self.assertEqual(len({m["id"] for m in result["modules"]}), 14)

    def test_configured_services_are_reflected(self):
        result = build_overview(
            monitor_data={"targets": [{"url": "https://example.org"}]},
            attack_data={"enabled": True, "last_hour": 4, "by_type": [{"type": "xss"}]},
            scan_count=3, incident_count=2)
        by_id = {m["id"]: m for m in result["modules"]}
        self.assertEqual(by_id["monitoring"]["status"], "active")
        self.assertEqual(by_id["attack_map"]["status"], "active")
        self.assertIn("4 indicators", by_id["attack_map"]["detail"])
        self.assertEqual(result["summary"]["saved_scans"], 3)

    def test_no_synthetic_activity(self):
        result = build_overview()
        self.assertEqual(result["summary"]["attack_indicators_last_hour"], 0)
        self.assertIn("no synthetic", result["data_policy"].lower())

if __name__ == "__main__":
    unittest.main()

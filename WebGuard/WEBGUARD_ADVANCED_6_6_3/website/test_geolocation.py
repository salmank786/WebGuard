# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Focused tests for WebGuard's cached, public-IP-only geolocation."""
import io
import json
import unittest
from unittest.mock import patch

import monitor


class TestGeolocation(unittest.TestCase):
    def test_private_ip_is_never_sent_to_provider(self):
        with patch.object(monitor.urllib.request, "urlopen") as opened:
            result = monitor.geolocate_public_ip("192.168.1.10")
        self.assertFalse(result["available"])
        self.assertIn("Non-public", result["error"])
        opened.assert_not_called()

    def test_invalid_ip_is_rejected(self):
        result = monitor.geolocate_public_ip("not-an-ip")
        self.assertFalse(result["available"])
        self.assertEqual(result["error"], "Invalid IP address")

    def test_public_ip_provider_result_is_parsed_and_cached(self):
        monitor._GEO_CACHE.clear()
        payload = {"success": True, "country": "United States", "country_code": "US",
                   "city": "Example City", "region": "Example Region", "latitude": 37.0,
                   "longitude": -97.0, "timezone": {"id": "Etc/UTC"},
                   "connection": {"asn": 64500, "isp": "Example ISP"}}
        response = io.BytesIO(json.dumps(payload).encode())
        with patch.object(monitor.urllib.request, "urlopen", return_value=response) as opened:
            first = monitor.geolocate_public_ip("8.8.8.8")
            second = monitor.geolocate_public_ip("8.8.8.8")
        self.assertTrue(first["available"])
        self.assertEqual(first["country_code"], "US")
        self.assertEqual(first["city"], "Example City")
        self.assertEqual(second["ip"], "8.8.8.8")
        opened.assert_called_once()


if __name__ == "__main__":
    unittest.main()

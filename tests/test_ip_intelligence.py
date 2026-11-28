import json
import os
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from cyberwolf.modules.ip_intelligence import scan_ip


class TestIPIntelligence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_dir = os.getcwd()
        os.chdir(self.temp_dir.name)

    def tearDown(self):
        os.chdir(self.old_dir)
        self.temp_dir.cleanup()

    def mock_response(self, data):
        response = MagicMock()
        response.read.return_value = json.dumps(data).encode("utf-8")

        context = MagicMock()
        context.__enter__.return_value = response
        context.__exit__.return_value = False

        return context

    @patch("cyberwolf.modules.ip_intelligence.urllib.request.urlopen")
    def test_successful_ip_lookup(self, mock_urlopen):
        api_data = {
            "success": True,
            "ip": "8.8.8.8",
            "country": "United States",
            "region": "California",
            "city": "Mountain View",
            "connection": {
                "isp": "Google LLC",
                "org": "Google",
                "asn": 15169,
                "domain": "google.com"
            },
            "security": {
                "vpn": False,
                "proxy": False,
                "tor": False,
                "hosting": True
            },
            "timezone": {
                "id": "America/Los_Angeles"
            }
        }

        mock_urlopen.return_value = self.mock_response(api_data)

        result = scan_ip("8.8.8.8")

        self.assertIsNotNone(result)
        self.assertEqual(result["query"], "8.8.8.8")
        self.assertEqual(
            result["ip_information"]["country"],
            "United States"
        )
        self.assertEqual(
            result["ip_information"]["connection"]["isp"],
            "Google LLC"
        )

        report_files = os.listdir("reports")
        self.assertEqual(len(report_files), 1)

        with open(
            os.path.join("reports", report_files[0]),
            encoding="utf-8"
        ) as file:
            saved = json.load(file)

        self.assertEqual(saved["query"], "8.8.8.8")

    @patch("cyberwolf.modules.ip_intelligence.urllib.request.urlopen")
    def test_invalid_ip_rejected(self, mock_urlopen):
        result = scan_ip("not-an-ip")

        self.assertIsNone(result)
        mock_urlopen.assert_not_called()

    @patch("cyberwolf.modules.ip_intelligence.urllib.request.urlopen")
    def test_api_lookup_failure(self, mock_urlopen):
        mock_urlopen.return_value = self.mock_response({
            "success": False,
            "message": "Invalid query"
        })

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.ip_intelligence.urllib.request.urlopen")
    def test_network_error(self, mock_urlopen):
        from urllib.error import URLError

        mock_urlopen.side_effect = URLError("Network unavailable")

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.ip_intelligence.urllib.request.urlopen")
    def test_invalid_json_response(self, mock_urlopen):
        response = MagicMock()
        response.read.return_value = b"invalid json"

        context = MagicMock()
        context.__enter__.return_value = response
        context.__exit__.return_value = False

        mock_urlopen.return_value = context

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()

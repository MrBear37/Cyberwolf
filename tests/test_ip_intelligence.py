import json
import os
import tempfile
import unittest
from unittest.mock import patch

from cyberwolf.modules.ip_intelligence import scan_ip


class TestIPIntelligence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_dir = os.getcwd()
        os.chdir(self.temp_dir.name)

        self.provider = {
            "domain": "ipwho.is",
            "addresses": ["1.1.1.1"],
        }

    def tearDown(self):
        os.chdir(self.old_dir)
        self.temp_dir.cleanup()

    def mock_response(self, data, status_code=200):
        return {
            "status_code": status_code,
            "body": json.dumps(data).encode("utf-8"),
            "connected_ip": "1.1.1.1",
        }

    def valid_api_data(self):
        return {
            "success": True,
            "ip": "8.8.8.8",
            "country": "United States",
            "region": "California",
            "city": "Mountain View",
            "connection": {
                "isp": "Google LLC",
                "org": "Google",
                "asn": 15169,
                "domain": "google.com",
            },
            "security": {
                "vpn": False,
                "proxy": False,
                "tor": False,
                "hosting": True,
            },
            "timezone": {
                "id": "America/Los_Angeles",
            },
        }

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_successful_ip_lookup(self, mock_validate, mock_secure):
        mock_validate.return_value = self.provider
        mock_secure.return_value = self.mock_response(
            self.valid_api_data()
        )

        result = scan_ip("8.8.8.8")

        self.assertIsNotNone(result)
        self.assertEqual(result["query"], "8.8.8.8")
        self.assertEqual(
            result["ip_information"]["country"],
            "United States",
        )
        self.assertEqual(
            result["ip_information"]["connection"]["isp"],
            "Google LLC",
        )
        self.assertEqual(result["connected_ip"], "1.1.1.1")

        mock_validate.assert_called_once_with("ipwho.is")
        mock_secure.assert_called_once()

        report_files = os.listdir("reports")
        self.assertEqual(len(report_files), 1)

        with open(
            os.path.join("reports", report_files[0]),
            encoding="utf-8",
        ) as file:
            saved = json.load(file)

        self.assertEqual(saved["query"], "8.8.8.8")

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_invalid_ip_rejected(self, mock_validate, mock_secure):
        result = scan_ip("not-an-ip")

        self.assertIsNone(result)
        mock_validate.assert_not_called()
        mock_secure.assert_not_called()

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_private_ip_rejected(self, mock_validate, mock_secure):
        result = scan_ip("192.168.1.1")

        self.assertIsNone(result)
        mock_validate.assert_not_called()
        mock_secure.assert_not_called()

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_api_lookup_failure(self, mock_validate, mock_secure):
        mock_validate.return_value = self.provider
        mock_secure.return_value = self.mock_response({
            "success": False,
            "message": "Invalid query",
        })

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_network_error(self, mock_validate, mock_secure):
        mock_validate.return_value = self.provider
        mock_secure.side_effect = OSError("Network unavailable")

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_invalid_json_response(self, mock_validate, mock_secure):
        mock_validate.return_value = self.provider
        mock_secure.return_value = {
            "status_code": 200,
            "body": b"invalid json",
            "connected_ip": "1.1.1.1",
        }

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_response_ip_mismatch(self, mock_validate, mock_secure):
        data = self.valid_api_data()
        data["ip"] = "1.1.1.1"

        mock_validate.return_value = self.provider
        mock_secure.return_value = self.mock_response(data)

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.ip_intelligence.secure_request")
    @patch("cyberwolf.modules.ip_intelligence.validate_target")
    def test_http_error(self, mock_validate, mock_secure):
        mock_validate.return_value = self.provider
        mock_secure.return_value = {
            "status_code": 503,
            "body": b"",
            "connected_ip": "1.1.1.1",
        }

        result = scan_ip("8.8.8.8")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from cyberwolf.modules.email_security_intelligence import (
    scan_email_security,
    extract_records
)


class TestEmailSecurityIntelligence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_dir = os.getcwd()
        os.chdir(self.temp_dir.name)

    def tearDown(self):
        os.chdir(self.old_dir)
        self.temp_dir.cleanup()

    @patch("cyberwolf.modules.email_security_intelligence.dns_query")
    def test_successful_email_security_scan(self, mock_dns):
        responses = {
            ("example.com", "TXT"): {
                "Answer": [
                    {"data": '"v=spf1 include:mail.example.com -all"'},
                    {"data": '"other-record"'}
                ],
                "AD": True
            },
            ("_dmarc.example.com", "TXT"): {
                "Answer": [
                    {"data": '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'}
                ],
                "AD": True
            },
            ("example.com", "MX"): {
                "Answer": [
                    {"data": "10 mail.example.com."}
                ],
                "AD": True
            }
        }

        mock_dns.side_effect = lambda name, record_type: (
            responses[(name, record_type)]
        )

        result = scan_email_security(" EXAMPLE.COM. ")

        self.assertEqual(result["domain"], "example.com")
        self.assertTrue(result["spf"]["found"])
        self.assertTrue(result["dmarc"]["found"])
        self.assertTrue(result["mx"]["found"])

        self.assertEqual(
            result["dmarc"]["policy"],
            "reject"
        )

        self.assertTrue(result["dnssec_ad_indicator"])
        self.assertEqual(mock_dns.call_count, 3)

        report_files = os.listdir("reports")
        self.assertEqual(len(report_files), 1)

        with open(
            os.path.join("reports", report_files[0]),
            encoding="utf-8"
        ) as file:
            saved = json.load(file)

        self.assertEqual(saved["domain"], "example.com")

    @patch("cyberwolf.modules.email_security_intelligence.dns_query")
    def test_missing_email_records(self, mock_dns):
        mock_dns.return_value = {
            "Answer": [],
            "AD": False
        }

        result = scan_email_security("example.com")

        self.assertFalse(result["spf"]["found"])
        self.assertFalse(result["dmarc"]["found"])
        self.assertFalse(result["mx"]["found"])
        self.assertEqual(result["dmarc"]["policy"], "Unknown")
        self.assertFalse(result["dnssec_ad_indicator"])

    @patch("cyberwolf.modules.email_security_intelligence.dns_query")
    def test_dns_connection_error(self, mock_dns):
        from urllib.error import URLError

        mock_dns.side_effect = URLError("Network unavailable")

        result = scan_email_security("example.com")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.email_security_intelligence.dns_query")
    def test_invalid_dns_json_response(self, mock_dns):
        mock_dns.side_effect = json.JSONDecodeError(
            "Invalid JSON",
            "invalid",
            0
        )

        result = scan_email_security("example.com")

        self.assertIsNone(result)

    @patch("cyberwolf.modules.email_security_intelligence.dns_query")
    def test_invalid_domain_rejected(self, mock_dns):
        result = scan_email_security("invalid domain")

        self.assertIsNone(result)
        mock_dns.assert_not_called()

    def test_extract_records(self):
        response = {
            "Answer": [
                {"data": '"v=spf1 -all"'},
                {"data": "10 mail.example.com."}
            ]
        }

        result = extract_records(response)

        self.assertEqual(
            result,
            ["v=spf1 -all", "10 mail.example.com."]
        )

    @patch("cyberwolf.modules.email_security_intelligence.dns_query")
    def test_dmarc_monitoring_policy(self, mock_dns):
        responses = {
            ("example.com", "TXT"): {
                "Answer": [],
                "AD": False
            },
            ("_dmarc.example.com", "TXT"): {
                "Answer": [
                    {"data": '"v=DMARC1; p=none"'}
                ],
                "AD": False
            },
            ("example.com", "MX"): {
                "Answer": [],
                "AD": False
            }
        }

        mock_dns.side_effect = lambda name, record_type: (
            responses[(name, record_type)]
        )

        result = scan_email_security("example.com")

        self.assertTrue(result["dmarc"]["found"])
        self.assertEqual(result["dmarc"]["policy"], "none")


if __name__ == "__main__":
    unittest.main()

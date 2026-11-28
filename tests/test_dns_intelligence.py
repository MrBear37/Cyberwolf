import json
import os
import tempfile
import unittest
from unittest.mock import patch

from cyberwolf.modules.dns_intelligence import scan_domain


class TestDNSIntelligence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_dir = os.getcwd()
        os.chdir(self.temp_dir.name)

    def tearDown(self):
        os.chdir(self.old_dir)
        self.temp_dir.cleanup()

    @patch("cyberwolf.modules.dns_intelligence.query_dns")
    def test_successful_dns_scan(self, mock_dns):
        records = {
            "A": "93.184.216.34",
            "AAAA": "2606:2800:220:1:248:1893:25c8:1946",
            "MX": "10 mail.example.com",
            "NS": "ns1.example.com",
            "TXT": "v=spf1 -all"
        }

        record_types = {
            "A": 1,
            "AAAA": 28,
            "MX": 15,
            "NS": 2,
            "TXT": 16
        }

        def fake_query(domain, record_type):
            return {
                "Answer": [{
                    "type": record_types[record_type],
                    "data": records[record_type]
                }]
            }

        mock_dns.side_effect = fake_query

        result = scan_domain(" EXAMPLE.COM. ")

        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(
            result["dns_records"]["A"],
            ["93.184.216.34"]
        )
        self.assertEqual(
            result["dns_records"]["MX"],
            ["10 mail.example.com"]
        )

        report_files = os.listdir("reports")
        self.assertEqual(len(report_files), 1)

        with open(
            os.path.join("reports", report_files[0]),
            encoding="utf-8"
        ) as file:
            saved = json.load(file)

        self.assertEqual(saved["domain"], "example.com")

    @patch("cyberwolf.modules.dns_intelligence.query_dns")
    def test_dns_query_failure(self, mock_dns):
        mock_dns.side_effect = OSError("Network unavailable")

        result = scan_domain("example.com")

        self.assertIsNotNone(result)

        for records in result["dns_records"].values():
            self.assertEqual(records, [])

    @patch("cyberwolf.modules.dns_intelligence.query_dns")
    def test_empty_dns_answers(self, mock_dns):
        mock_dns.return_value = {"Answer": []}

        result = scan_domain("example.com")

        self.assertIsNotNone(result)

        for records in result["dns_records"].values():
            self.assertEqual(records, [])

    @patch("cyberwolf.modules.dns_intelligence.query_dns")
    def test_invalid_domain_rejected(self, mock_dns):
        result = scan_domain("invalid domain")

        self.assertIsNone(result)
        mock_dns.assert_not_called()


if __name__ == "__main__":
    unittest.main()

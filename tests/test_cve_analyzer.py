import unittest
from unittest.mock import patch

from cyberwolf.modules.cve_analyzer import analyze_detected_services


class TestCVEAnalyzer(unittest.TestCase):

    @patch("cyberwolf.modules.cve_analyzer.search_cves")
    def test_analyzes_banner_version(self, mock_search):
        mock_search.return_value = {
            "results": [
                {
                    "cve_id": "CVE-2025-12345",
                    "description": "Test CVE",
                    "cvss": None,
                    "published": None,
                    "configurations": [],
                }
            ]
        }

        open_ports = [{
            "port": 22,
            "detected_service": "ssh",
            "detected_product": "OpenSSH",
            "detected_version": "9.0",
            "version_source": "SERVICE_BANNER",
            "version_confidence": "MEDIUM",
        }]

        result = analyze_detected_services(open_ports)

        self.assertEqual(result["analyzed_services"], 1)
        mock_search.assert_called_once_with("OpenSSH", limit=10)

    @patch("cyberwolf.modules.cve_analyzer.search_cves")
    def test_skips_unknown_version(self, mock_search):
        open_ports = [{
            "port": 22,
            "detected_product": "OpenSSH",
            "detected_version": "UNKNOWN",
            "version_source": "SERVICE_BANNER",
        }]

        result = analyze_detected_services(open_ports)

        self.assertEqual(result["analyzed_services"], 0)
        mock_search.assert_not_called()

    @patch("cyberwolf.modules.cve_analyzer.search_cves")
    def test_skips_unverified_http_version(self, mock_search):
        open_ports = [{
            "port": 443,
            "detected_product": "nginx",
            "detected_version": "UNKNOWN",
            "version_source": "NONE",
        }]

        result = analyze_detected_services(open_ports)

        self.assertEqual(result["analyzed_services"], 0)
        mock_search.assert_not_called()

    @patch("cyberwolf.modules.cve_analyzer.search_cves")
    def test_handles_nvd_unavailable(self, mock_search):
        from cyberwolf.modules.nvd_client import NVDClientError

        mock_search.side_effect = NVDClientError("Unavailable")

        open_ports = [{
            "port": 22,
            "detected_product": "OpenSSH",
            "detected_version": "9.0",
            "version_source": "SERVICE_BANNER",
        }]

        result = analyze_detected_services(open_ports)

        self.assertEqual(result["results"][0]["status"], "NVD_UNAVAILABLE")

    @patch("cyberwolf.modules.cve_analyzer.analyze_cve_configuration")
    @patch("cyberwolf.modules.cve_analyzer.search_cves")
    def test_passes_detected_vendor_to_cpe_analysis(self, mock_search, mock_analyze):
        mock_search.return_value = {
            "results": [{
                "cve_id": "CVE-2025-12345",
                "description": "Test CVE",
                "cvss": None,
                "published": None,
                "configurations": [],
            }]
        }
        mock_analyze.return_value = {"status": "NO_MATCH"}

        service = {
            "port": 22,
            "detected_product": "OpenSSH",
            "detected_vendor": "example-vendor",
            "detected_version": "9.0",
            "version_source": "SERVICE_BANNER",
        }

        analyze_detected_services([service])

        mock_analyze.assert_called_once_with(
            [],
            "OpenSSH",
            "9.0",
            vendor="example-vendor",
        )

    @patch("cyberwolf.modules.cve_analyzer.analyze_cve_configuration")
    @patch("cyberwolf.modules.cve_analyzer.search_cves")
    def test_unknown_vendor_is_passed_as_none(self, mock_search, mock_analyze):
        mock_search.return_value = {
            "results": [{
                "cve_id": "CVE-2025-12345",
                "description": "Test CVE",
                "cvss": None,
                "published": None,
                "configurations": [],
            }]
        }
        mock_analyze.return_value = {"status": "NO_MATCH"}

        service = {
            "port": 22,
            "detected_product": "OpenSSH",
            "detected_version": "9.0",
            "version_source": "SERVICE_BANNER",
        }

        result = analyze_detected_services([service])

        mock_analyze.assert_called_once_with(
            [],
            "OpenSSH",
            "9.0",
            vendor=None,
        )
        self.assertIsNone(result["results"][0]["vendor"])

    def test_invalid_input(self):
        result = analyze_detected_services(None)

        self.assertEqual(result["status"], "INDETERMINATE")
        self.assertEqual(result["analyzed_services"], 0)


if __name__ == "__main__":
    unittest.main()

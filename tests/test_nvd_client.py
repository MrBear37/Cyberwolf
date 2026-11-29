import unittest
from unittest.mock import patch, MagicMock
import json

from cyberwolf.modules.nvd_client import (
    normalize_cve_item,
    search_cves,
    NVDClientError,
)


def sample_item():
    return {
        "cve": {
            "id": "CVE-2025-12345",
            "descriptions": [
                {
                    "lang": "en",
                    "value": "Example security vulnerability.",
                }
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 8.8,
                            "baseSeverity": "HIGH",
                        }
                    }
                ]
            },
            "published": "2025-01-01T00:00:00.000",
            "lastModified": "2025-01-02T00:00:00.000",
        }
    }


class TestNVDClient(unittest.TestCase):

    def test_normalize_cve_item(self):
        result = normalize_cve_item(sample_item())

        self.assertEqual(result["cve_id"], "CVE-2025-12345")
        self.assertEqual(result["source"], "NVD")
        self.assertEqual(result["cvss"]["score"], 8.8)
        self.assertEqual(result["cvss"]["severity"], "HIGH")
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_missing_description(self):
        item = {"cve": {"id": "CVE-2025-12345"}}
        result = normalize_cve_item(item)

        self.assertEqual(result["description"], "")
        self.assertIsNone(result["cvss"])

    def test_invalid_configurations_become_empty_list(self):
        item = sample_item()
        item["cve"]["configurations"] = "invalid"

        result = normalize_cve_item(item)

        self.assertEqual(result["configurations"], [])
        self.assertEqual(result["cpe_matches"], [])

    def test_invalid_cvss_score_is_rejected(self):
        for score in (-1, 10.1, float("nan"), float("inf"), True):
            item = sample_item()
            item["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = score

            result = normalize_cve_item(item)

            self.assertIsNone(result["cvss"], f"Accepted invalid score: {score}")

    @patch("cyberwolf.modules.nvd_client.urllib.request.urlopen")
    def test_invalid_total_results_rejected(self, mock_urlopen):
        payload = {
            "totalResults": True,
            "vulnerabilities": [],
        }

        response = MagicMock()
        response.headers = {}
        response.read.return_value = json.dumps(payload).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = response

        with self.assertRaises(NVDClientError):
            search_cves("OpenSSH")

    def test_invalid_cve_item(self):
        with self.assertRaises(ValueError):
            normalize_cve_item({})

    def test_invalid_cve_identifier(self):
        item = {"cve": {"id": "INVALID-ID"}}

        with self.assertRaises(ValueError):
            normalize_cve_item(item)

    def test_empty_keyword_rejected(self):
        with self.assertRaises(ValueError):
            search_cves(" ")

    def test_long_keyword_rejected(self):
        with self.assertRaises(ValueError):
            search_cves("A" * 101)

    def test_invalid_limit_rejected(self):
        with self.assertRaises(ValueError):
            search_cves("OpenSSH", limit=0)

    def test_boolean_limit_rejected(self):
        with self.assertRaises(ValueError):
            search_cves("OpenSSH", limit=True)

    def test_timeout_validation(self):
        with self.assertRaises(ValueError):
            search_cves("OpenSSH", timeout=0)

    @patch("cyberwolf.modules.nvd_client.urllib.request.urlopen")
    def test_successful_api_response(self, mock_urlopen):
        payload = {
            "totalResults": 1,
            "vulnerabilities": [sample_item()],
        }

        response = MagicMock()
        response.headers = {"Content-Length": "100"}
        response.read.return_value = json.dumps(payload).encode("utf-8")

        mock_urlopen.return_value.__enter__.return_value = response

        result = search_cves("OpenSSH")

        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["returned_results"], 1)
        self.assertEqual(
            result["results"][0]["cve_id"],
            "CVE-2025-12345",
        )

    @patch("cyberwolf.modules.nvd_client.urllib.request.urlopen")
    def test_api_connection_error(self, mock_urlopen):
        from urllib.error import URLError

        mock_urlopen.side_effect = URLError("Connection failed")

        with self.assertRaises(NVDClientError):
            search_cves("OpenSSH")

    @patch("cyberwolf.modules.nvd_client.urllib.request.urlopen")
    def test_invalid_json_response(self, mock_urlopen):
        response = MagicMock()
        response.headers = {}
        response.read.return_value = b"invalid-json"

        mock_urlopen.return_value.__enter__.return_value = response

        with self.assertRaises(NVDClientError):
            search_cves("OpenSSH")


if __name__ == "__main__":
    unittest.main()


class TestNVDCPEIntegration(unittest.TestCase):
    def test_normalize_cve_item_extracts_cpe_matches(self):
        item = sample_item()
        item["cve"]["configurations"] = [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
                                ),
                                "versionStartIncluding": "8.6",
                                "versionEndIncluding": "9.8",
                                "matchCriteriaId": "test-match-id",
                            }
                        ],
                    }
                ]
            }
        ]

        result = normalize_cve_item(item)
        matches = result["cpe_matches"]

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cpe"]["vendor"], "openbsd")
        self.assertEqual(matches[0]["cpe"]["product"], "openssh")
        self.assertTrue(matches[0]["vulnerable"])
        self.assertEqual(matches[0]["version_start_including"], "8.6")
        self.assertEqual(matches[0]["version_end_including"], "9.8")
        self.assertEqual(matches[0]["match_criteria_id"], "test-match-id")
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_normalize_cve_item_without_configurations(self):
        result = normalize_cve_item(sample_item())

        self.assertEqual(result["cpe_matches"], [])

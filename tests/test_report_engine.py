import unittest

from cyberwolf.core.report_engine import (
    calculate_risk,
    calculate_report_findings_risk,
)


class TestReportEngine(unittest.TestCase):

    def test_no_security_issues(self):
        result = {
            "https": True,
            "missing_headers": [],
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "INFO")
        self.assertEqual(risk["finding_count"], 0)

    def test_https_disabled(self):
        result = {
            "https": False,
            "missing_headers": [],
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 25)
        self.assertEqual(risk["level"], "MEDIUM")
        self.assertEqual(risk["severity_counts"]["HIGH"], 1)

    def test_missing_headers(self):
        result = {
            "https": True,
            "missing_headers": [
                "content-security-policy",
                "x-content-type-options",
            ],
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 20)
        self.assertEqual(risk["level"], "LOW")
        self.assertEqual(risk["severity_counts"]["MEDIUM"], 1)
        self.assertEqual(risk["severity_counts"]["LOW"], 1)

    def test_combined_findings(self):
        result = {
            "https": False,
            "missing_headers": [
                "content-security-policy",
                "x-content-type-options",
            ],
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 45)
        self.assertEqual(risk["level"], "MEDIUM")
        self.assertEqual(risk["finding_count"], 3)

    def test_duplicate_headers_are_deduplicated(self):
        result = {
            "https": False,
            "missing_headers": ["header"] * 20,
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 30)
        self.assertEqual(risk["level"], "MEDIUM")
        self.assertEqual(risk["finding_count"], 2)

    def test_invalid_result_type(self):
        with self.assertRaises(TypeError):
            calculate_risk(None)

    def test_invalid_missing_headers_type(self):
        result = {
            "https": True,
            "missing_headers": "invalid",
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "INFO")

    def test_shared_findings_risk(self):
        findings = [
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
            {"severity": "LOW"},
        ]

        risk = calculate_report_findings_risk(findings)

        self.assertEqual(risk["score"], 45)
        self.assertEqual(risk["level"], "MEDIUM")
        self.assertEqual(risk["finding_count"], 3)


if __name__ == "__main__":
    unittest.main()

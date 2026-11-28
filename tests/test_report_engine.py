
import unittest
from cyberwolf.core.report_engine import calculate_risk


class TestReportEngine(unittest.TestCase):

    def test_no_security_issues(self):
        result = {
            "https": True,
            "missing_headers": []
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "INFO")

    def test_https_disabled(self):
        result = {
            "https": False,
            "missing_headers": []
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 30)
        self.assertEqual(risk["level"], "MEDIUM")

    def test_missing_headers(self):
        result = {
            "https": True,
            "missing_headers": [
                "content-security-policy",
                "x-content-type-options"
            ]
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 20)
        self.assertEqual(risk["level"], "LOW")

    def test_critical_risk(self):
        result = {
            "https": False,
            "missing_headers": [
                "header1",
                "header2",
                "header3",
                "header4",
                "header5"
            ]
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 80)
        self.assertEqual(risk["level"], "CRITICAL")

    def test_score_is_capped_at_100(self):
        result = {
            "https": False,
            "missing_headers": ["header"] * 20
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 100)
        self.assertEqual(risk["level"], "CRITICAL")

    def test_invalid_result_type(self):
        with self.assertRaises(TypeError):
            calculate_risk(None)

    def test_invalid_missing_headers_type(self):
        result = {
            "https": True,
            "missing_headers": "invalid"
        }

        risk = calculate_risk(result)

        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "INFO")


if __name__ == "__main__":
    unittest.main()

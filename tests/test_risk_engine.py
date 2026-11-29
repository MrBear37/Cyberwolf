import unittest

from cyberwolf.core.risk_engine import (
    SEVERITY_WEIGHTS,
    RISK_THRESHOLDS,
    get_risk_level,
    calculate_risk_score,
    calculate_findings_risk,
)


class TestRiskEngine(unittest.TestCase):

    def test_severity_weights(self):
        self.assertEqual(SEVERITY_WEIGHTS["INFO"], 0)
        self.assertEqual(SEVERITY_WEIGHTS["LOW"], 5)
        self.assertEqual(SEVERITY_WEIGHTS["MEDIUM"], 15)
        self.assertEqual(SEVERITY_WEIGHTS["HIGH"], 25)
        self.assertEqual(SEVERITY_WEIGHTS["CRITICAL"], 40)

    def test_risk_thresholds(self):
        self.assertEqual(RISK_THRESHOLDS["LOW"], 1)
        self.assertEqual(RISK_THRESHOLDS["MEDIUM"], 25)
        self.assertEqual(RISK_THRESHOLDS["HIGH"], 50)
        self.assertEqual(RISK_THRESHOLDS["CRITICAL"], 75)

    def test_risk_level_boundaries(self):
        cases = (
            (0, "INFO"),
            (1, "LOW"),
            (24, "LOW"),
            (25, "MEDIUM"),
            (49, "MEDIUM"),
            (50, "HIGH"),
            (74, "HIGH"),
            (75, "CRITICAL"),
            (100, "CRITICAL"),
        )

        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(get_risk_level(score), expected)

    def test_invalid_risk_level_input(self):
        for value in (True, "50", None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    get_risk_level(value)

    def test_score_is_clamped(self):
        low = calculate_risk_score(-10)
        high = calculate_risk_score(150)

        self.assertEqual(low["score"], 0)
        self.assertEqual(high["score"], 100)

    def test_score_rejects_boolean(self):
        with self.assertRaises(TypeError):
            calculate_risk_score(True)

    def test_finding_count_validation(self):
        with self.assertRaises(TypeError):
            calculate_risk_score(10, finding_count=True)

        with self.assertRaises(ValueError):
            calculate_risk_score(10, finding_count=-1)

    def test_severity_count_validation(self):
        with self.assertRaises(TypeError):
            calculate_risk_score(
                10,
                severity_counts={"HIGH": True},
            )

        with self.assertRaises(ValueError):
            calculate_risk_score(
                10,
                severity_counts={"HIGH": -1},
            )

    def test_empty_findings(self):
        risk = calculate_findings_risk([])

        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "INFO")
        self.assertEqual(risk["finding_count"], 0)

    def test_weighted_findings(self):
        findings = [
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
            {"severity": "LOW"},
        ]

        risk = calculate_findings_risk(findings)

        self.assertEqual(risk["score"], 45)
        self.assertEqual(risk["level"], "MEDIUM")
        self.assertEqual(risk["finding_count"], 3)
        self.assertEqual(risk["severity_counts"]["HIGH"], 1)
        self.assertEqual(risk["severity_counts"]["MEDIUM"], 1)
        self.assertEqual(risk["severity_counts"]["LOW"], 1)

    def test_score_is_capped_at_100(self):
        findings = [
            {"severity": "CRITICAL"},
            {"severity": "CRITICAL"},
            {"severity": "CRITICAL"},
        ]

        risk = calculate_findings_risk(findings)

        self.assertEqual(risk["score"], 100)
        self.assertEqual(risk["level"], "CRITICAL")

    def test_unknown_severity_becomes_info(self):
        risk = calculate_findings_risk([
            {"severity": "UNKNOWN"},
            {"severity": None},
        ])

        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["severity_counts"]["INFO"], 2)

    def test_invalid_findings_container(self):
        for value in (None, {}, "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    calculate_findings_risk(value)

    def test_non_dictionary_findings_are_ignored(self):
        risk = calculate_findings_risk([
            {"severity": "HIGH"},
            "invalid",
            None,
        ])

        self.assertEqual(risk["score"], 25)
        self.assertEqual(risk["finding_count"], 3)
        self.assertEqual(risk["severity_counts"]["HIGH"], 1)


if __name__ == "__main__":
    unittest.main()

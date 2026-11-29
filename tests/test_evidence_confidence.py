import unittest

from cyberwolf.core.evidence_confidence import (
    assess_evidence_confidence,
    assess_findings_confidence,
)


class TestEvidenceConfidence(unittest.TestCase):

    def test_confirmed_high_reliability(self):
        result = assess_evidence_confidence({
            "validation_status": "CONFIRMED",
            "reliability": "HIGH",
        })

        self.assertEqual(result["confidence"], "HIGH")
        self.assertEqual(result["confidence_score"], 3)

    def test_confirmed_medium_reliability(self):
        result = assess_evidence_confidence({
            "validation_status": "CONFIRMED",
            "reliability": "MEDIUM",
        })

        self.assertEqual(result["confidence"], "HIGH")

    def test_confirmed_low_reliability(self):
        result = assess_evidence_confidence({
            "validation_status": "CONFIRMED",
            "reliability": "LOW",
        })

        self.assertEqual(result["confidence"], "MEDIUM")

    def test_potential_high_reliability(self):
        result = assess_evidence_confidence({
            "validation_status": "POTENTIAL",
            "reliability": "HIGH",
        })

        self.assertEqual(result["confidence"], "MEDIUM")

    def test_potential_medium_reliability(self):
        result = assess_evidence_confidence({
            "validation_status": "POTENTIAL",
            "reliability": "MEDIUM",
        })

        self.assertEqual(result["confidence"], "MEDIUM")

    def test_potential_low_reliability(self):
        result = assess_evidence_confidence({
            "validation_status": "POTENTIAL",
            "reliability": "LOW",
        })

        self.assertEqual(result["confidence"], "LOW")

    def test_unverified_always_low(self):
        for reliability in ("LOW", "MEDIUM", "HIGH"):
            result = assess_evidence_confidence({
                "validation_status": "UNVERIFIED",
                "reliability": reliability,
            })

            self.assertEqual(result["confidence"], "LOW")

    def test_missing_fields_use_safe_defaults(self):
        result = assess_evidence_confidence({})

        self.assertEqual(result["confidence"], "LOW")
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_invalid_values_use_safe_defaults(self):
        result = assess_evidence_confidence({
            "validation_status": "UNKNOWN",
            "reliability": "UNKNOWN",
        })

        self.assertEqual(result["confidence"], "LOW")
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_case_and_whitespace_normalization(self):
        result = assess_evidence_confidence({
            "validation_status": " confirmed ",
            "reliability": " high ",
        })

        self.assertEqual(result["confidence"], "HIGH")

    def test_non_dictionary_evidence_raises_error(self):
        with self.assertRaises(TypeError):
            assess_evidence_confidence("invalid")

    def test_empty_findings(self):
        result = assess_findings_confidence([])

        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["confidence_counts"]["LOW"], 0)

    def test_finding_without_evidence_is_low(self):
        result = assess_findings_confidence([
            {"id": "F-001", "evidence_items": []}
        ])

        self.assertEqual(result["findings"][0]["confidence"], "LOW")

    def test_finding_uses_highest_evidence_confidence(self):
        result = assess_findings_confidence([
            {
                "id": "F-002",
                "evidence_items": [
                    {
                        "validation_status": "POTENTIAL",
                        "reliability": "LOW",
                    },
                    {
                        "validation_status": "CONFIRMED",
                        "reliability": "HIGH",
                    },
                ],
            }
        ])

        self.assertEqual(result["findings"][0]["confidence"], "HIGH")
        self.assertEqual(result["findings"][0]["evidence_count"], 2)

    def test_invalid_finding_entries_are_ignored(self):
        result = assess_findings_confidence([
            "invalid",
            None,
            {"id": "F-003", "evidence_items": []},
        ])

        self.assertEqual(result["finding_count"], 1)

    def test_invalid_evidence_entries_are_ignored(self):
        result = assess_findings_confidence([
            {
                "id": "F-004",
                "evidence_items": [
                    "invalid",
                    None,
                    {
                        "validation_status": "CONFIRMED",
                        "reliability": "HIGH",
                    },
                ],
            }
        ])

        self.assertEqual(result["findings"][0]["evidence_count"], 1)
        self.assertEqual(result["findings"][0]["confidence"], "HIGH")

    def test_confidence_counts(self):
        result = assess_findings_confidence([
            {
                "id": "F-005",
                "evidence_items": [{
                    "validation_status": "CONFIRMED",
                    "reliability": "HIGH",
                }],
            },
            {
                "id": "F-006",
                "evidence_items": [{
                    "validation_status": "POTENTIAL",
                    "reliability": "MEDIUM",
                }],
            },
            {
                "id": "F-007",
                "evidence_items": [],
            },
        ])

        self.assertEqual(result["confidence_counts"]["HIGH"], 1)
        self.assertEqual(result["confidence_counts"]["MEDIUM"], 1)
        self.assertEqual(result["confidence_counts"]["LOW"], 1)


if __name__ == "__main__":
    unittest.main()

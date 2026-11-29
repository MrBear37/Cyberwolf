import unittest

from cyberwolf.core.evidence_engine import (
    create_evidence,
    merge_evidence,
    validate_evidence,
)


class TestEvidenceEngine(unittest.TestCase):

    def test_create_evidence(self):
        evidence = create_evidence(
            "HTTP response contains missing security header",
            source="web_scanner",
        )

        self.assertEqual(evidence["source"], "web_scanner")
        self.assertEqual(evidence["details"], "HTTP response contains missing security header")
        self.assertEqual(evidence["validation_status"], "UNVERIFIED")
        self.assertEqual(evidence["reliability"], "MEDIUM")
        self.assertTrue(evidence["id"])
        self.assertTrue(evidence["observed_at"])

    def test_empty_details_rejected(self):
        with self.assertRaises(ValueError):
            create_evidence("   ")

    def test_invalid_details_type_rejected(self):
        with self.assertRaises(ValueError):
            create_evidence(None)

    def test_invalid_levels_use_defaults(self):
        evidence = create_evidence(
            "Test evidence",
            validation_status="INVALID",
            reliability="INVALID",
        )

        self.assertEqual(evidence["validation_status"], "UNVERIFIED")
        self.assertEqual(evidence["reliability"], "MEDIUM")

    def test_duplicate_evidence_is_merged(self):
        items = []

        first = create_evidence(
            "Certificate hostname verified",
            source="ssl_tls",
        )
        second = create_evidence(
            "Certificate hostname verified",
            source="ssl_tls",
        )

        merge_evidence(items, first)
        merge_evidence(items, second)

        self.assertEqual(len(items), 1)

    def test_validation_status_escalation(self):
        items = []
        first = create_evidence(
            "Security header missing",
            source="web_scanner",
            validation_status="UNVERIFIED",
        )
        second = create_evidence(
            "Security header missing",
            source="web_scanner",
            validation_status="CONFIRMED",
        )

        merge_evidence(items, first)
        merge_evidence(items, second)

        self.assertEqual(items[0]["validation_status"], "CONFIRMED")

    def test_reliability_escalation(self):
        items = []
        first = create_evidence(
            "Certificate details collected",
            source="ssl_tls",
            reliability="LOW",
        )
        second = create_evidence(
            "Certificate details collected",
            source="ssl_tls",
            reliability="HIGH",
        )

        merge_evidence(items, first)
        merge_evidence(items, second)

        self.assertEqual(items[0]["reliability"], "HIGH")

    def test_different_sources_are_separate_evidence(self):
        items = []
        first = create_evidence("Same detail", source="web_scanner")
        second = create_evidence("Same detail", source="dns_intelligence")

        merge_evidence(items, first)
        merge_evidence(items, second)

        self.assertEqual(len(items), 2)

    def test_validate_evidence(self):
        evidence = create_evidence("Test detail")

        validate_evidence(
            evidence,
            validation_status="CONFIRMED",
            reliability="HIGH",
        )

        self.assertEqual(evidence["validation_status"], "CONFIRMED")
        self.assertEqual(evidence["reliability"], "HIGH")

    def test_invalid_validation_status_rejected(self):
        evidence = create_evidence("Test detail")

        with self.assertRaises(ValueError):
            validate_evidence(evidence, "INVALID")

    def test_invalid_reliability_rejected(self):
        evidence = create_evidence("Test detail")

        with self.assertRaises(ValueError):
            validate_evidence(
                evidence,
                "CONFIRMED",
                reliability="INVALID",
            )


if __name__ == "__main__":
    unittest.main()

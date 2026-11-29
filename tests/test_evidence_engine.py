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

    # Technical evidence tests

    def test_http_metadata_is_normalized(self):
        evidence = create_evidence(
            "POST parameter reflected",
            http_method=" post ",
            http_status=200,
            url=" https://example.com/contact ",
            technical_context=" Form submission ",
        )

        self.assertEqual(evidence["http_method"], "POST")
        self.assertEqual(evidence["http_status"], 200)
        self.assertEqual(evidence["url"], "https://example.com/contact")
        self.assertEqual(evidence["technical_context"], "Form submission")

    def test_unsupported_http_method_rejected(self):
        with self.assertRaises(ValueError):
            create_evidence("Test", http_method="TRACE")

    def test_invalid_http_status_rejected(self):
        with self.assertRaises(ValueError):
            create_evidence("Test", http_status=99)

    def test_boolean_http_status_rejected(self):
        with self.assertRaises(TypeError):
            create_evidence("Test", http_status=True)

    def test_non_string_url_rejected(self):
        with self.assertRaises(TypeError):
            create_evidence("Test", url=123)

    def test_evidence_identity_ignores_http_metadata(self):
        first = create_evidence(
            "Same observation",
            source="web_scanner",
            http_method="GET",
            http_status=200,
        )
        second = create_evidence(
            "Same observation",
            source="web_scanner",
            http_method="POST",
            http_status=403,
        )

        self.assertEqual(first["id"], second["id"])

    def test_merge_fills_missing_http_metadata(self):
        items = []

        first = create_evidence(
            "POST parameter reflected",
            source="web_scanner",
        )
        second = create_evidence(
            "POST parameter reflected",
            source="web_scanner",
            http_method="POST",
            http_status=200,
            url="https://example.com/contact",
            technical_context="Form submission",
        )

        merge_evidence(items, first)
        merge_evidence(items, second)

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["http_method"], "POST")
        self.assertEqual(items[0]["http_status"], 200)
        self.assertEqual(items[0]["url"], "https://example.com/contact")
        self.assertEqual(items[0]["technical_context"], "Form submission")

    def test_merge_does_not_overwrite_existing_http_metadata(self):
        items = []

        first = create_evidence(
            "Same observation",
            source="web_scanner",
            http_method="GET",
            http_status=200,
        )
        second = create_evidence(
            "Same observation",
            source="web_scanner",
            http_method="POST",
            http_status=403,
        )

        merge_evidence(items, first)
        merge_evidence(items, second)

        self.assertEqual(items[0]["http_method"], "GET")
        self.assertEqual(items[0]["http_status"], 200)


if __name__ == "__main__":
    unittest.main()

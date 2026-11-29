import unittest

from cyberwolf.modules.cve_intelligence import (
    normalize_version,
    compare_versions,
    version_in_range,
    match_cve_record,
)


class TestCVEIntelligence(unittest.TestCase):

    def test_normalize_version(self):
        self.assertEqual(normalize_version("9.6"), (9, 6))

    def test_unknown_version(self):
        self.assertIsNone(normalize_version("UNKNOWN"))

    def test_invalid_version(self):
        self.assertIsNone(normalize_version("9.6-beta"))

    def test_numeric_version_comparison(self):
        self.assertEqual(compare_versions("1.10", "1.2"), 1)

    def test_equal_versions(self):
        self.assertEqual(compare_versions("1.2", "1.2.0"), 0)

    def test_version_in_range(self):
        self.assertTrue(
            version_in_range(
                "2.5",
                start_including="2.0",
                end_excluding="3.0",
            )
        )

    def test_version_outside_range(self):
        self.assertFalse(
            version_in_range(
                "3.0",
                start_including="2.0",
                end_excluding="3.0",
            )
        )

    def test_matching_cve_record(self):
        record = {
            "cve_id": "CVE-2025-12345",
            "product": "OpenSSH",
            "start_including": "9.0",
            "end_excluding": "9.8",
        }

        result = match_cve_record("OpenSSH", "9.6", record)

        self.assertTrue(result["matched"])
        self.assertEqual(result["cve_id"], "CVE-2025-12345")
        self.assertFalse(result["version_verified"])
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_product_mismatch(self):
        record = {
            "cve_id": "CVE-2025-12345",
            "product": "OpenSSH",
            "start_including": "9.0",
            "end_excluding": "9.8",
        }

        result = match_cve_record("Dropbear", "9.6", record)

        self.assertFalse(result["matched"])
        self.assertEqual(result["reason"], "PRODUCT_MISMATCH")

    def test_unknown_version_not_matched(self):
        record = {
            "cve_id": "CVE-2025-12345",
            "product": "OpenSSH",
            "start_including": "9.0",
            "end_excluding": "9.8",
        }

        result = match_cve_record("OpenSSH", "UNKNOWN", record)

        self.assertFalse(result["matched"])
        self.assertEqual(
            result["reason"],
            "UNKNOWN_OR_UNSUPPORTED_VERSION",
        )


if __name__ == "__main__":
    unittest.main()


from cyberwolf.modules.cve_intelligence import (
    parse_cpe23,
    extract_cpe_matches,
)


def test_parse_cpe23_openssh():
    result = parse_cpe23(
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    )
    assert result["part"] == "a"
    assert result["vendor"] == "openbsd"
    assert result["product"] == "openssh"
    assert result["version"] == "*"


def test_parse_cpe23_invalid_input():
    assert parse_cpe23("invalid-cpe") is None
    assert parse_cpe23(None) is None


def test_extract_cpe_matches_nested_nodes():
    configurations = [{
        "operator": "AND",
        "nodes": [{
            "operator": "OR",
            "cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "8.6",
                "versionEndIncluding": "9.8",
                "matchCriteriaId": "TEST-001",
            }]
        }]
    }]

    matches = extract_cpe_matches(configurations)

    assert len(matches) == 1
    assert matches[0]["cpe"]["product"] == "openssh"
    assert matches[0]["version_start_including"] == "8.6"
    assert matches[0]["version_end_including"] == "9.8"
    assert matches[0]["vulnerable"] is True


def test_extract_cpe_matches_preserves_non_vulnerable_records():
    configurations = [{
        "nodes": [{
            "cpeMatch": [{
                "vulnerable": False,
                "criteria": "cpe:2.3:h:sonicwall:sma_6200:-:*:*:*:*:*:*:*",
            }]
        }]
    }]

    matches = extract_cpe_matches(configurations)

    assert len(matches) == 1
    assert matches[0]["vulnerable"] is False
    assert matches[0]["cpe"]["part"] == "h"


class TestCPEConfigurationEvaluator(unittest.TestCase):
    def test_or_matches_when_one_condition_matches(self):
        from cyberwolf.modules.cve_intelligence import evaluate_cpe_configuration

        node = {
            "operator": "OR",
            "cpeMatch": [
                {"criteria": "first"},
                {"criteria": "second"},
            ],
        }

        result = evaluate_cpe_configuration(
            node,
            lambda item: item["criteria"] == "second",
        )

        self.assertEqual(result, "MATCH")

    def test_and_does_not_match_when_one_condition_fails(self):
        from cyberwolf.modules.cve_intelligence import evaluate_cpe_configuration

        node = {
            "operator": "AND",
            "cpeMatch": [
                {"criteria": "first"},
                {"criteria": "second"},
            ],
        }

        result = evaluate_cpe_configuration(
            node,
            lambda item: item["criteria"] == "first",
        )

        self.assertEqual(result, "NO_MATCH")

    def test_negate_reverses_result(self):
        from cyberwolf.modules.cve_intelligence import evaluate_cpe_configuration

        node = {
            "operator": "OR",
            "negate": True,
            "cpeMatch": [{"criteria": "first"}],
        }

        result = evaluate_cpe_configuration(
            node,
            lambda item: True,
        )

        self.assertEqual(result, "NO_MATCH")

    def test_indeterminate_is_preserved(self):
        from cyberwolf.modules.cve_intelligence import evaluate_cpe_configuration

        node = {
            "operator": "AND",
            "cpeMatch": [
                {"criteria": "first"},
                {"criteria": "second"},
            ],
        }

        result = evaluate_cpe_configuration(
            node,
            lambda item: None,
        )

        self.assertEqual(result, "INDETERMINATE")


class TestCPERecordMatching(unittest.TestCase):
    def setUp(self):
        from cyberwolf.modules.cve_intelligence import match_cpe_record

        self.match_cpe_record = match_cpe_record
        self.record = {
            "cpe": {
                "part": "a",
                "vendor": "openbsd",
                "product": "openssh",
                "version": "*",
            },
            "version_start_including": "8.6",
            "version_end_including": "9.8",
            "vulnerable": True,
        }

    def test_product_vendor_and_version_match(self):
        result = self.match_cpe_record(
            "openssh", "9.6", self.record, vendor="openbsd"
        )
        self.assertTrue(result["matched"])
        self.assertEqual(result["reason"], "VERSION_RANGE_MATCH")
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_version_outside_range_does_not_match(self):
        result = self.match_cpe_record(
            "openssh", "9.9", self.record, vendor="openbsd"
        )
        self.assertFalse(result["matched"])

    def test_vendor_mismatch_does_not_match(self):
        result = self.match_cpe_record(
            "openssh", "9.6", self.record, vendor="other"
        )
        self.assertFalse(result["matched"])
        self.assertEqual(result["reason"], "VENDOR_MISMATCH")

    def test_unknown_version_is_indeterminate(self):
        result = self.match_cpe_record(
            "openssh", "UNKNOWN", self.record, vendor="openbsd"
        )
        self.assertIsNone(result["matched"])

    def test_non_vulnerable_cpe_is_not_marked_vulnerable(self):
        self.record["vulnerable"] = False
        result = self.match_cpe_record(
            "openssh", "9.6", self.record, vendor="openbsd"
        )
        self.assertTrue(result["matched"])
        self.assertFalse(result["vulnerable"])


    def test_wildcard_without_version_boundaries_is_indeterminate(self):
        record = {
            "cpe": {
                "part": "a",
                "vendor": "openbsd",
                "product": "openssh",
                "version": "*",
            },
            "vulnerable": True,
        }

        result = self.match_cpe_record(
            "openssh", "9.6", record, vendor="openbsd"
        )

        self.assertIsNone(result["matched"])
        self.assertEqual(
            result["reason"],
            "VERSION_RANGE_UNDEFINED_OR_INVALID",
        )

    def test_invalid_version_boundary_is_indeterminate(self):
        record = dict(self.record)
        record["version_start_including"] = "9.6-beta"

        result = self.match_cpe_record(
            "openssh", "9.6", record, vendor="openbsd"
        )

        self.assertIsNone(result["matched"])
        self.assertEqual(
            result["reason"],
            "VERSION_RANGE_UNDEFINED_OR_INVALID",
        )

    def test_valid_version_range_matches(self):
        result = self.match_cpe_record(
            "openssh", "9.6", self.record, vendor="openbsd"
        )

        self.assertTrue(result["matched"])
        self.assertEqual(result["reason"], "VERSION_RANGE_MATCH")


class TestCVEConfigurationAnalysis(unittest.TestCase):
    def setUp(self):
        from cyberwolf.modules.cve_intelligence import analyze_cve_configuration
        self.analyze = analyze_cve_configuration

    def make_configuration(self, vulnerable=True):
        return [{
            "nodes": [{
                "operator": "OR",
                "cpeMatch": [{
                    "vulnerable": vulnerable,
                    "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "8.6",
                    "versionEndIncluding": "9.8",
                }],
            }]
        }]

    def test_vulnerable_product_version_match(self):
        result = self.analyze(
            self.make_configuration(),
            "openssh",
            "9.6",
            vendor="openbsd",
        )
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(len(result["potential_vulnerable_matches"]), 1)
        self.assertEqual(result["validation_status"], "UNVERIFIED")

    def test_version_outside_range_does_not_match(self):
        result = self.analyze(
            self.make_configuration(),
            "openssh",
            "9.9",
            vendor="openbsd",
        )
        self.assertEqual(result["status"], "NO_MATCH")
        self.assertEqual(result["potential_vulnerable_matches"], [])

    def test_non_vulnerable_record_is_not_a_finding(self):
        result = self.analyze(
            self.make_configuration(vulnerable=False),
            "openssh",
            "9.6",
            vendor="openbsd",
        )
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["potential_vulnerable_matches"], [])

    def test_and_condition_failure_does_not_create_vulnerability_candidate(self):
        configuration = [{
            "nodes": [{
                "operator": "AND",
                "cpeMatch": [
                    {
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "8.6",
                        "versionEndIncluding": "9.8",
                    },
                    {
                        "vulnerable": False,
                        "criteria": "cpe:2.3:o:example:other_os:*:*:*:*:*:*:*:*",
                    },
                ],
            }]
        }]

        result = self.analyze(
            configuration,
            "openssh",
            "9.6",
            vendor="openbsd",
        )

        self.assertEqual(result["status"], "NO_MATCH")
        self.assertEqual(result["potential_vulnerable_matches"], [])

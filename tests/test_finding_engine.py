import unittest

from cyberwolf.core.finding_engine import (
    add_finding,
    get_result,
    analyze_findings,
    calculate_findings_risk,
    build_analysis,
)


class TestFindingEngine(unittest.TestCase):

    def test_empty_analysis(self):
        result = build_analysis({})

        self.assertEqual(result["findings"], [])
        self.assertEqual(
            result["risk_assessment"]["score"], 0
        )
        self.assertEqual(
            result["risk_assessment"]["level"], "INFO"
        )

    def test_https_disabled(self):
        modules = {
            "web_scanner": {
                "result": {"https": False}
            }
        }

        findings = analyze_findings(modules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(
            findings[0]["title"], "HTTPS is not enabled"
        )

    def test_missing_security_headers(self):
        modules = {
            "web_scanner": {
                "result": {
                    "missing_headers": [
                        "strict-transport-security",
                        "x-content-type-options"
                    ]
                }
            }
        }

        findings = analyze_findings(modules)

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["severity"], "MEDIUM")
        self.assertEqual(findings[1]["severity"], "LOW")

    def test_invalid_tls_certificate(self):
        modules = {
            "ssl_tls_intelligence": {
                "result": {
                    "certificate": {
                        "currently_valid": False
                    }
                }
            }
        }

        findings = analyze_findings(modules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")

    def test_deprecated_tls_version(self):
        modules = {
            "ssl_tls_intelligence": {
                "result": {
                    "connection": {
                        "tls_version": "TLSv1.1"
                    }
                }
            }
        }

        findings = analyze_findings(modules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")

    def test_missing_email_records_are_informational(self):
        modules = {
            "email_security_intelligence": {
                "result": {
                    "spf": {"found": False},
                    "dmarc": {"found": False},
                    "mx": {"found": False}
                }
            }
        }

        findings = analyze_findings(modules)
        risk = calculate_findings_risk(findings)

        self.assertEqual(len(findings), 3)
        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "INFO")

    def test_dmarc_monitoring_policy(self):
        modules = {
            "email_security_intelligence": {
                "result": {
                    "dmarc": {
                        "found": True,
                        "policy": "none"
                    }
                }
            }
        }

        findings = analyze_findings(modules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "LOW")

    def test_failed_module_is_reported(self):
        modules = {
            "dns_intelligence": {
                "status": "FAILED"
            }
        }

        findings = analyze_findings(modules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "INFO")

    def test_risk_score_is_capped_at_100(self):
        findings = [
            {"severity": "CRITICAL"},
            {"severity": "CRITICAL"},
            {"severity": "CRITICAL"}
        ]

        risk = calculate_findings_risk(findings)

        self.assertEqual(risk["score"], 100)
        self.assertEqual(risk["level"], "CRITICAL")

    def test_finding_ids_are_sequential(self):
        findings = []

        add_finding(
            findings,
            "First finding",
            "LOW",
            "Test",
            "Evidence",
            "Recommendation"
        )

        add_finding(
            findings,
            "Second finding",
            "HIGH",
            "Test",
            "Evidence",
            "Recommendation"
        )

        self.assertEqual(findings[0]["id"], "CW-001")
        self.assertEqual(findings[1]["id"], "CW-002")
        self.assertEqual(findings[0]["confidence"], "MEDIUM")

    def test_get_result_handles_invalid_input(self):
        self.assertEqual(get_result(None), {})
        self.assertEqual(get_result("invalid"), {})
        self.assertEqual(get_result({"result": "invalid"}), {})


if __name__ == "__main__":
    unittest.main()

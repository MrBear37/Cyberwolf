import unittest
from unittest.mock import patch
from pathlib import Path

from cyberwolf.core.html_report import (
    generate_html_report,
    build_finding_cards,
    safe,
)


class TestHTMLReport(unittest.TestCase):

    def setUp(self):
        self.report = {
            "tool": "Cyberwolf",
            "version": "1.3.0",
            "report_type": "Unified Security Analysis",
            "created_at": "2026-11-29T12:00:00+00:00",
            "target": {
                "domain": "example.com",
                "resolved_ipv4": "93.184.216.34",
            },
            "execution_summary": {
                "total_modules": 5,
                "completed_modules": 5,
            },
            "modules": {},
            "analysis": {
                "findings": [],
                "risk_assessment": {
                    "score": 65,
                    "level": "HIGH",
                    "finding_count": 3,
                    "severity_counts": {
                        "INFO": 0,
                        "LOW": 1,
                        "MEDIUM": 1,
                        "HIGH": 1,
                        "CRITICAL": 0,
                    },
                    "method": "Shared heuristic risk engine.",
                },
            },
        }

    def test_risk_score_displayed(self):
        html = generate_html_report(self.report)
        self.assertIn("65/100", html.read_text(encoding="utf-8"))

    def test_risk_level_displayed(self):
        html = generate_html_report(self.report)
        self.assertIn(">HIGH</strong>", html.read_text(encoding="utf-8"))

    def test_finding_count_displayed(self):
        html = generate_html_report(self.report)
        self.assertIn(">3</strong>", html.read_text(encoding="utf-8"))

    def test_risk_method_displayed(self):
        html = generate_html_report(self.report)
        self.assertIn(
            "Shared heuristic risk engine.",
            html.read_text(encoding="utf-8"),
        )

    def test_severity_distribution_displayed(self):
        html = generate_html_report(self.report)
        content = html.read_text(encoding="utf-8")
        self.assertIn("CRITICAL", content)
        self.assertIn("MEDIUM", content)
        self.assertIn("HIGH", content)

    def test_score_is_capped_at_100(self):
        self.report["analysis"]["risk_assessment"]["score"] = 150
        html = generate_html_report(self.report)
        self.assertIn("100/100", html.read_text(encoding="utf-8"))

    def test_invalid_score_uses_zero(self):
        self.report["analysis"]["risk_assessment"]["score"] = "invalid"
        html = generate_html_report(self.report)
        self.assertIn("0/100", html.read_text(encoding="utf-8"))

    def test_html_escaping(self):
        self.assertEqual(
            safe("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;",
        )

    def test_finding_content_is_escaped(self):
        findings = [{
            "id": "CW-TEST",
            "title": "<script>alert(1)</script>",
            "severity": "HIGH",
            "category": "Test",
            "evidence": "<img src=x onerror=alert(1)>",
            "recommendation": "Fix the issue",
            "confidence": "HIGH",
            "evidence_items": [],
        }]

        cards = build_finding_cards(findings)

        self.assertNotIn("<script>", cards)
        self.assertNotIn("<img", cards)
        self.assertIn("&lt;script&gt;", cards)
        self.assertIn("&lt;img", cards)


    def test_cve_intelligence_displayed(self):
        self.report["cve_intelligence"] = {
            "status": "COMPLETED",
            "potential_match_count": 1,
            "validation_status": "UNVERIFIED",
            "results": [{
                "product": "OpenSSH",
                "version": "9.0",
                "potential_matches": [{
                    "cve_id": "CVE-2025-12345",
                    "description": "Test vulnerability",
                    "cvss": {
                        "version": "3.1",
                        "baseScore": 8.1,
                        "severity": "HIGH",
                    },
                    "validation_status": "UNVERIFIED",
                    "version_verified": False,
                    "evidence": [{
                        "criteria": "cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*",
                    }],
                }],
            }],
        }

        html = generate_html_report(self.report)
        content = html.read_text(encoding="utf-8")

        self.assertIn("CVE Intelligence", content)
        self.assertIn("CVE-2025-12345", content)
        self.assertIn("OpenSSH", content)
        self.assertIn("UNVERIFIED", content)
        self.assertIn("Test vulnerability", content)

    def test_cve_description_is_html_escaped(self):
        self.report["cve_intelligence"] = {
            "status": "COMPLETED",
            "potential_match_count": 1,
            "validation_status": "UNVERIFIED",
            "results": [{
                "product": "OpenSSH",
                "version": "9.0",
                "potential_matches": [{
                    "cve_id": "CVE-2025-12345",
                    "description": "<script>alert(1)</script>",
                    "validation_status": "UNVERIFIED",
                    "version_verified": False,
                    "evidence": [],
                }],
            }],
        }

        html = generate_html_report(self.report)
        content = html.read_text(encoding="utf-8")

        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)


if __name__ == "__main__":
    unittest.main()

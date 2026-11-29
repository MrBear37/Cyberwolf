import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberwolf.core.report_engine import (
    calculate_report_findings_confidence,
    save_report,
)


class TestReportConfidence(unittest.TestCase):

    def test_calculate_report_confidence(self):
        result = calculate_report_findings_confidence([
            {
                "id": "CW-001",
                "evidence_items": [
                    {
                        "validation_status": "CONFIRMED",
                        "reliability": "HIGH",
                    }
                ],
            }
        ])

        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(result["confidence_counts"]["HIGH"], 1)

    def test_report_without_findings(self):
        result = calculate_report_findings_confidence([])

        self.assertEqual(result["finding_count"], 0)

    def test_save_report_contains_evidence_confidence(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "cyberwolf.core.report_engine.REPORT_DIR",
                Path(directory),
            ):
                scan_result = {
                    "findings": [
                        {
                            "id": "CW-002",
                            "evidence_items": [
                                {
                                    "validation_status": "POTENTIAL",
                                    "reliability": "MEDIUM",
                                }
                            ],
                        }
                    ]
                }

                filename, risk = save_report(scan_result)

                with open(filename, encoding="utf-8") as file:
                    report = json.load(file)

                self.assertIn("evidence_confidence", report)
                self.assertEqual(
                    report["evidence_confidence"]["confidence_counts"]["MEDIUM"],
                    1,
                )
                self.assertIn("score", risk)

    def test_save_report_preserves_existing_risk_calculation(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "cyberwolf.core.report_engine.REPORT_DIR",
                Path(directory),
            ):
                scan_result = {
                    "https": False,
                    "findings": [],
                }

                _, risk = save_report(scan_result)

                self.assertEqual(risk["score"], 25)


    def test_save_report_includes_cve_intelligence(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "cyberwolf.core.report_engine.REPORT_DIR",
                Path(directory),
            ):
                cve_data = {
                    "status": "COMPLETED",
                    "analyzed_services": 1,
                    "validation_status": "UNVERIFIED",
                    "results": [{
                        "product": "OpenSSH",
                        "version": "9.0",
                        "potential_matches": [{
                            "cve_id": "CVE-2025-12345",
                            "validation_status": "UNVERIFIED",
                            "version_verified": False,
                            "evidence": [{"product": "openssh"}],
                        }],
                    }],
                }
                scan_result = {
                    "findings": [],
                    "network": {
                        "cve_intelligence": {
                            "status": "COMPLETED",
                            "result": cve_data,
                        }
                    },
                }

                filename, _ = save_report(scan_result)

                with open(filename, encoding="utf-8") as file:
                    report = json.load(file)

                self.assertEqual(
                    report["cve_intelligence"]["potential_match_count"], 1
                )
                self.assertEqual(
                    report["cve_intelligence"]["results"], cve_data["results"]
                )
                self.assertEqual(
                    report["cve_intelligence"]["validation_status"],
                    "UNVERIFIED",
                )



if __name__ == "__main__":
    unittest.main()

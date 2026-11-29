import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberwolf.core import unified_analysis
from cyberwolf.core.target_validator import TargetValidationError


class TestUnifiedAnalysis(unittest.TestCase):

    def setUp(self):
        self.risk = {
            "score": 55,
            "level": "HIGH",
            "finding_count": 3,
            "severity_counts": {
                "INFO": 0,
                "LOW": 0,
                "MEDIUM": 2,
                "HIGH": 1,
                "CRITICAL": 0,
            },
            "method": "Shared heuristic risk engine.",
        }

        self.analysis = {
            "findings": [],
            "risk_assessment": self.risk,
        }

        self.module_result = {
            "ports_attempted": 0,
            "open_port_count": 0,
            "open_ports": [],
        }

    def test_unified_report_uses_shared_risk_assessment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(
                unified_analysis, "REPORT_DIR", Path(temp_dir)
            ):
                with patch.object(
                    unified_analysis,
                    "validate_target",
                    return_value={
                        "domain": "example.com",
                        "addresses": ["8.8.8.8"],
                    },
                ):
                    with patch.object(
                        unified_analysis,
                        "run_module",
                        return_value={
                            "status": "COMPLETED",
                            "result": self.module_result,
                        },
                    ):
                        with patch.object(
                            unified_analysis,
                            "build_analysis",
                            return_value=self.analysis,
                        ):
                            report = unified_analysis.run_unified_analysis(
                                "example.com"
                            )

            self.assertEqual(
                report["analysis"]["risk_assessment"],
                self.risk,
            )

            files = list(Path(temp_dir).glob("unified_*.json"))
            self.assertEqual(len(files), 1)

            with files[0].open(encoding="utf-8") as file:
                saved_report = json.load(file)

            self.assertEqual(
                saved_report["analysis"]["risk_assessment"],
                self.risk,
            )

    def test_unified_analysis_does_not_create_legacy_web_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(
                unified_analysis, "REPORT_DIR", Path(temp_dir)
            ):
                with patch.object(
                    unified_analysis,
                    "validate_target",
                    return_value={
                        "domain": "example.com",
                        "addresses": ["8.8.8.8"],
                    },
                ):
                    with patch.object(
                        unified_analysis,
                        "run_module",
                        return_value={
                            "status": "COMPLETED",
                            "result": self.module_result,
                        },
                    ):
                        with patch.object(
                            unified_analysis,
                            "build_analysis",
                            return_value=self.analysis,
                        ):
                            unified_analysis.run_unified_analysis(
                                "example.com"
                            )

            files = list(Path(temp_dir).glob("*.json"))

            self.assertEqual(len(files), 1)
            self.assertTrue(files[0].name.startswith("unified_"))

    def test_invalid_target_stops_analysis(self):
        with patch.object(
            unified_analysis,
            "validate_target",
            side_effect=TargetValidationError("Invalid target"),
        ):
            with patch.object(
                unified_analysis, "run_module"
            ) as mocked_run:
                result = unified_analysis.run_unified_analysis("invalid")

        self.assertIsNone(result)
        mocked_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

import unittest

from cyberwolf.core.finding_engine import analyze_findings, build_analysis


class TestNetworkFindings(unittest.TestCase):

    def setUp(self):
        self.modules = {
            "target": "example.com",
            "network_scanner": {
                "status": "COMPLETED",
                "result": {
                    "status": "COMPLETED",
                    "open_ports": [
                        {
                            "address": "8.8.8.8",
                            "port": 443,
                            "protocol": "TCP",
                            "service": "https",
                            "state": "OPEN",
                        }
                    ],
                },
            },
        }

    def test_open_port_creates_informational_finding(self):
        findings = analyze_findings(self.modules)

        network_findings = [
            item for item in findings
            if item["category"] == "Network Exposure"
        ]

        self.assertEqual(len(network_findings), 1)
        self.assertEqual(network_findings[0]["severity"], "INFO")
        self.assertIn("443", network_findings[0]["title"])

    def test_open_port_evidence_is_confirmed(self):
        findings = analyze_findings(self.modules)
        finding = next(
            item for item in findings
            if item["category"] == "Network Exposure"
        )

        evidence = finding["evidence_items"][0]
        self.assertEqual(evidence["validation_status"], "CONFIRMED")
        self.assertEqual(evidence["reliability"], "HIGH")

    def test_closed_port_does_not_create_finding(self):
        self.modules["network_scanner"]["result"]["open_ports"][0]["state"] = "CLOSED"

        findings = analyze_findings(self.modules)

        self.assertFalse(
            any(item["category"] == "Network Exposure" for item in findings)
        )

    def test_open_port_does_not_increase_vulnerability_risk(self):
        analysis = build_analysis(self.modules)

        self.assertEqual(analysis["risk_assessment"]["score"], 0)

    def test_invalid_port_record_is_ignored(self):
        self.modules["network_scanner"]["result"]["open_ports"] = [
            {"port": 70000, "protocol": "TCP", "state": "OPEN"}
        ]

        findings = analyze_findings(self.modules)

        self.assertFalse(
            any(item["category"] == "Network Exposure" for item in findings)
        )


if __name__ == "__main__":
    unittest.main()

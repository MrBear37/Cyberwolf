import unittest
from unittest.mock import patch

from cyberwolf.modules.service_detector import (
    detect_http_service,
    identify_open_port_services,
)


VALID_TARGET = {
    "domain": "example.com",
    "addresses": ["93.184.216.34", "8.8.8.8"],
}


class TestHTTPServiceDetection(unittest.TestCase):

    @patch("cyberwolf.core.secure_connection.secure_request")
    def test_detects_http_server_header(self, mock_request):
        mock_request.return_value = {
            "status_code": 200,
            "headers": {"Server": "nginx"},
            "connected_ip": "93.184.216.34",
            "redirected": False,
        }

        result = detect_http_service(
            "example.com", VALID_TARGET, 443
        )

        self.assertEqual(result["status"], "DETECTED")
        self.assertEqual(result["scheme"], "https")
        self.assertEqual(result["server"], "nginx")
        self.assertEqual(result["method"], "HEAD")
        self.assertTrue(result["data_sent"])

    @patch("cyberwolf.core.secure_connection.secure_request")
    def test_connection_failure_is_unavailable(self, mock_request):
        from cyberwolf.core.secure_connection import SecureConnectionError

        mock_request.side_effect = SecureConnectionError("Connection failed")

        result = detect_http_service(
            "example.com", VALID_TARGET, 443
        )

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertNotIn("scheme", result)

    def test_rejects_target_domain_mismatch(self):
        with self.assertRaises(ValueError):
            detect_http_service(
                "other.example", VALID_TARGET, 443
            )

    @patch("cyberwolf.core.secure_connection.secure_request")
    def test_rejects_unvalidated_service_ip(self, mock_request):
        with self.assertRaises(ValueError):
            detect_http_service(
                "example.com",
                VALID_TARGET,
                443,
                address="1.1.1.1",
            )

        mock_request.assert_not_called()

    @patch("cyberwolf.core.secure_connection.secure_request")
    def test_pins_request_to_scanned_ip(self, mock_request):
        mock_request.return_value = {
            "status_code": 200,
            "headers": {"Server": "nginx"},
            "connected_ip": "8.8.8.8",
            "redirected": False,
        }

        detect_http_service(
            "example.com",
            VALID_TARGET,
            443,
            address="8.8.8.8",
        )

        call_kwargs = mock_request.call_args.kwargs
        self.assertEqual(
            call_kwargs["validated_target"]["addresses"],
            ["8.8.8.8"],
        )

    def test_rejects_unsupported_port(self):
        with self.assertRaises(ValueError):
            detect_http_service(
                "example.com", VALID_TARGET, 22
            )

    @patch("cyberwolf.modules.service_detector.detect_http_service")
    def test_http_failure_is_not_reported_as_detected_service(
        self, mock_detect
    ):
        mock_detect.return_value = {
            "status": "UNAVAILABLE",
            "port": 443,
            "error": "Connection failed",
        }

        ports = [{
            "address": "93.184.216.34",
            "port": 443,
            "protocol": "TCP",
            "state": "OPEN",
        }]

        result = identify_open_port_services(
            ports,
            domain="example.com",
            validated_target=VALID_TARGET,
        )

        self.assertEqual(ports[0]["banner_status"], "UNAVAILABLE")
        self.assertEqual(ports[0]["detected_service"], "UNKNOWN")
        self.assertFalse(ports[0]["service_data_sent"])
        self.assertFalse(result["data_sent"])


if __name__ == "__main__":
    unittest.main()

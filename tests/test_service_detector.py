import unittest
from unittest.mock import MagicMock, patch

from cyberwolf.modules.service_detector import detect_service_banner


class TestServiceDetector(unittest.TestCase):

    @patch("cyberwolf.modules.service_detector.socket.create_connection")
    def test_banner_detected(self, mock_connect):
        connection = MagicMock()
        connection.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"
        mock_connect.return_value = connection

        result = detect_service_banner("8.8.8.8", 22)

        self.assertEqual(result["status"], "DETECTED")
        self.assertIn("OpenSSH", result["banner"])
        connection.close.assert_called_once()

    @patch("cyberwolf.modules.service_detector.socket.create_connection")
    def test_empty_banner(self, mock_connect):
        connection = MagicMock()
        connection.recv.return_value = b""
        mock_connect.return_value = connection

        result = detect_service_banner("8.8.8.8", 22)

        self.assertEqual(result["status"], "NO_BANNER")

    @patch("cyberwolf.modules.service_detector.socket.create_connection")
    def test_connection_failure(self, mock_connect):
        mock_connect.side_effect = TimeoutError()

        result = detect_service_banner("8.8.8.8", 22)

        self.assertEqual(result["status"], "UNAVAILABLE")

    def test_private_address_rejected(self):
        with self.assertRaises(ValueError):
            detect_service_banner("192.168.1.1", 22)

    def test_invalid_port_rejected(self):
        with self.assertRaises(ValueError):
            detect_service_banner("8.8.8.8", 70000)

    def test_invalid_address_rejected(self):
        with self.assertRaises(ValueError):
            detect_service_banner("invalid-ip", 22)


    @patch("cyberwolf.modules.service_detector.detect_service_banner")
    def test_banner_version_metadata(self, mock_detect):
        from cyberwolf.modules.service_detector import identify_open_port_services

        mock_detect.return_value = {
            "status": "DETECTED",
            "address": "8.8.8.8",
            "port": 22,
            "banner": "SSH-2.0-OpenSSH_9.6",
            "data_sent": False,
        }

        ports = [{
            "protocol": "TCP",
            "state": "OPEN",
            "port": 22,
            "address": "8.8.8.8",
        }]

        identify_open_port_services(ports)

        self.assertEqual(ports[0]["detected_product"], "OpenSSH")
        self.assertEqual(ports[0]["detected_version"], "9.6")
        self.assertEqual(ports[0]["version_source"], "SERVICE_BANNER")
        self.assertEqual(ports[0]["version_confidence"], "MEDIUM")
        self.assertFalse(ports[0]["version_verified"])

    @patch("cyberwolf.modules.service_detector.detect_http_service")
    def test_http_version_metadata_remains_unverified(self, mock_detect):
        from cyberwolf.modules.service_detector import identify_open_port_services

        mock_detect.return_value = {
            "status": "DETECTED",
            "scheme": "https",
            "server": "nginx",
            "identification": "HTTP_HEAD",
            "http_status": 200,
            "via": "UNKNOWN",
            "data_sent": True,
            "method": "HEAD",
        }

        ports = [{
            "protocol": "TCP",
            "state": "OPEN",
            "port": 443,
            "address": "8.8.8.8",
        }]

        validated_target = {
            "domain": "example.com",
            "addresses": ["8.8.8.8"],
        }

        identify_open_port_services(
            ports,
            domain="example.com",
            validated_target=validated_target,
        )

        self.assertEqual(ports[0]["detected_product"], "nginx")
        self.assertEqual(ports[0]["detected_version"], "UNKNOWN")
        self.assertEqual(ports[0]["version_source"], "NONE")
        self.assertEqual(ports[0]["version_confidence"], "NONE")
        self.assertFalse(ports[0]["version_verified"])


if __name__ == "__main__":
    unittest.main()

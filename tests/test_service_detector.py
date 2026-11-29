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


if __name__ == "__main__":
    unittest.main()

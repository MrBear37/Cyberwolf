import unittest
from unittest.mock import patch, MagicMock

from cyberwolf.modules.network_scanner import (
    scan_ports,
    _validate_ports,
)


VALIDATED_TARGET = {
    "domain": "example.com",
    "addresses": ["8.8.8.8"],
}


class TestPortValidation(unittest.TestCase):

    def test_default_ports(self):
        from cyberwolf.modules.network_scanner import COMMON_PORTS
        self.assertEqual(_validate_ports(None), list(COMMON_PORTS))

    def test_duplicate_ports_removed(self):
        self.assertEqual(_validate_ports([80, 443, 80]), [80, 443])

    def test_invalid_port_rejected(self):
        with self.assertRaises(ValueError):
            _validate_ports([70000])

    def test_boolean_port_rejected(self):
        with self.assertRaises(ValueError):
            _validate_ports([True])

    def test_empty_ports_rejected(self):
        with self.assertRaises(ValueError):
            _validate_ports([])

    def test_too_many_ports_rejected(self):
        with self.assertRaises(ValueError):
            _validate_ports(list(range(1, 102)))


class TestNetworkScanner(unittest.TestCase):

    @patch("cyberwolf.modules.network_scanner.socket.create_connection")
    def test_open_port_detected(self, mock_connect):
        mock_connection = MagicMock()
        mock_connect.return_value = mock_connection

        result = scan_ports(
            "example.com",
            ports=[80],
            validated_target=VALIDATED_TARGET,
        )

        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["open_port_count"], 1)
        self.assertEqual(result["open_ports"][0]["port"], 80)
        self.assertEqual(result["open_ports"][0]["state"], "OPEN")
        mock_connection.close.assert_called_once()

    @patch("cyberwolf.modules.network_scanner.socket.create_connection")
    def test_closed_port_not_reported_as_open(self, mock_connect):
        mock_connect.side_effect = ConnectionRefusedError()

        result = scan_ports(
            "example.com",
            ports=[443],
            validated_target=VALIDATED_TARGET,
        )

        self.assertEqual(result["open_port_count"], 0)
        self.assertEqual(result["closed_or_filtered_count"], 1)

    @patch("cyberwolf.modules.network_scanner.socket.create_connection")
    def test_timeout_not_reported_as_open(self, mock_connect):
        mock_connect.side_effect = TimeoutError()

        result = scan_ports(
            "example.com",
            ports=[22],
            validated_target=VALIDATED_TARGET,
        )

        self.assertEqual(result["open_port_count"], 0)

    @patch("cyberwolf.modules.network_scanner.validate_target")
    @patch("cyberwolf.modules.network_scanner.socket.create_connection")
    def test_target_validation_called(self, mock_connect, mock_validate):
        mock_validate.return_value = VALIDATED_TARGET
        mock_connect.side_effect = ConnectionRefusedError()

        scan_ports("example.com", ports=[80])

        mock_validate.assert_called_once_with("example.com")

    def test_private_ip_rejected(self):
        target = {
            "domain": "example.com",
            "addresses": ["192.168.1.1"],
        }

        with self.assertRaises(ValueError):
            scan_ports(
                "example.com",
                ports=[80],
                validated_target=target,
            )

    def test_invalid_timeout_rejected(self):
        with self.assertRaises(ValueError):
            scan_ports(
                "example.com",
                ports=[80],
                timeout=10,
                validated_target=VALIDATED_TARGET,
            )

    def test_result_marks_no_application_data(self):
        with patch(
            "cyberwolf.modules.network_scanner.socket.create_connection",
            side_effect=ConnectionRefusedError(),
        ):
            result = scan_ports(
                "example.com",
                ports=[80],
                validated_target=VALIDATED_TARGET,
            )

        self.assertFalse(result["data_sent"])
        self.assertEqual(result["scan_type"], "TCP_CONNECT")


if __name__ == "__main__":
    unittest.main()

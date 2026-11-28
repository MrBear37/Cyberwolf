import socket
import unittest
from unittest.mock import patch

from cyberwolf.core.target_validator import (
    validate_target,
    TargetValidationError
)


class TestTargetValidator(unittest.TestCase):

    def test_reject_localhost(self):
        with self.assertRaises(TargetValidationError):
            validate_target("localhost")

    def test_reject_direct_ip(self):
        with self.assertRaises(TargetValidationError):
            validate_target("127.0.0.1")

    def test_reject_url(self):
        with self.assertRaises(TargetValidationError):
            validate_target("https://example.com")

    def test_reject_port(self):
        with self.assertRaises(TargetValidationError):
            validate_target("example.com:8080")

    def test_reject_path(self):
        with self.assertRaises(TargetValidationError):
            validate_target("example.com/path")

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_accept_public_domain(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("93.184.216.34", 0)
            )
        ]

        result = validate_target("EXAMPLE.COM")

        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(
            result["addresses"],
            ["93.184.216.34"]
        )

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_reject_private_ip_resolution(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 0)
            )
        ]

        with self.assertRaises(TargetValidationError):
            validate_target("example.com")


if __name__ == "__main__":
    unittest.main()

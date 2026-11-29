import socket
import unittest
from unittest.mock import patch

from cyberwolf.core.target_validator import (
    validate_target,
    TargetValidationError
)


class TestTargetValidator(unittest.TestCase):

    def public_dns_record(self, address):
        parsed = socket.inet_pton(
            socket.AF_INET6 if ":" in address else socket.AF_INET,
            address
        )

        family = (
            socket.AF_INET6 if ":" in address else socket.AF_INET
        )

        if family == socket.AF_INET6:
            sockaddr = (address, 0, 0, 0)
        else:
            sockaddr = (address, 0)

        return (family, socket.SOCK_STREAM, 6, "", sockaddr)

    def test_reject_localhost(self):
        with self.assertRaises(TargetValidationError):
            validate_target("localhost")

    def test_reject_localhost_subdomain(self):
        with self.assertRaises(TargetValidationError):
            validate_target("test.localhost")

    def test_reject_direct_ipv4(self):
        with self.assertRaises(TargetValidationError):
            validate_target("127.0.0.1")

    def test_reject_direct_ipv6(self):
        with self.assertRaises(TargetValidationError):
            validate_target("2001:4860:4860::8888")

    def test_reject_url(self):
        with self.assertRaises(TargetValidationError):
            validate_target("https://example.com")

    def test_reject_port(self):
        with self.assertRaises(TargetValidationError):
            validate_target("example.com:8080")

    def test_reject_path(self):
        with self.assertRaises(TargetValidationError):
            validate_target("example.com/path")

    def test_reject_empty_target(self):
        with self.assertRaises(TargetValidationError):
            validate_target(" ")

    def test_reject_non_string_target(self):
        with self.assertRaises(TargetValidationError):
            validate_target(None)

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_accept_public_domain(self, mock_dns):
        mock_dns.return_value = [
            self.public_dns_record("93.184.216.34")
        ]

        result = validate_target("EXAMPLE.COM")

        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(
            result["addresses"],
            ["93.184.216.34"]
        )

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_accept_public_ipv6(self, mock_dns):
        mock_dns.return_value = [
            self.public_dns_record("2606:4700:4700::1111")
        ]

        result = validate_target("example.com")

        self.assertEqual(
            result["addresses"],
            ["2606:4700:4700::1111"]
        )

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_reject_private_ip_resolution(self, mock_dns):
        mock_dns.return_value = [
            self.public_dns_record("192.168.1.10")
        ]

        with self.assertRaises(TargetValidationError):
            validate_target("example.com")

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_reject_mixed_public_and_private_addresses(self, mock_dns):
        mock_dns.return_value = [
            self.public_dns_record("93.184.216.34"),
            self.public_dns_record("10.0.0.5")
        ]

        with self.assertRaises(TargetValidationError):
            validate_target("example.com")

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_reject_dns_failure(self, mock_dns):
        mock_dns.side_effect = socket.gaierror("DNS failure")

        with self.assertRaises(TargetValidationError):
            validate_target("example.com")

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_reject_empty_dns_response(self, mock_dns):
        mock_dns.return_value = []

        with self.assertRaises(TargetValidationError):
            validate_target("example.com")

    @patch("cyberwolf.core.target_validator.socket.getaddrinfo")
    def test_remove_duplicate_addresses(self, mock_dns):
        mock_dns.return_value = [
            self.public_dns_record("93.184.216.34"),
            self.public_dns_record("93.184.216.34")
        ]

        result = validate_target("example.com")

        self.assertEqual(
            result["addresses"],
            ["93.184.216.34"]
        )


if __name__ == "__main__":
    unittest.main()

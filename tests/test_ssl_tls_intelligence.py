import json
import os
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from cyberwolf.modules.ssl_tls_intelligence import scan_tls


class TestSSLTLSIntelligence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_dir = os.getcwd()
        os.chdir(self.temp_dir.name)

    def tearDown(self):
        os.chdir(self.old_dir)
        self.temp_dir.cleanup()

    def prepare_connection(self, certificate):
        context = MagicMock()
        raw_connection = MagicMock()
        tls_connection = MagicMock()

        raw_connection.__enter__.return_value = raw_connection
        raw_connection.__exit__.return_value = False

        tls_context = MagicMock()
        tls_context.__enter__.return_value = tls_connection
        tls_context.__exit__.return_value = False

        context.wrap_socket.return_value = tls_context

        tls_connection.getpeercert.return_value = certificate
        tls_connection.version.return_value = "TLSv1.3"
        tls_connection.cipher.return_value = (
            "TLS_AES_128_GCM_SHA256",
            "TLSv1.3",
            128
        )

        return context, raw_connection, tls_connection

    @patch("cyberwolf.modules.ssl_tls_intelligence.socket.create_connection")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.create_default_context")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.cert_time_to_seconds")
    def test_successful_tls_scan(
        self, mock_time, mock_context, mock_socket
    ):
        certificate = {
            "notBefore": "START",
            "notAfter": "END",
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Test CA"),),),
            "subjectAltName": (
                ("DNS", "example.com"),
                ("DNS", "www.example.com")
            )
        }

        context, raw_connection, tls_connection = (
            self.prepare_connection(certificate)
        )

        mock_context.return_value = context
        mock_socket.return_value = raw_connection
        mock_time.side_effect = [
            time.time() - 3600,
            time.time() + 3600
        ]

        result = scan_tls("https://example.com/path")

        self.assertIsNotNone(result)
        self.assertEqual(result["target"], "example.com")
        self.assertEqual(result["status"], "SUCCESS")
        self.assertTrue(result["https"])
        self.assertTrue(result["certificate"]["currently_valid"])
        self.assertEqual(
            result["connection"]["tls_version"],
            "TLSv1.3"
        )
        self.assertIn(
            "www.example.com",
            result["certificate"]["dns_names"]
        )

        report_files = os.listdir("reports")
        self.assertEqual(len(report_files), 1)

        with open(
            os.path.join("reports", report_files[0]),
            encoding="utf-8"
        ) as file:
            saved = json.load(file)

        self.assertEqual(saved["status"], "SUCCESS")

    @patch("cyberwolf.modules.ssl_tls_intelligence.socket.create_connection")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.create_default_context")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.cert_time_to_seconds")
    def test_expired_certificate(
        self, mock_time, mock_context, mock_socket
    ):
        certificate = {
            "notBefore": "START",
            "notAfter": "END",
            "subject": (),
            "issuer": (),
            "subjectAltName": ()
        }

        context, raw_connection, tls_connection = (
            self.prepare_connection(certificate)
        )

        mock_context.return_value = context
        mock_socket.return_value = raw_connection
        mock_time.side_effect = [
            time.time() - 7200,
            time.time() - 3600
        ]

        result = scan_tls("example.com")

        self.assertEqual(result["status"], "SUCCESS")
        self.assertFalse(result["certificate"]["currently_valid"])

    @patch("cyberwolf.modules.ssl_tls_intelligence.socket.create_connection")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.create_default_context")
    def test_certificate_verification_failure(
        self, mock_context, mock_socket
    ):
        context = MagicMock()
        raw_connection = MagicMock()

        raw_connection.__enter__.return_value = raw_connection
        raw_connection.__exit__.return_value = False

        context.wrap_socket.side_effect = (
            __import__("ssl").SSLCertVerificationError(
                "Certificate verification failed"
            )
        )

        mock_context.return_value = context
        mock_socket.return_value = raw_connection

        result = scan_tls("example.com")

        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Certificate verification failed", result["error"])

    @patch("cyberwolf.modules.ssl_tls_intelligence.socket.create_connection")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.create_default_context")
    def test_connection_timeout(self, mock_context, mock_socket):
        mock_context.return_value = MagicMock()
        mock_socket.side_effect = TimeoutError()

        result = scan_tls("example.com")

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["error"], "Connection timed out.")

    @patch("cyberwolf.modules.ssl_tls_intelligence.socket.create_connection")
    def test_invalid_target_rejected(self, mock_socket):
        result = scan_tls("")

        self.assertIsNone(result)
        mock_socket.assert_not_called()

    @patch("cyberwolf.modules.ssl_tls_intelligence.socket.create_connection")
    @patch("cyberwolf.modules.ssl_tls_intelligence.ssl.create_default_context")
    def test_certificate_information_unavailable(
        self, mock_context, mock_socket
    ):
        context, raw_connection, tls_connection = (
            self.prepare_connection({})
        )

        mock_context.return_value = context
        mock_socket.return_value = raw_connection

        result = scan_tls("example.com")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()

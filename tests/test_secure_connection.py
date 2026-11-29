
import unittest
from unittest.mock import patch

from cyberwolf.core.secure_connection import (
    secure_request,
    SecureConnectionError,
)


class TestSecureConnection(unittest.TestCase):

    VALID_TARGET = {
        "domain": "example.com",
        "addresses": ["93.184.216.34"],
    }

    def test_reject_invalid_target(self):
        with self.assertRaises(SecureConnectionError):
            secure_request("https://example.com", None)

    def test_reject_empty_addresses(self):
        target = {
            "domain": "example.com",
            "addresses": [],
        }
        with self.assertRaises(SecureConnectionError):
            secure_request("https://example.com", target)

    def test_reject_private_ip(self):
        target = {
            "domain": "example.com",
            "addresses": ["192.168.1.10"],
        }
        with self.assertRaises(SecureConnectionError):
            secure_request("https://example.com", target)

    def test_reject_domain_mismatch(self):
        with self.assertRaises(SecureConnectionError):
            secure_request("https://other.example", self.VALID_TARGET)

    def test_reject_unsupported_scheme(self):
        with self.assertRaises(SecureConnectionError):
            secure_request("ftp://example.com", self.VALID_TARGET)

    def test_reject_url_credentials(self):
        with self.assertRaises(SecureConnectionError):
            secure_request(
                "https://user:pass@example.com",
                self.VALID_TARGET,
            )

    @patch("cyberwolf.core.secure_connection._PinnedHTTPSConnection")
    def test_uses_validated_ip(self, mock_connection):
        connection = mock_connection.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.reason = "OK"
        response.getheaders.return_value = [
            ("Content-Type", "text/html")
        ]
        response.read.return_value = b"Hello"

        result = secure_request(
            "https://example.com",
            self.VALID_TARGET,
        )

        args = mock_connection.call_args.args
        self.assertEqual(args[0], "example.com")
        self.assertEqual(args[1], "93.184.216.34")
        self.assertEqual(result["connected_ip"], "93.184.216.34")
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["method"], "GET")
        connection.close.assert_called_once()

    @patch("cyberwolf.core.secure_connection._PinnedHTTPConnection")
    def test_does_not_follow_redirect_automatically(self, mock_connection):
        connection = mock_connection.return_value
        response = connection.getresponse.return_value
        response.status = 302
        response.reason = "Found"
        response.getheaders.return_value = [
            ("Location", "http://127.0.0.1/")
        ]
        response.read.return_value = b""

        result = secure_request(
            "http://example.com",
            self.VALID_TARGET,
        )

        self.assertTrue(result["redirected"])
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(
            result["headers"]["Location"],
            "http://127.0.0.1/",
        )

    def test_reject_invalid_url(self):
        with self.assertRaises(SecureConnectionError):
            secure_request("not-a-url", self.VALID_TARGET)

    @patch("cyberwolf.core.secure_connection._PinnedHTTPSConnection")
    def test_post_json_request(self, mock_connection):
        connection = mock_connection.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.reason = "OK"
        response.getheaders.return_value = []
        response.read.return_value = b"OK"

        result = secure_request(
            "https://example.com/api",
            self.VALID_TARGET,
            method="POST",
            json_data={"search": "cyberwolf"},
        )

        request_args = connection.request.call_args
        self.assertEqual(request_args.args[0], "POST")
        self.assertEqual(request_args.args[1], "/api")
        self.assertEqual(
            request_args.kwargs["body"],
            b'{"search": "cyberwolf"}',
        )
        self.assertEqual(
            request_args.kwargs["headers"]["Content-Type"],
            "application/json; charset=utf-8",
        )
        self.assertEqual(result["method"], "POST")

    @patch("cyberwolf.core.secure_connection._PinnedHTTPSConnection")
    def test_post_form_request(self, mock_connection):
        connection = mock_connection.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.reason = "OK"
        response.getheaders.return_value = []
        response.read.return_value = b"OK"

        secure_request(
            "https://example.com/login",
            self.VALID_TARGET,
            method="POST",
            data={"username": "tester"},
        )

        request_args = connection.request.call_args
        self.assertEqual(request_args.args[0], "POST")
        self.assertEqual(
            request_args.kwargs["body"],
            b"username=tester",
        )
        self.assertEqual(
            request_args.kwargs["headers"]["Content-Type"],
            "application/x-www-form-urlencoded",
        )

    @patch("cyberwolf.core.secure_connection._PinnedHTTPSConnection")
    def test_head_request_does_not_read_response_body(self, mock_connection):
        connection = mock_connection.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.reason = "OK"
        response.getheaders.return_value = [
            ("Server", "ExampleServer")
        ]

        result = secure_request(
            "https://example.com",
            self.VALID_TARGET,
            method="HEAD",
            max_body_size=0,
        )

        request_args = connection.request.call_args
        self.assertEqual(request_args.args[0], "HEAD")
        response.read.assert_not_called()
        self.assertEqual(result["body"], b"")
        self.assertEqual(result["method"], "HEAD")

    def test_reject_head_with_body(self):
        with self.assertRaises(SecureConnectionError):
            secure_request(
                "https://example.com",
                self.VALID_TARGET,
                method="HEAD",
                data={"test": "value"},
            )

    def test_reject_get_with_body(self):
        with self.assertRaises(SecureConnectionError):
            secure_request(
                "https://example.com",
                self.VALID_TARGET,
                method="GET",
                data={"test": "value"},
            )

    def test_reject_unsupported_method(self):
        with self.assertRaises(SecureConnectionError):
            secure_request(
                "https://example.com",
                self.VALID_TARGET,
                method="DELETE",
            )

    def test_reject_oversized_request_body(self):
        with self.assertRaises(SecureConnectionError):
            secure_request(
                "https://example.com",
                self.VALID_TARGET,
                method="POST",
                data="A" * 70000,
            )

    def test_reject_both_data_and_json_data(self):
        with self.assertRaises(SecureConnectionError):
            secure_request(
                "https://example.com",
                self.VALID_TARGET,
                method="POST",
                data={"a": "b"},
                json_data={"c": "d"},
            )


if __name__ == "__main__":
    unittest.main()

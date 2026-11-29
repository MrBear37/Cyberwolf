import http.client
import ipaddress
import json
import socket
import ssl

from urllib.parse import urlsplit


MAX_REQUEST_BODY_SIZE = 64 * 1024

FORBIDDEN_HEADERS = {
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
}


class SecureConnectionError(Exception):
    """Raised when a secure HTTP connection cannot be established."""


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname, pinned_ip, port, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self):
        address = ipaddress.ip_address(self.pinned_ip)

        if not address.is_global:
            raise SecureConnectionError(
                "Connection to a non-public IP was blocked."
            )

        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        hostname,
        pinned_ip,
        port,
        timeout,
        context,
    ):
        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=context,
        )
        self.pinned_ip = pinned_ip

    def connect(self):
        address = ipaddress.ip_address(self.pinned_ip)

        if not address.is_global:
            raise SecureConnectionError(
                "Connection to a non-public IP was blocked."
            )

        raw_socket = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            raise


def _prepare_request_body(data, json_data):
    if data is not None and json_data is not None:
        raise SecureConnectionError(
            "Use either data or json_data, not both."
        )

    if json_data is not None:
        try:
            body = json.dumps(
                json_data,
                ensure_ascii=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise SecureConnectionError(
                "Invalid JSON request data."
            ) from error

        content_type = "application/json; charset=utf-8"

    elif isinstance(data, dict):
        from urllib.parse import urlencode

        body = urlencode(data).encode("utf-8")
        content_type = (
            "application/x-www-form-urlencoded"
        )

    elif isinstance(data, str):
        body = data.encode("utf-8")
        content_type = None

    elif isinstance(data, bytes):
        body = data
        content_type = None

    elif data is None:
        body = None
        content_type = None

    else:
        raise SecureConnectionError(
            "Request data must be a string, bytes, or dictionary."
        )

    if body is not None and len(body) > MAX_REQUEST_BODY_SIZE:
        raise SecureConnectionError(
            "Request body exceeds the size limit."
        )

    return body, content_type


def secure_request(
    url,
    validated_target,
    timeout=15,
    max_body_size=1024 * 1024,
    method="GET",
    data=None,
    json_data=None,
    headers=None,
):
    """
    Send a bounded GET or POST request to a validated hostname.

    The connection uses a previously validated public IP.
    TLS certificate and hostname verification remain enabled.
    Redirects are never followed automatically.
    """

    if not isinstance(validated_target, dict):
        raise SecureConnectionError(
            "Invalid validated target."
        )

    hostname = validated_target.get("domain")
    addresses = validated_target.get("addresses")

    if not isinstance(hostname, str) or not hostname:
        raise SecureConnectionError(
            "Invalid target hostname."
        )

    if not isinstance(addresses, list) or not addresses:
        raise SecureConnectionError(
            "No validated IP addresses available."
        )

    if not isinstance(url, str) or len(url) > 8192:
        raise SecureConnectionError("Invalid URL.")

    if (
        not isinstance(max_body_size, int)
        or isinstance(max_body_size, bool)
        or max_body_size < 0
    ):
        raise SecureConnectionError(
            "Invalid response body size limit."
        )

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise SecureConnectionError("Invalid timeout.")

    method = method.upper() if isinstance(method, str) else ""

    if method not in ("GET", "HEAD", "POST"):
        raise SecureConnectionError(
            "Only GET, HEAD and POST methods are supported."
        )

    if method in ("GET", "HEAD") and (
        data is not None or json_data is not None
    ):
        raise SecureConnectionError(
            f"{method} requests cannot contain a request body."
        )

    parsed = urlsplit(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise SecureConnectionError(
            "Only HTTP and HTTPS are supported."
        )

    if not parsed.hostname:
        raise SecureConnectionError(
            "Invalid URL hostname."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SecureConnectionError(
            "URL credentials are not allowed."
        )

    try:
        request_hostname = (
            parsed.hostname.encode("idna").decode("ascii").lower()
        )
        target_hostname = (
            hostname.encode("idna").decode("ascii").lower()
        )
        port = parsed.port

    except (UnicodeError, ValueError):
        raise SecureConnectionError(
            "Invalid hostname or port."
        )

    if request_hostname != target_hostname:
        raise SecureConnectionError(
            "URL hostname does not match the validated target."
        )

    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80

    if not 1 <= port <= 65535:
        raise SecureConnectionError("Invalid port.")

    pinned_ip = addresses[0]

    try:
        parsed_ip = ipaddress.ip_address(pinned_ip)
    except (ValueError, TypeError):
        raise SecureConnectionError(
            "Invalid validated IP address."
        )

    if not parsed_ip.is_global:
        raise SecureConnectionError(
            "Connection to a non-public IP was blocked."
        )

    body, content_type = _prepare_request_body(
        data,
        json_data,
    )

    request_headers = {
        "User-Agent": "Cyberwolf/1.4.0",
        "Accept": "*/*",
        "Connection": "close",
    }

    if headers is not None:
        if not isinstance(headers, dict):
            raise SecureConnectionError(
                "Request headers must be a dictionary."
            )

        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise SecureConnectionError(
                    "Header names and values must be strings."
                )

            if name.lower() in FORBIDDEN_HEADERS:
                raise SecureConnectionError(
                    "This request header cannot be overridden: "
                    + name
                )

            request_headers[name] = value

    if content_type:
        request_headers["Content-Type"] = content_type

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    connection = None

    try:
        if parsed.scheme.lower() == "https":
            context = ssl.create_default_context()

            connection = _PinnedHTTPSConnection(
                request_hostname,
                str(parsed_ip),
                port,
                timeout,
                context,
            )
        else:
            connection = _PinnedHTTPConnection(
                request_hostname,
                str(parsed_ip),
                port,
                timeout,
            )

        connection.request(
            method,
            path,
            body=body,
            headers=request_headers,
        )

        response = connection.getresponse()

        if method == "HEAD":
            response_body = b""
        else:
            response_body = response.read(max_body_size + 1)

        truncated = len(response_body) > max_body_size

        if truncated:
            response_body = response_body[:max_body_size]

        return {
            "url": url,
            "method": method,
            "status_code": response.status,
            "reason": response.reason,
            "headers": dict(response.getheaders()),
            "body": response_body,
            "body_truncated": truncated,
            "connected_ip": str(parsed_ip),
            "redirected": response.status in (
                301,
                302,
                303,
                307,
                308,
            ),
        }

    except SecureConnectionError:
        raise

    except (
        OSError,
        ssl.SSLError,
        http.client.HTTPException,
    ) as error:
        raise SecureConnectionError(
            "Secure connection failed: " + str(error)
        ) from error

    finally:
        if connection is not None:
            connection.close()

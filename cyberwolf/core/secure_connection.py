import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit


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
            self.timeout
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        hostname,
        pinned_ip,
        port,
        timeout,
        context
    ):
        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=context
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
            self.timeout
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host
            )
        except Exception:
            raw_socket.close()
            raise


def secure_request(
    url,
    validated_target,
    timeout=15,
    max_body_size=1024 * 1024
):
    """
    Send one GET request to a previously validated hostname.

    Redirects are not followed automatically.
    The connection uses an IP from validated_target["addresses"].
    TLS certificate and hostname verification remain enabled.
    """

    if not isinstance(validated_target, dict):
        raise SecureConnectionError("Invalid validated target.")

    hostname = validated_target.get("domain")
    addresses = validated_target.get("addresses")

    if not isinstance(hostname, str) or not hostname:
        raise SecureConnectionError("Invalid target hostname.")

    if not isinstance(addresses, list) or not addresses:
        raise SecureConnectionError("No validated IP addresses available.")

    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https"):
        raise SecureConnectionError("Only HTTP and HTTPS are supported.")

    if not parsed.hostname:
        raise SecureConnectionError("Invalid URL hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise SecureConnectionError("URL credentials are not allowed.")

    try:
        request_hostname = parsed.hostname.encode("idna").decode("ascii").lower()
        target_hostname = hostname.encode("idna").decode("ascii").lower()
        port = parsed.port
    except (UnicodeError, ValueError):
        raise SecureConnectionError("Invalid hostname or port.")

    if request_hostname != target_hostname:
        raise SecureConnectionError(
            "URL hostname does not match the validated target."
        )

    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    if not 1 <= port <= 65535:
        raise SecureConnectionError("Invalid port.")

    # This implementation deliberately uses one validated address.
    pinned_ip = addresses[0]

    try:
        parsed_ip = ipaddress.ip_address(pinned_ip)
    except (ValueError, TypeError):
        raise SecureConnectionError("Invalid validated IP address.")

    if not parsed_ip.is_global:
        raise SecureConnectionError(
            "Connection to a non-public IP was blocked."
        )

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    connection = None

    try:
        if parsed.scheme == "https":
            context = ssl.create_default_context()

            connection = _PinnedHTTPSConnection(
                request_hostname,
                str(parsed_ip),
                port,
                timeout,
                context
            )
        else:
            connection = _PinnedHTTPConnection(
                request_hostname,
                str(parsed_ip),
                port,
                timeout
            )

        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": "Cyberwolf/0.3.0",
                "Accept": "*/*",
                "Connection": "close"
            }
        )

        response = connection.getresponse()
        body = response.read(max_body_size + 1)

        truncated = len(body) > max_body_size

        if truncated:
            body = body[:max_body_size]

        return {
            "url": url,
            "status_code": response.status,
            "reason": response.reason,
            "headers": dict(response.getheaders()),
            "body": body,
            "body_truncated": truncated,
            "connected_ip": str(parsed_ip),
            "redirected": response.status in (301, 302, 303, 307, 308)
        }

    except SecureConnectionError:
        raise

    except (
        OSError,
        ssl.SSLError,
        http.client.HTTPException
    ) as error:
        raise SecureConnectionError(
            "Secure connection failed: " + str(error)
        ) from error

    finally:
        if connection is not None:
            connection.close()

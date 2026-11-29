from urllib.parse import urlsplit

from cyberwolf.core.target_validator import (
    validate_target,
    TargetValidationError,
)
from cyberwolf.core.secure_connection import (
    secure_request,
    SecureConnectionError,
)


SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def scan_website(url, validated_target=None):
    """
    Analyze HTTP security headers using a validated, IP-pinned connection.

    validated_target may be supplied by unified_analysis.
    If omitted, the target is validated here.
    """

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        if parsed.username or parsed.password:
            return None

        if validated_target is None:
            validated_target = validate_target(parsed.hostname)

        response = secure_request(
            url,
            validated_target,
        )

        raw_headers = response.get("headers", {})

        normalized_headers = {
            str(key).lower(): value
            for key, value in raw_headers.items()
        }

        missing = [
            header
            for header in SECURITY_HEADERS
            if not normalized_headers.get(header.lower())
        ]

        present = [
            header
            for header in SECURITY_HEADERS
            if normalized_headers.get(header.lower())
        ]

        result = {
            "url": url,
            "status_code": response["status_code"],
            "https": parsed.scheme.lower() == "https",
            "server": normalized_headers.get("server", "Unknown"),
            "content_type": normalized_headers.get(
                "content-type", "Unknown"
            ),
            "missing_headers": missing,
            "present_headers": present,
            "connected_ip": response.get("connected_ip"),
            "redirected": response.get("redirected", False),
            "redirect_location": normalized_headers.get("location"),
            "body_truncated": response.get("body_truncated", False),
        }

        return result

    except (
        TargetValidationError,
        SecureConnectionError,
        ValueError,
        OSError,
    ) as error:
        print(f"[Cyberwolf] Scan error: {error}")
        return None

    except Exception as error:
        print(f"[Cyberwolf] Unexpected error: {error}")
        return None

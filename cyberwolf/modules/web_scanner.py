
import urllib.request
import urllib.error
from urllib.parse import urlparse

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]


def scan_website(url):
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("Hatali URL!")
        return None

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Cyberwolf/0.2.0"}
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            headers = response.headers

            missing = [
                header for header in SECURITY_HEADERS
                if not headers.get(header)
            ]

            result = {
                "url": url,
                "status_code": response.status,
                "https": parsed.scheme == "https",
                "server": headers.get("Server", "Unknown"),
                "content_type": headers.get("Content-Type", "Unknown"),
                "missing_headers": missing,
                "present_headers": [
                    header for header in SECURITY_HEADERS
                    if headers.get(header)
                ]
            }

            return result

    except urllib.error.HTTPError as error:
        print(f"HTTP error: {error.code}")

    except urllib.error.URLError as error:
        print(f"Connection error: {error.reason}")

    except Exception as error:
        print(f"Unexpected error: {error}")

    return None

import re


UNKNOWN = "UNKNOWN"


BANNER_PATTERNS = (
    (
        "SSH",
        "OpenSSH",
        re.compile(r"SSH-[0-9.]+-OpenSSH[_-]([0-9][A-Za-z0-9._-]*)", re.I),
    ),
    (
        "SSH",
        "Dropbear",
        re.compile(r"SSH-[0-9.]+-dropbear[_-]([0-9][A-Za-z0-9._-]*)", re.I),
    ),
    (
        "FTP",
        "ProFTPD",
        re.compile(r"ProFTPD\s+([0-9][A-Za-z0-9._-]*)", re.I),
    ),
    (
        "FTP",
        "vsFTPd",
        re.compile(r"vsFTPd\s+([0-9][A-Za-z0-9._-]*)", re.I),
    ),
    (
        "FTP",
        "Pure-FTPd",
        re.compile(r"Pure-FTPd\s+([0-9][A-Za-z0-9._-]*)", re.I),
    ),
)


def fingerprint_banner(banner):
    if not isinstance(banner, str):
        raise TypeError("banner must be a string")

    normalized = banner.strip()

    result = {
        "service": UNKNOWN,
        "product": UNKNOWN,
        "version": UNKNOWN,
        "banner": normalized[:512],
        "identification": "UNKNOWN",
        "version_source": "NONE",
        "version_confidence": "NONE",
        "version_verified": False,
    }

    if not normalized:
        return result

    for service, product, pattern in BANNER_PATTERNS:
        match = pattern.search(normalized)

        if match:
            result.update({
                "service": service,
                "product": product,
                "version": match.group(1),
                "identification": "BANNER_MATCH",
                "version_source": "SERVICE_BANNER",
                "version_confidence": "MEDIUM",
            })
            return result

    if re.search(r"\bESMTP\b", normalized, re.I):
        result["service"] = "SMTP"

        if re.search(r"\bPostfix\b", normalized, re.I):
            result["product"] = "Postfix"
            result["identification"] = "PRODUCT_MATCH"

    elif re.search(r"\bSMTP\b", normalized, re.I):
        result["service"] = "SMTP"

    elif re.search(r"\bHTTP/\d(?:\.\d)?\b", normalized, re.I):
        result["service"] = "HTTP"

    return result

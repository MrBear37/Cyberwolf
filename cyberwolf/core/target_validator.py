import ipaddress
import re
import socket


class TargetValidationError(ValueError):
    """Raised when a scan target is invalid or unsafe."""


_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def _is_public_address(value):
    """
    Return True only for globally routable IPv4 or IPv6 addresses.
    """
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return False

    return address.is_global


def _resolve_public_addresses(domain):
    """
    Resolve a hostname and reject the entire target if any returned
    IP address is not globally routable.
    """
    try:
        records = socket.getaddrinfo(
            domain,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )
    except (socket.gaierror, OSError):
        raise TargetValidationError(
            "Domain could not be resolved through DNS."
        )

    addresses = set()

    for record in records:
        try:
            address_value = record[4][0]
        except (IndexError, TypeError):
            continue

        try:
            address = ipaddress.ip_address(address_value)
        except (ValueError, TypeError):
            continue

        # Reject the complete target if even one answer is unsafe.
        if not address.is_global:
            raise TargetValidationError(
                "Domain resolves to a non-public IP address. "
                "Analysis blocked."
            )

        addresses.add(str(address))

    if not addresses:
        raise TargetValidationError(
            "No usable public IP address was found."
        )

    return sorted(addresses)


def validate_target(raw_target):
    """
    Validate a public DNS hostname before analysis.

    Rejects URLs, ports, IP literals, localhost names,
    malformed hostnames and domains resolving to non-public IPs.

    Returns:
        {
            "domain": normalized_domain,
            "addresses": sorted_public_ip_addresses
        }
    """
    if not isinstance(raw_target, str):
        raise TargetValidationError("Target must be text.")

    target = raw_target.strip()

    if not target:
        raise TargetValidationError("Target cannot be empty.")

    if len(target) > 253:
        raise TargetValidationError("Target is too long.")

    forbidden = (":", "/", "\\", "?", "#", "@", " ")

    if any(char in target for char in forbidden):
        raise TargetValidationError(
            "Enter only a domain name, without URL, path or port."
        )

    target = target.rstrip(".")

    if not target:
        raise TargetValidationError("Target cannot be empty.")

    # Reject direct IPv4 and IPv6 targets.
    try:
        ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        raise TargetValidationError(
            "Direct IP targets are not accepted. Enter a domain name."
        )

    try:
        domain = target.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise TargetValidationError("Invalid domain name.")

    if len(domain) > 253:
        raise TargetValidationError("Domain name is too long.")

    labels = domain.split(".")

    if len(labels) < 2:
        raise TargetValidationError(
            "Enter a fully qualified domain, such as example.com."
        )

    for label in labels:
        if not _LABEL_PATTERN.fullmatch(label):
            raise TargetValidationError(
                "Domain contains an invalid label."
            )

    if labels[-1].isdigit():
        raise TargetValidationError("Invalid domain ending.")

    if domain == "localhost" or domain.endswith(".localhost"):
        raise TargetValidationError(
            "Localhost targets are not allowed."
        )

    addresses = _resolve_public_addresses(domain)

    return {
        "domain": domain,
        "addresses": addresses
    }

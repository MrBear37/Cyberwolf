import ipaddress
import re
import socket


class TargetValidationError(ValueError):
    pass


def validate_target(raw_target):
    """
    Validate a public DNS hostname before analysis.

    Rejects URLs, ports, IP literals, localhost names,
    malformed hostnames and domains resolving to non-public IPs.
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

    try:
        ipaddress.ip_address(target)
        raise TargetValidationError(
            "Direct IP targets are not accepted. Enter a domain name."
        )
    except ValueError as error:
        if isinstance(error, TargetValidationError):
            raise

    try:
        domain = target.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise TargetValidationError("Invalid domain name.")

    if len(domain) > 253:
        raise TargetValidationError("Domain name is too long.")

    labels = domain.split(".")

    if len(labels) < 2:
        raise TargetValidationError(
            "Enter a fully qualified domain, such as example.com."
        )

    label_pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    for label in labels:
        if not label_pattern.fullmatch(label):
            raise TargetValidationError(
                "Domain contains an invalid label."
            )

    if labels[-1].isdigit():
        raise TargetValidationError(
            "Invalid domain ending."
        )

    if domain in ("localhost",) or domain.endswith(".localhost"):
        raise TargetValidationError(
            "Localhost targets are not allowed."
        )

    try:
        records = socket.getaddrinfo(
            domain,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise TargetValidationError(
            "Domain could not be resolved through DNS."
        )

    addresses = set()

    for record in records:
        address = record[4][0]

        try:
            parsed_ip = ipaddress.ip_address(address)
        except ValueError:
            continue

        if not parsed_ip.is_global:
            raise TargetValidationError(
                "Domain resolves to a non-public IP address. "
                "Analysis blocked."
            )

        addresses.add(str(parsed_ip))

    if not addresses:
        raise TargetValidationError(
            "No usable public IP address was found."
        )

    return {
        "domain": domain,
        "addresses": sorted(addresses)
    }

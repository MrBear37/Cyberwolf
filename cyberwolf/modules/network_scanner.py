import ipaddress
import socket

from cyberwolf.core.target_validator import validate_target


COMMON_PORTS = (
    20, 21, 22, 23, 25, 53, 80, 110, 111, 135,
    139, 143, 443, 445, 993, 995, 1433, 1521,
    3306, 3389, 5432, 5900, 6379, 8080, 8443,
    9200, 27017,
)

MAX_PORTS = 100
DEFAULT_TIMEOUT = 1.0


def _validate_ports(ports):
    if ports is None:
        ports = COMMON_PORTS

    if not isinstance(ports, (list, tuple, set)):
        raise TypeError("ports must be a list, tuple or set")

    normalized = []

    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("Each port must be an integer")

        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid TCP port: {port}")

        if port not in normalized:
            normalized.append(port)

    if not normalized:
        raise ValueError("At least one port is required")

    if len(normalized) > MAX_PORTS:
        raise ValueError(f"Maximum {MAX_PORTS} ports per scan")

    return normalized


def _service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan_ports(
    target,
    ports=None,
    timeout=DEFAULT_TIMEOUT,
    validated_target=None,
):
    """
    Perform a low-rate TCP connect scan against an authorized target.

    No application data is sent. A successful TCP connection is
    recorded as an open port.
    """

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a number")

    if not 0.1 <= timeout <= 5.0:
        raise ValueError("timeout must be between 0.1 and 5 seconds")

    selected_ports = _validate_ports(ports)

    if validated_target is None:
        validated_target = validate_target(target)

    if not isinstance(validated_target, dict):
        raise ValueError("Invalid validated target")

    domain = validated_target.get("domain")
    addresses = validated_target.get("addresses")

    if not isinstance(domain, str) or not isinstance(addresses, (list, tuple)):
        raise ValueError("Validated target is missing domain or addresses")

    if not addresses:
        raise ValueError("Validated target has no IP addresses")

    open_ports = []
    attempted = 0

    for address in addresses:
        try:
            parsed_address = ipaddress.ip_address(address)
        except ValueError:
            raise ValueError("Invalid IP address in validated target")

        if not parsed_address.is_global:
            raise ValueError("Non-public IP address rejected")

        for port in selected_ports:
            attempted += 1

            try:
                connection = socket.create_connection(
                    (str(parsed_address), port),
                    timeout=timeout,
                )
                connection.close()

                open_ports.append({
                    "address": str(parsed_address),
                    "port": port,
                    "protocol": "TCP",
                    "service": _service_name(port),
                    "state": "OPEN",
                })

            except (ConnectionRefusedError, TimeoutError, OSError):
                continue

    return {
        "status": "COMPLETED",
        "target": domain,
        "addresses": list(addresses),
        "scan_type": "TCP_CONNECT",
        "ports_requested": selected_ports,
        "ports_attempted": attempted,
        "open_ports": open_ports,
        "open_port_count": len(open_ports),
        "closed_or_filtered_count": attempted - len(open_ports),
        "timeout": timeout,
        "data_sent": False,
    }

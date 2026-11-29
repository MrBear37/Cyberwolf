import ipaddress
import socket


DEFAULT_TIMEOUT = 2.0
MAX_BANNER_BYTES = 512


def detect_service_banner(address, port, timeout=DEFAULT_TIMEOUT):
    if not isinstance(address, str):
        raise ValueError("Address must be a string")

    try:
        parsed_address = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError("Invalid IP address")

    if not parsed_address.is_global:
        raise ValueError("Non-public IP address rejected")

    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        raise ValueError("Invalid TCP port")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0.1 <= timeout <= 5.0
    ):
        raise ValueError("Timeout must be between 0.1 and 5 seconds")

    connection = None

    try:
        connection = socket.create_connection(
            (str(parsed_address), port),
            timeout=timeout,
        )
        connection.settimeout(timeout)

        banner = connection.recv(MAX_BANNER_BYTES)

        if not banner:
            return {
                "status": "NO_BANNER",
                "address": str(parsed_address),
                "port": port,
                "banner": "",
                "data_sent": False,
            }

        decoded_banner = banner.decode(
            "utf-8",
            errors="replace",
        ).strip()

        return {
            "status": "DETECTED",
            "address": str(parsed_address),
            "port": port,
            "banner": decoded_banner,
            "bytes_received": len(banner),
            "data_sent": False,
        }

    except (OSError, TimeoutError):
        return {
            "status": "UNAVAILABLE",
            "address": str(parsed_address),
            "port": port,
            "banner": "",
            "data_sent": False,
        }

    finally:
        if connection is not None:
            connection.close()


def identify_open_port_services(
    open_ports,
    domain=None,
    validated_target=None,
    timeout=DEFAULT_TIMEOUT,
):
    from cyberwolf.modules.service_fingerprinting import fingerprint_banner

    if not isinstance(open_ports, list):
        raise TypeError("open_ports must be a list")

    results = {
        "checked": 0,
        "skipped": 0,
        "data_sent": False,
    }

    http_ports = {80, 443, 8080, 8443}

    for item in open_ports:
        if not isinstance(item, dict):
            results["skipped"] += 1
            continue

        if item.get("protocol") != "TCP" or item.get("state") != "OPEN":
            results["skipped"] += 1
            continue

        if results["checked"] >= 20:
            results["skipped"] += 1
            continue

        port = item.get("port")

        if isinstance(port, bool) or not isinstance(port, int):
            results["skipped"] += 1
            continue

        if port in http_ports:
            address = item.get("address")
            addresses = (
                validated_target.get("addresses", [])
                if isinstance(validated_target, dict)
                else []
            )

            if (
                not domain
                or not isinstance(validated_target, dict)
                or not isinstance(addresses, list)
                or address not in addresses
            ):
                item["banner_status"] = "VALIDATED_TARGET_REQUIRED"
                item["detected_service"] = "UNKNOWN"
                item["detected_product"] = "UNKNOWN"
                item["detected_version"] = "UNKNOWN"
                item["service_data_sent"] = False
                results["skipped"] += 1
                continue

            detection = detect_http_service(
                domain,
                validated_target,
                port,
                timeout=timeout,
                address=address,
            )

            detected = detection.get("status") == "DETECTED"

            item["banner_status"] = detection.get("status", "UNKNOWN")
            item["detected_service"] = (
                detection.get("scheme", "").upper()
                if detected else "UNKNOWN"
            )
            item["detected_product"] = (
                detection.get("server", "UNKNOWN")
                if detected else "UNKNOWN"
            )
            item["detected_version"] = "UNKNOWN"
            item["version_source"] = "NONE"
            item["version_confidence"] = "NONE"
            item["version_verified"] = False
            item["identification"] = (
                detection.get("identification", "UNKNOWN")
                if detected else "UNKNOWN"
            )
            item["http_status"] = detection.get("http_status")
            item["server_header"] = (
                detection.get("server", "UNKNOWN")
                if detected else "UNKNOWN"
            )
            item["via_header"] = (
                detection.get("via", "UNKNOWN")
                if detected else "UNKNOWN"
            )
            item["service_data_sent"] = detection.get("data_sent", False)
            item["service_method"] = (
                detection.get("method", "HEAD") if detected else None
            )

            results["data_sent"] = (
                results["data_sent"] or item["service_data_sent"]
            )

        else:
            detection = detect_service_banner(
                item.get("address"),
                port,
                timeout=timeout,
            )

            fingerprint = fingerprint_banner(
                detection.get("banner", "")
            )

            item["banner_status"] = detection["status"]
            item["banner"] = detection.get("banner", "")
            item["detected_service"] = fingerprint["service"]
            item["detected_product"] = fingerprint["product"]
            item["detected_version"] = fingerprint["version"]
            item["version_source"] = fingerprint["version_source"]
            item["version_confidence"] = fingerprint["version_confidence"]
            item["version_verified"] = fingerprint["version_verified"]
            item["identification"] = fingerprint["identification"]
            item["service_data_sent"] = detection["data_sent"]

        results["checked"] += 1

    return results

def detect_http_service(
    domain,
    validated_target,
    port,
    timeout=5.0,
    address=None,
):
    from cyberwolf.core.secure_connection import (
        secure_request,
        SecureConnectionError,
    )

    if not isinstance(validated_target, dict):
        raise ValueError("Invalid validated target")

    if validated_target.get("domain") != domain:
        raise ValueError("Target does not match validated hostname")

    addresses = validated_target.get("addresses")
    if not isinstance(addresses, list) or not addresses:
        raise ValueError("Validated target has no addresses")

    if address is not None:
        try:
            parsed_address = ipaddress.ip_address(address)
        except (ValueError, TypeError):
            raise ValueError("Invalid service address")

        if not parsed_address.is_global or address not in addresses:
            raise ValueError("Service address is not a validated public IP")

        pinned_target = dict(validated_target)
        pinned_target["addresses"] = [address]
    else:
        pinned_target = validated_target

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0.1 <= timeout <= 5.0
    ):
        raise ValueError("Timeout must be between 0.1 and 5 seconds")

    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Invalid port")

    schemes = {
        80: "http",
        8080: "http",
        443: "https",
        8443: "https",
    }

    scheme = schemes.get(port)
    if scheme is None:
        raise ValueError("Unsupported HTTP service port")

    url = f"{scheme}://{domain}:{port}/"

    try:
        response = secure_request(
            url,
            validated_target=pinned_target,
            timeout=timeout,
            max_body_size=0,
            method="HEAD",
            headers={"Accept": "*/*"},
        )
    except SecureConnectionError as error:
        return {
            "status": "UNAVAILABLE",
            "port": port,
            "error": str(error),
        }

    headers = {
        str(key).lower(): str(value)[:512]
        for key, value in response.get("headers", {}).items()
    }

    server = headers.get("server", "UNKNOWN")
    via = headers.get("via", "UNKNOWN")

    return {
        "status": "DETECTED",
        "port": port,
        "scheme": scheme,
        "http_status": response["status_code"],
        "server": server,
        "via": via,
        "connected_ip": response["connected_ip"],
        "redirected": response["redirected"],
        "identification": (
            "SERVER_HEADER" if server != "UNKNOWN" else "HTTP_RESPONSE"
        ),
        "data_sent": True,
        "method": "HEAD",
    }

import json
import socket
import ssl

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cyberwolf.core.target_validator import (
    validate_target,
    TargetValidationError,
)


def save_report(report):
    report_dir = Path("reports")
    report_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    filename = report_dir / f"tls_{timestamp}.json"

    with filename.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\n[+] TLS report saved: {filename}")
    return filename


def format_certificate_name(name):
    parts = []

    for group in name:
        for key, value in group:
            parts.append(f"{key}={value}")

    return ", ".join(parts) if parts else "Unknown"


def build_failed_report(hostname, message):
    report = {
        "tool": "Cyberwolf",
        "module": "SSL/TLS Intelligence",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target": hostname,
        "status": "FAILED",
        "https": False,
        "error": message,
    }

    save_report(report)
    return report


def scan_tls(target):
    if not isinstance(target, str) or not target.strip():
        print("[!] Please enter a domain name.")
        return None

    target = target.strip()

    try:
        parsed = urlsplit(
            target if "://" in target else f"//{target}"
        )

        hostname = parsed.hostname

        if (
            not hostname
            or parsed.username
            or parsed.password
            or parsed.port not in (None, 443)
            or any(char.isspace() for char in hostname)
        ):
            print("[!] Invalid target.")
            return None

        hostname = (
            hostname.rstrip(".")
            .encode("idna")
            .decode("ascii")
            .lower()
        )

        validated = validate_target(hostname)

        if validated.get("domain") != hostname:
            raise TargetValidationError(
                "Validated domain does not match target."
            )

        addresses = validated.get("addresses", [])

        if not addresses:
            raise TargetValidationError(
                "No validated IP addresses available."
            )

    except (ValueError, TypeError, TargetValidationError) as error:
        print(f"[!] Target validation failed: {error}")
        return None

    print(f"\n[+] SSL/TLS Intelligence: {hostname}")
    print("[+] Connecting to HTTPS port 443...")

    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    last_error = None

    for address in addresses:
        try:
            with socket.create_connection(
                (address, 443),
                timeout=10,
            ) as connection:

                with context.wrap_socket(
                    connection,
                    server_hostname=hostname,
                ) as tls_connection:

                    certificate = tls_connection.getpeercert()

                    if not certificate:
                        print(
                            "[!] Certificate information unavailable."
                        )
                        return None

                    not_before = ssl.cert_time_to_seconds(
                        certificate["notBefore"]
                    )
                    not_after = ssl.cert_time_to_seconds(
                        certificate["notAfter"]
                    )

                    now = datetime.now(timezone.utc).timestamp()

                    valid_from = datetime.fromtimestamp(
                        not_before,
                        timezone.utc,
                    ).isoformat()

                    valid_until = datetime.fromtimestamp(
                        not_after,
                        timezone.utc,
                    ).isoformat()

                    currently_valid = not_before <= now <= not_after

                    subject = format_certificate_name(
                        certificate.get("subject", ())
                    )

                    issuer = format_certificate_name(
                        certificate.get("issuer", ())
                    )

                    san_entries = certificate.get(
                        "subjectAltName", ()
                    )

                    dns_names = [
                        value
                        for kind, value in san_entries
                        if kind == "DNS"
                    ]

                    tls_version = tls_connection.version()
                    cipher = tls_connection.cipher()

                    result = {
                        "tool": "Cyberwolf",
                        "module": "SSL/TLS Intelligence",
                        "created_at": datetime.now(
                            timezone.utc
                        ).isoformat(),
                        "target": hostname,
                        "status": "SUCCESS",
                        "https": True,
                        "connected_ip": address,
                        "certificate": {
                            "subject": subject,
                            "issuer": issuer,
                            "valid_from": valid_from,
                            "valid_until": valid_until,
                            "currently_valid": currently_valid,
                            "dns_names": dns_names,
                        },
                        "connection": {
                            "tls_version": tls_version,
                            "cipher": cipher[0] if cipher else "Unknown",
                            "cipher_protocol": (
                                cipher[1] if cipher else "Unknown"
                            ),
                            "cipher_bits": cipher[2] if cipher else None,
                        },
                    }

                    print("\n--- CERTIFICATE INFORMATION ---")
                    print("Subject:", subject)
                    print("Issuer:", issuer)
                    print("Valid From:", valid_from)
                    print("Valid Until:", valid_until)
                    print("Currently Valid:", currently_valid)

                    print("\n--- DOMAIN NAMES ---")
                    for name in dns_names:
                        print("[+] ", name)

                    print("\n--- TLS CONNECTION ---")
                    print("Connected IP:", address)
                    print("TLS Version:", tls_version)
                    print(
                        "Cipher:",
                        cipher[0] if cipher else "Unknown",
                    )
                    print(
                        "Encryption Bits:",
                        cipher[2] if cipher else "Unknown",
                    )

                    save_report(result)
                    return result

        except ssl.SSLCertVerificationError as error:
            message = f"Certificate verification failed: {error}"
            print("\n[!] SSL/TLS check failed.")
            print("[!] ", message)
            return build_failed_report(hostname, message)

        except (socket.timeout, TimeoutError):
            last_error = "Connection timed out."

        except (socket.gaierror, OSError, ssl.SSLError) as error:
            last_error = f"Connection or TLS error: {error}"

    message = last_error or "Unable to establish a TLS connection."

    print("\n[!] SSL/TLS check failed.")
    print("[!] ", message)

    return build_failed_report(hostname, message)

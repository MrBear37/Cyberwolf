
import json
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlencode

from cyberwolf.core.target_validator import (
    validate_target,
    TargetValidationError,
)
from cyberwolf.core.secure_connection import (
    secure_request,
    SecureConnectionError,
)


DNS_PROVIDER = "cloudflare-dns.com"

DNS_TYPES = {
    "A": 1,
    "AAAA": 28,
    "MX": 15,
    "NS": 2,
    "TXT": 16,
}


def query_dns(domain, record_type):
    if record_type not in DNS_TYPES:
        raise ValueError(f"Unsupported DNS record type: {record_type}")

    validated_provider = validate_target(DNS_PROVIDER)

    params = urlencode({
        "name": domain,
        "type": record_type,
    })

    url = f"https://{DNS_PROVIDER}/dns-query?{params}"

    response = secure_request(url, validated_provider)

    if response["status_code"] != 200:
        raise SecureConnectionError(
            f"DNS provider returned HTTP {response['status_code']}"
        )

    try:
        data = json.loads(response["body"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid DNS provider response.") from error

    if not isinstance(data, dict):
        raise ValueError("Unexpected DNS response format.")

    return data


def scan_domain(domain):
    try:
        validated_domain = validate_target(domain)
        domain = validated_domain["domain"]

    except (TargetValidationError, TypeError, AttributeError) as error:
        print(f"[!] Invalid domain: {error}")
        return None

    print(f"\n[+] DNS analysis: {domain}\n")

    results = {}
    query_details = {}
    provider_ip = None

    try:
        provider = validate_target(DNS_PROVIDER)
        provider_ip = provider["addresses"][0]
    except TargetValidationError as error:
        print(f"[!] DNS provider validation failed: {error}")

        for record_type in DNS_TYPES:
            results[record_type] = []
            query_details[record_type] = {
                "status": None,
                "error": str(error),
                "record_count": 0,
            }

    if provider_ip is not None:
        for record_type, record_number in DNS_TYPES.items():
            try:
                response = query_dns(domain, record_type)

                answers = response.get("Answer", [])

                records = [
                    answer["data"]
                    for answer in answers
                    if isinstance(answer, dict)
                    and answer.get("type") == record_number
                    and "data" in answer
                ]

                results[record_type] = records

                query_details[record_type] = {
                    "status": response.get("Status"),
                    "error": None,
                    "record_count": len(records),
                }

                print(f"\n--- {record_type} RECORDS ---")

                if records:
                    for record in records:
                        print(f"[+] {record}")
                else:
                    print("[-] No records returned.")

                if response.get("Status") != 0:
                    print(
                        f"[!] DNS response status: {response.get('Status')}"
                    )

            except Exception as error:
                results[record_type] = []

                query_details[record_type] = {
                    "status": None,
                    "error": str(error),
                    "record_count": 0,
                }

                print(f"[!] {record_type} query failed: {error}")

    report = {
        "tool": "Cyberwolf",
        "version": "1.2.0",
        "domain": domain,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "provider": DNS_PROVIDER,
        "provider_connected_ip": provider_ip,
        "dns_records": results,
        "query_details": query_details,
    }

    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = report_dir / f"dns_{timestamp}.json"

    with filename.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\n[+] DNS report saved: {filename}")

    return report

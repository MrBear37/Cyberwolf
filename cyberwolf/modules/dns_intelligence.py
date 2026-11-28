
import json
import urllib.request
import urllib.parse
from pathlib import Path
from datetime import datetime, timezone

DNS_TYPES = {
    "A": 1,
    "AAAA": 28,
    "MX": 15,
    "NS": 2,
    "TXT": 16
}


def query_dns(domain, record_type):
    params = urllib.parse.urlencode({
        "name": domain,
        "type": record_type
    })

    url = f"https://cloudflare-dns.com/dns-query?{params}"

    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "Cyberwolf/0.3.0"
        }
    )

    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def scan_domain(domain):
    domain = domain.strip().lower().rstrip(".")

    if (
        not domain
        or len(domain) > 253
        or any(not label or len(label) > 63 for label in domain.split("."))
        or any(
            not all(c.isalnum() or c == "-" for c in label)
            or label.startswith("-")
            or label.endswith("-")
            for label in domain.split(".")
        )
    ):
        print("[!] Invalid domain.")
        return None

    print(f"\n[+] DNS analysis: {domain}\n")

    results = {}

    for record_type in DNS_TYPES:
        try:
            response = query_dns(domain, record_type)

            answers = response.get("Answer", [])

            results[record_type] = [
                answer["data"] for answer in answers
                if answer.get("type") == DNS_TYPES[record_type]
            ]

            print(f"\n--- {record_type} RECORDS ---")

            if results[record_type]:
                for record in results[record_type]:
                    print(f"[+] {record}")
            else:
                print("[-] No records returned.")

        except Exception as error:
            results[record_type] = []
            print(f"[!] {record_type} query failed: {error}")

    report = {
        "tool": "Cyberwolf",
        "version": "0.3.0",
        "domain": domain,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dns_records": results
    }

    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)

    filename = report_dir / (
        "dns_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        + ".json"
    )

    with filename.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\n[+] DNS report saved: {filename}")

    return report

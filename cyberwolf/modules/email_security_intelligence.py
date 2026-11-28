import json
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone


DNS_API = "https://cloudflare-dns.com/dns-query"


def dns_query(name, record_type):
    parameters = urllib.parse.urlencode({
        "name": name,
        "type": record_type
    })

    request = urllib.request.Request(
        f"{DNS_API}?{parameters}",
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "Cyberwolf/0.6.0"
        }
    )

    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def extract_records(response):
    return [
        item.get("data", "").strip('"')
        for item in response.get("Answer", [])
    ]


def scan_email_security(domain):
    domain = domain.strip().lower().rstrip(".")

    if (
        not domain
        or len(domain) > 253
        or "." not in domain
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(
                char.isalnum() or char == "-"
                for char in label
            )
            for label in domain.split(".")
        )
    ):
        print("[!] Invalid domain name.")
        return None

    print(f"\n[+] Email Security Intelligence: {domain}")
    print("[+] Querying DNS records...")

    try:
        txt_response = dns_query(domain, "TXT")
        dmarc_response = dns_query(f"_dmarc.{domain}", "TXT")
        mx_response = dns_query(domain, "MX")

    except (urllib.error.URLError, TimeoutError, OSError) as error:
        print(f"[!] DNS connection error: {error}")
        return None

    except (json.JSONDecodeError, KeyError, ValueError) as error:
        print(f"[!] Invalid DNS response: {error}")
        return None

    txt_records = extract_records(txt_response)
    dmarc_records = extract_records(dmarc_response)
    mx_records = extract_records(mx_response)

    spf_records = [
        record for record in txt_records
        if record.lower().startswith("v=spf1")
    ]

    dmarc_records = [
        record for record in dmarc_records
        if record.lower().startswith("v=dmarc1")
    ]

    dmarc_policy = "Unknown"

    if dmarc_records:
        for part in dmarc_records[0].split(";"):
            part = part.strip()
            if part.lower().startswith("p="):
                dmarc_policy = part[2:].strip().lower()
                break

    dnssec = bool(
        txt_response.get("AD")
        and dmarc_response.get("AD")
        and mx_response.get("AD")
    )

    result = {
        "tool": "Cyberwolf",
        "version": "0.6.0",
        "module": "Email Security Intelligence",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "domain": domain,
        "spf": {
            "found": bool(spf_records),
            "records": spf_records
        },
        "dmarc": {
            "found": bool(dmarc_records),
            "records": dmarc_records,
            "policy": dmarc_policy
        },
        "mx": {
            "found": bool(mx_records),
            "records": mx_records
        },
        "dnssec_ad_indicator": dnssec
    }

    print("\n--- SPF ANALYSIS ---")
    if spf_records:
        for record in spf_records:
            print("[+] ", record)
    else:
        print("[-] SPF record not found.")

    print("\n--- DMARC ANALYSIS ---")
    if dmarc_records:
        for record in dmarc_records:
            print("[+] ", record)
        print("Policy:", dmarc_policy)
    else:
        print("[-] DMARC record not found.")

    print("\n--- MX RECORDS ---")
    if mx_records:
        for record in mx_records:
            print("[+] ", record)
    else:
        print("[-] MX records not found.")

    print("\n--- DNSSEC INDICATOR ---")
    print("Authenticated Data (AD):", dnssec)

    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = report_dir / f"email_security_{timestamp}.json"

    with filename.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    print(f"\n[+] Email security report saved: {filename}")

    return result

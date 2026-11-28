import json
import ipaddress
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone


def scan_ip(ip):
    ip = ip.strip()

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        print("[!] Invalid IP address.")
        return None

    print(f"\n[+] IP Intelligence: {ip}")
    print("[+] Querying intelligence service...")

    url = f"https://ipwho.is/{ip}"

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Cyberwolf/0.4.0"}
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.loads(response.read().decode("utf-8"))

    except (urllib.error.URLError, TimeoutError, OSError) as error:
        print(f"[!] Connection error: {error}")
        return None

    except json.JSONDecodeError:
        print("[!] Invalid API response.")
        return None

    if not data.get("success", False):
        print("[!] Lookup failed:", data.get("message", "Unknown error"))
        return None

    location = data.get("country", "Unknown")
    region = data.get("region", "Unknown")
    city = data.get("city", "Unknown")

    connection = data.get("connection") or {}
    security = data.get("security") or {}
    timezone_info = data.get("timezone") or {}

    print("\n--- IP INFORMATION ---")
    print("IP:", data.get("ip", ip))
    print("Version:", address.version)
    print("Country:", location)
    print("Region:", region)
    print("City:", city)

    print("\n--- NETWORK INFORMATION ---")
    print("ISP:", connection.get("isp", "Unknown"))
    print("Organization:", connection.get("org", "Unknown"))
    print("ASN:", connection.get("asn", "Unknown"))
    print("Domain:", connection.get("domain", "Unknown"))

    print("\n--- SECURITY INDICATORS ---")
    print("VPN:", security.get("vpn", "Unknown"))
    print("Proxy:", security.get("proxy", "Unknown"))
    print("TOR:", security.get("tor", "Unknown"))
    print("Hosting:", security.get("hosting", "Unknown"))

    print("\n--- TIMEZONE ---")
    print("Timezone:", timezone_info.get("id", "Unknown"))

    report = {
        "tool": "Cyberwolf",
        "version": "0.4.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "query": ip,
        "ip_information": data
    }

    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = report_dir / f"ip_{timestamp}.json"

    with filename.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\n[+] IP report saved: {filename}")

    return report

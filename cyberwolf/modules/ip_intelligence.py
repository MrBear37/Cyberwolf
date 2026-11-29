
import json
import ipaddress
from pathlib import Path
from datetime import datetime, timezone

from cyberwolf.core.target_validator import validate_target
from cyberwolf.core.secure_connection import secure_request


IP_INTELLIGENCE_PROVIDER = "ipwho.is"


def scan_ip(ip):
    ip = str(ip).strip()

    # 1. IP adresini doğrula
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        print("[!] Invalid IP address.")
        return None

    # 2. Yalnızca global IP adreslerini sorgula
    if not address.is_global:
        print("[!] Non-public IP addresses cannot be queried.")
        return None

    print(f"\n[+] IP Intelligence: {address}")
    print("[+] Querying intelligence service...")

    # 3. İstihbarat sağlayıcısını doğrula
    try:
        validated_provider = validate_target(IP_INTELLIGENCE_PROVIDER)
    except Exception as error:
        print(f"[!] Provider validation failed: {error}")
        return None

    # 4. Sabitlenmiş IP üzerinden güvenli bağlantı
    url = f"https://{IP_INTELLIGENCE_PROVIDER}/{address}"

    try:
        response = secure_request(
            url,
            validated_provider,
            timeout=20,
        )

    except Exception as error:
        print(f"[!] Connection error: {error}")
        return None

    if response.get("status_code") != 200:
        print(
            f"[!] HTTP error: {response.get('status_code')}"
        )
        return None

    # 5. API yanıtını işle
    try:
        data = json.loads(response["body"].decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
        print("[!] Invalid API response.")
        return None

    if not isinstance(data, dict):
        print("[!] Unexpected API response format.")
        return None

    if not data.get("success", False):
        print(
            "[!] Lookup failed:",
            data.get("message", "Unknown error")
        )
        return None

    # 6. Yanıtın sorgulanan IP ile eşleşmesini kontrol et
    try:
        returned_ip = ipaddress.ip_address(data.get("ip", ""))
    except ValueError:
        print("[!] API returned an invalid IP address.")
        return None

    if returned_ip != address:
        print("[!] API response IP does not match the requested IP.")
        return None

    location = data.get("country", "Unknown")
    region = data.get("region", "Unknown")
    city = data.get("city", "Unknown")

    connection = data.get("connection") or {}
    security = data.get("security") or {}
    timezone_info = data.get("timezone") or {}

    print("\n--- IP INFORMATION ---")
    print("IP:", returned_ip)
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

    # 7. Rapor oluştur
    report = {
        "tool": "Cyberwolf",
        "version": "1.3.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "query": str(address),
        "connected_ip": response.get("connected_ip"),
        "intelligence_source": IP_INTELLIGENCE_PROVIDER,
        "ip_information": data,
        "intelligence_note": (
            "Third-party intelligence indicators are informational "
            "and should not be treated as independently verified findings."
        ),
    }

    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = report_dir / f"ip_{timestamp}.json"

    with filename.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\n[+] IP report saved: {filename}")

    return report

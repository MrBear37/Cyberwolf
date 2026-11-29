import json
import ipaddress
from pathlib import Path
from datetime import datetime, timezone

from cyberwolf.modules.web_scanner import scan_website
from cyberwolf.modules.web_vulnerability_scanner import scan_web_vulnerabilities
from cyberwolf.modules.network_scanner import scan_ports
from cyberwolf.modules.service_detector import identify_open_port_services
from cyberwolf.modules.cve_analyzer import analyze_detected_services
from cyberwolf.modules.dns_intelligence import scan_domain
from cyberwolf.modules.ip_intelligence import scan_ip
from cyberwolf.modules.ssl_tls_intelligence import scan_tls
from cyberwolf.modules.email_security_intelligence import scan_email_security

from cyberwolf.core.finding_engine import build_analysis
from cyberwolf.core.target_validator import (
    validate_target,
    TargetValidationError,
)


REPORT_DIR = Path("reports")


def load_new_report(previous_files):
    current_files = set(REPORT_DIR.glob("*.json"))
    new_files = current_files - previous_files

    if not new_files:
        return None

    latest_file = max(
        new_files,
        key=lambda file: file.stat().st_mtime
    )

    try:
        with latest_file.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return None


def get_module_status(result):
    if isinstance(result, dict):
        if result.get("status") in ("FAILED", "ERROR"):
            return result["status"]

    return "COMPLETED"


def run_module(name, function, target, **kwargs):
    print(f"\n{'=' * 50}")
    print(f"CYBERWOLF MODULE: {name}")
    print(f"{'=' * 50}")

    REPORT_DIR.mkdir(exist_ok=True)
    previous_files = set(REPORT_DIR.glob("*.json"))

    try:
        result = function(target, **kwargs)

        if result is not None:
            return {
                "status": get_module_status(result),
                "result": result
            }

        report = load_new_report(previous_files)

        if report is not None:
            return {
                "status": get_module_status(report),
                "result": report
            }

        return {
            "status": "NO_DATA",
            "result": None
        }

    except Exception as error:
        print(f"[!] Module error: {error}")

        return {
            "status": "ERROR",
            "error": str(error)
        }


def get_validated_ipv4(addresses):
    for address in addresses:
        try:
            parsed_ip = ipaddress.ip_address(address)

            if isinstance(parsed_ip, ipaddress.IPv4Address):
                if parsed_ip.is_global:
                    return str(parsed_ip)

        except ValueError:
            continue

    return None


def run_unified_analysis(target):
    try:
        validated = validate_target(target)

    except TargetValidationError as error:
        print(f"\n[!] Target rejected: {error}")
        return None

    domain = validated["domain"]
    addresses = validated["addresses"]

    print("\n[+] CYBERWOLF UNIFIED ANALYSIS")
    print("[+] Target:", domain)
    print("[+] Public IP addresses:", ", ".join(addresses))
    print("[+] Target validation: PASSED")
    print("[+] Starting analysis modules...")

    modules = {"target": domain}

    # 1. Web Scanner
    modules["web_scanner"] = run_module(
        "Web Scanner",
        scan_website,
        f"https://{domain}",
        validated_target=validated
    )

    # 2. Web Vulnerability Scanner
    modules["web_vulnerability_scanner"] = run_module(
        "Web Vulnerability Scanner",
        scan_web_vulnerabilities,
        f"https://{domain}",
        validated_target=validated
    )

    # 3. Network Scanner
    modules["network_scanner"] = run_module(
        "Network Scanner",
        scan_ports,
        domain,
        validated_target=validated
    )

    # Enrich open TCP ports with passive service banner detection.
    network_result = modules["network_scanner"].get("result")
    if isinstance(network_result, dict):
        service_summary = identify_open_port_services(
            network_result.get("open_ports", []),
            domain=validated["domain"],
            validated_target=validated,
        )
        network_result["service_detection"] = service_summary

        # CVE matches are intelligence candidates, not confirmed findings.
        try:
            cve_result = analyze_detected_services(
                network_result.get("open_ports", [])
            )
            network_result["cve_intelligence"] = {
                "status": cve_result.get("status", "INDETERMINATE"),
                "result": cve_result,
            }
        except Exception as error:
            print(f"[!] CVE Intelligence error: {error}")
            network_result["cve_intelligence"] = {
                "status": "ERROR",
                "error": str(error),
            }

    # 4. DNS Intelligence
    modules["dns_intelligence"] = run_module(
        "DNS Intelligence",
        scan_domain,
        domain
    )

    # 5. IP Intelligence
    target_ip = get_validated_ipv4(addresses)

    if target_ip:
        print(f"\n[+] Using validated IPv4: {target_ip}")

        modules["ip_intelligence"] = run_module(
            "IP Intelligence",
            scan_ip,
            target_ip
        )

    else:
        modules["ip_intelligence"] = {
            "status": "SKIPPED",
            "reason": "No validated public IPv4 address available."
        }

    # 6. SSL/TLS Intelligence
    modules["ssl_tls_intelligence"] = run_module(
        "SSL/TLS Intelligence",
        scan_tls,
        domain
    )

    # 7. Email Security Intelligence
    modules["email_security_intelligence"] = run_module(
        "Email Security Intelligence",
        scan_email_security,
        domain
    )

    # 8. Unified Finding and Risk Engine
    analysis = build_analysis(modules)

    completed = sum(
        1
        for item in modules.values()
        if isinstance(item, dict)
        and item.get("status") == "COMPLETED"
    )

    report = {
        "tool": "Cyberwolf",
        "version": "1.3.0",
        "report_type": "Unified Security Analysis",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target": {
            "domain": domain,
            "validated_addresses": addresses,
            "resolved_ipv4": target_ip
        },
        "execution_summary": {
            "total_modules": len(modules) - 1,
            "completed_modules": completed,
            "other_statuses": len(modules) - 1 - completed
        },
        "modules": modules,
        "analysis": analysis
    }

    REPORT_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = REPORT_DIR / f"unified_{timestamp}.json"

    with filename.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    risk = analysis["risk_assessment"]

    print("\n" + "=" * 50)
    print("CYBERWOLF FINDING & RISK ANALYSIS")
    print("=" * 50)

    print("Target:", domain)
    print("Completed modules:", completed, "/", len(modules) - 1)
    print("Findings:", risk["finding_count"])
    print("Risk Score:", risk["score"], "/ 100")
    print("Risk Level:", risk["level"])

    print("\n--- SEVERITY SUMMARY ---")

    for severity, count in risk["severity_counts"].items():
        print(f"{severity}: {count}")

    # Network scan summary
    network_result = modules["network_scanner"].get("result")

    if isinstance(network_result, dict):
        print("\n--- NETWORK SCAN SUMMARY ---")
        print("Ports attempted:", network_result["ports_attempted"])
        print("Open ports:", network_result["open_port_count"])

        for item in network_result["open_ports"]:
            print(
                f"TCP/{item['port']} - "
                f"{item['service']} - "
                f"{item['state']}"
            )

    print("\n--- SECURITY FINDINGS ---")

    if analysis["findings"]:
        for finding in analysis["findings"]:
            print(
                f"\n[{finding['severity']}] "
                f"{finding['id']} - {finding['title']}"
            )

            print("Evidence:", finding["evidence"])
            print("Recommendation:", finding["recommendation"])

    else:
        print("[+] No findings generated by current detection rules.")

    print(f"\n[+] Unified report saved: {filename}")

    return report

import json
from pathlib import Path
from datetime import datetime, timezone

from cyberwolf.core.risk_engine import calculate_findings_risk
from cyberwolf.core.evidence_confidence import assess_findings_confidence


REPORT_DIR = Path("reports")


def calculate_risk(result):
    """
    Converts legacy web scan results into structured findings
    and calculates risk using the shared risk engine.
    """
    if not isinstance(result, dict):
        raise TypeError("Scan result must be a dictionary.")

    findings = []

    if result.get("https") is False:
        findings.append({
            "title": "HTTPS is disabled",
            "severity": "HIGH",
            "category": "Transport Security",
            "evidence": "The target does not use HTTPS.",
        })

    missing_headers = result.get("missing_headers", [])

    if isinstance(missing_headers, (list, tuple, set)):
        for header in missing_headers:
            findings.append({
                "title": f"Missing security header: {header}",
                "severity": "MEDIUM",
                "category": "HTTP Security Headers",
                "evidence": f"The response is missing the {header} header.",
            })

    return calculate_findings_risk(findings)


def calculate_report_findings_risk(findings):
    """
    Calculates report risk using the shared findings risk engine.
    """
    return calculate_findings_risk(findings)


def calculate_report_findings_confidence(findings):
    """
    Calculates evidence confidence for structured findings.
    """
    return assess_findings_confidence(findings)


def save_report(result):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = REPORT_DIR / f"report_{timestamp}.json"

    risk = calculate_risk(result)

    findings = result.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    evidence_confidence = calculate_report_findings_confidence(
        findings
    )

    # Extract CVE intelligence without treating potential matches
    # as confirmed vulnerabilities.
    network_data = result.get("network", {})
    if not isinstance(network_data, dict):
        network_data = {}

    cve_wrapper = network_data.get("cve_intelligence")
    if not isinstance(cve_wrapper, dict):
        cve_wrapper = result.get("cve_intelligence", {})

    if not isinstance(cve_wrapper, dict):
        cve_wrapper = {}

    cve_data = cve_wrapper.get("result", cve_wrapper)
    if not isinstance(cve_data, dict):
        cve_data = {}

    cve_results = cve_data.get("results", [])
    if not isinstance(cve_results, list):
        cve_results = []

    potential_match_count = sum(
        len(item.get("potential_matches", []))
        for item in cve_results
        if isinstance(item, dict)
        and isinstance(item.get("potential_matches", []), list)
    )

    cve_intelligence = {
        "status": cve_data.get(
            "status",
            cve_wrapper.get("status", "INDETERMINATE"),
        ),
        "potential_match_count": potential_match_count,
        "validation_status": "UNVERIFIED",
        "results": cve_results,
    }

    report = {
        "tool": "Cyberwolf",
        "version": "1.3.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scan": result,
        "risk": risk,
        "evidence_confidence": evidence_confidence,
        "cve_intelligence": cve_intelligence,
    }

    with filename.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
        )

    return filename, risk

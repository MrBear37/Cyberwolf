from datetime import datetime, timezone


SEVERITY_WEIGHTS = {
    "INFO": 0,
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 25,
    "CRITICAL": 40
}


def add_finding(findings, title, severity, category,
                evidence, recommendation, confidence="MEDIUM"):
    findings.append({
        "id": f"CW-{len(findings) + 1:03d}",
        "title": title,
        "severity": severity,
        "category": category,
        "confidence": confidence,
        "evidence": evidence,
        "recommendation": recommendation
    })


def get_result(module_data):
    if not isinstance(module_data, dict):
        return {}

    result = module_data.get("result", {})

    if isinstance(result, dict):
        return result

    return {}


def analyze_findings(modules):
    findings = []

    # 1. Web Scanner
    web = get_result(modules.get("web_scanner", {}))

    if web:
        if web.get("https") is False:
            add_finding(
                findings,
                "HTTPS is not enabled",
                "HIGH",
                "Transport Security",
                "The Web Scanner reported that HTTPS is disabled.",
                "Enable HTTPS and redirect HTTP traffic to HTTPS.",
                "HIGH"
            )

        missing_headers = web.get("missing_headers", [])

        for header in missing_headers:
            severity = "MEDIUM" if header.lower() in (
                "strict-transport-security",
                "content-security-policy"
            ) else "LOW"

            add_finding(
                findings,
                f"Missing security header: {header}",
                severity,
                "HTTP Security Headers",
                f"The response did not include the {header} header.",
                f"Review whether {header} is appropriate and configure it "
                "on the web server or hosting platform.",
                "MEDIUM"
            )

    # 2. SSL/TLS Intelligence
    tls = get_result(modules.get("ssl_tls_intelligence", {}))
    certificate = tls.get("certificate", {})
    connection = tls.get("connection", {})

    if certificate:
        if certificate.get("currently_valid") is False:
            add_finding(
                findings,
                "TLS certificate is not currently valid",
                "HIGH",
                "TLS Certificate",
                "The certificate validity check returned false.",
                "Check the certificate dates and renew or replace the "
                "certificate if necessary.",
                "HIGH"
            )

    tls_version = connection.get("tls_version")

    if tls_version in ("TLSv1", "TLSv1.0", "TLSv1.1"):
        add_finding(
            findings,
            "Deprecated TLS protocol version",
            "HIGH",
            "TLS Configuration",
            f"The server negotiated {tls_version}.",
            "Disable deprecated TLS versions and use TLS 1.2 or TLS 1.3.",
            "HIGH"
        )

    # 3. Email Security Intelligence
    email = get_result(
        modules.get("email_security_intelligence", {})
    )

    spf = email.get("spf", {})
    dmarc = email.get("dmarc", {})
    mx = email.get("mx", {})

    if isinstance(spf, dict) and spf.get("found") is False:
        add_finding(
            findings,
            "SPF record not found",
            "INFO",
            "Email Security",
            "No SPF record was returned by the DNS lookup.",
            "If this domain sends email, publish and validate an SPF record.",
            "MEDIUM"
        )

    if isinstance(dmarc, dict) and dmarc.get("found") is False:
        add_finding(
            findings,
            "DMARC record not found",
            "INFO",
            "Email Security",
            "No DMARC record was returned by the DNS lookup.",
            "If this domain sends email, consider deploying DMARC, "
            "starting with a monitoring policy.",
            "MEDIUM"
        )

    if isinstance(dmarc, dict) and dmarc.get("found"):
        policy = dmarc.get("policy", "").lower()

        if policy == "none":
            add_finding(
                findings,
                "DMARC is in monitoring mode",
                "LOW",
                "Email Security",
                "The DMARC policy is p=none.",
                "Review DMARC reports and consider moving to quarantine "
                "or reject after validating legitimate mail sources.",
                "HIGH"
            )

    if isinstance(mx, dict) and mx.get("found") is False:
        add_finding(
            findings,
            "MX record not found",
            "INFO",
            "Email Infrastructure",
            "No MX record was returned by the DNS lookup.",
            "If the domain is expected to receive email, verify its MX "
            "configuration. Otherwise, this may be intentional.",
            "MEDIUM"
        )

    # 4. Module execution failures
    for module_name, module_data in modules.items():
        if not isinstance(module_data, dict):
            continue

        status = module_data.get("status")

        if status in ("FAILED", "ERROR", "NO_DATA"):
            add_finding(
                findings,
                f"Module did not complete successfully: {module_name}",
                "INFO",
                "Analysis Coverage",
                f"Module execution status: {status}.",
                "Review the module error and repeat the analysis when "
                "the target or network is available.",
                "HIGH"
            )

    return findings


def calculate_findings_risk(findings):
    score = sum(
        SEVERITY_WEIGHTS.get(
            finding.get("severity", "INFO"), 0
        )
        for finding in findings
    )

    score = min(score, 100)

    if score >= 75:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "INFO"

    counts = {
        severity: sum(
            1 for finding in findings
            if finding.get("severity") == severity
        )
        for severity in SEVERITY_WEIGHTS
    }

    return {
        "score": score,
        "level": level,
        "finding_count": len(findings),
        "severity_counts": counts,
        "method": "Heuristic weighted finding count; not a validated security score."
    }


def build_analysis(modules):
    findings = analyze_findings(modules)
    risk = calculate_findings_risk(findings)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "risk_assessment": risk
    }

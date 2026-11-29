from datetime import datetime, timezone
import hashlib

from cyberwolf.core.risk_engine import (
    SEVERITY_WEIGHTS,
    calculate_findings_risk,
)
from cyberwolf.core.evidence_confidence import (
    assess_evidence_confidence,
)
from cyberwolf.core.evidence_engine import (
    create_evidence,
    merge_evidence,
)

SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

CONFIDENCE_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
}


def _normalize_text(value, default="Unknown"):
    if not isinstance(value, str):
        return default

    value = value.strip()
    return value if value else default


def _normalize_evidence(evidence):
    if isinstance(evidence, str):
        values = [evidence]
    elif isinstance(evidence, (list, tuple, set)):
        values = list(evidence)
    else:
        values = []

    normalized = []

    for item in values:
        if not isinstance(item, str):
            continue

        item = item.strip()

        if item and item not in normalized:
            normalized.append(item)

    return normalized


def _finding_id(title, category, target):
    identity = "|".join(
        (
            target.casefold(),
            category.casefold(),
            title.casefold(),
        )
    )

    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return f"CW-{digest[:12].upper()}"


def _normalize_severity(severity):
    if not isinstance(severity, str):
        return "INFO"

    severity = severity.strip().upper()
    return severity if severity in SEVERITY_WEIGHTS else "INFO"


def _normalize_confidence(confidence):
    if not isinstance(confidence, str):
        return "MEDIUM"

    confidence = confidence.strip().upper()

    return (
        confidence
        if confidence in CONFIDENCE_ORDER
        else "MEDIUM"
    )


def _build_evidence_items(
    evidence,
    source,
    validation_status,
    reliability,
    http_method=None,
    http_status=None,
    url=None,
    technical_context=None,
):
    items = []

    for detail in _normalize_evidence(evidence):
        item = create_evidence(
            details=detail,
            source=source,
            validation_status=validation_status,
            reliability=reliability,
            http_method=http_method,
            http_status=http_status,
            url=url,
            technical_context=technical_context,
        )
        merge_evidence(items, item)

    return items


def add_finding(
    findings,
    title,
    severity,
    category,
    evidence,
    recommendation,
    confidence="MEDIUM",
    target="unknown",
    source="unknown",
    validation_status="UNVERIFIED",
    reliability="MEDIUM",
    http_method=None,
    http_status=None,
    url=None,
    technical_context=None,
):
    if not isinstance(findings, list):
        raise TypeError("findings must be a list")

    title = _normalize_text(title)
    category = _normalize_text(category)
    target = _normalize_text(target, "unknown")
    source = _normalize_text(source, "unknown")

    severity = _normalize_severity(severity)
    confidence = _normalize_confidence(confidence)

    recommendation = _normalize_text(
        recommendation,
        "Review this finding manually.",
    )

    evidence_texts = _normalize_evidence(evidence)

    new_evidence_items = _build_evidence_items(
        evidence_texts,
        source,
        validation_status,
        reliability,
        http_method=http_method,
        http_status=http_status,
        url=url,
        technical_context=technical_context,
    )

    finding_id = _finding_id(title, category, target)

    for existing in findings:
        if not isinstance(existing, dict):
            continue

        if existing.get("id") != finding_id:
            continue

        current_evidence = _normalize_evidence(
            existing.get("evidence", [])
        )

        for item in evidence_texts:
            if item not in current_evidence:
                current_evidence.append(item)

        existing["evidence"] = current_evidence

        structured_evidence = existing.get("evidence_items", [])

        if not isinstance(structured_evidence, list):
            structured_evidence = []

        for item in new_evidence_items:
            merge_evidence(structured_evidence, item)

        existing["evidence_items"] = structured_evidence

        old_severity = _normalize_severity(
            existing.get("severity")
        )

        if SEVERITY_ORDER[severity] > SEVERITY_ORDER[old_severity]:
            existing["severity"] = severity

        old_confidence = _normalize_confidence(
            existing.get("confidence")
        )

        if (
            CONFIDENCE_ORDER[confidence]
            > CONFIDENCE_ORDER[old_confidence]
        ):
            existing["confidence"] = confidence

        if (
            existing.get("recommendation")
            in (None, "", "Review this finding manually.")
            and recommendation
        ):
            existing["recommendation"] = recommendation

        return existing

    finding = {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "category": category,
        "target": target,
        "confidence": confidence,
        "evidence": evidence_texts,
        "evidence_items": new_evidence_items,
        "recommendation": recommendation,
    }

    findings.append(finding)
    return finding


def get_result(module_data):
    if not isinstance(module_data, dict):
        return {}

    result = module_data.get("result", {})
    return result if isinstance(result, dict) else {}


def analyze_findings(modules):
    if not isinstance(modules, dict):
        return []

    findings = []

    target = _normalize_text(
        modules.get("target"),
        "unknown",
    )

    # Network Scanner: confirmed open TCP ports
    network = get_result(modules.get("network_scanner", {}))
    open_ports = network.get("open_ports", [])

    if isinstance(open_ports, list):
        for item in open_ports:
            if not isinstance(item, dict):
                continue

            port = item.get("port")
            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not 1 <= port <= 65535
            ):
                continue

            if (
                item.get("state") != "OPEN"
                or item.get("protocol") != "TCP"
            ):
                continue

            address = _normalize_text(
                item.get("address"),
                "unknown",
            )
            service = _normalize_text(
                item.get("service"),
                "unknown",
            )

            add_finding(
                findings,
                f"Open TCP port detected: {port}",
                "INFO",
                "Network Exposure",
                (
                    f"TCP port {port} is accepting connections "
                    f"on {address}. Service identification: {service}."
                ),
                (
                    "Review whether this service is intended to be "
                    "reachable from the public internet; restrict "
                    "access where it is not required."
                ),
                confidence="HIGH",
                target=target,
                source="network_scanner",
                validation_status="CONFIRMED",
                reliability="HIGH",
                technical_context=(
                    f"address={address}; port={port}; "
                    f"protocol=TCP; service={service}; "
                    f"scan_type={network.get('scan_type', 'TCP_CONNECT')}"
                ),
            )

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
                "HIGH",
                target,
                source="web_scanner",
            )

        headers = web.get("missing_headers", [])

        if isinstance(headers, (list, tuple, set)):
            for header in headers:
                if not isinstance(header, str):
                    continue

                severity = (
                    "MEDIUM"
                    if header.lower() in (
                        "strict-transport-security",
                        "content-security-policy",
                    )
                    else "LOW"
                )

                add_finding(
                    findings,
                    f"Missing security header: {header}",
                    severity,
                    "HTTP Security Headers",
                    f"The response did not include the {header} header.",
                    (
                        f"Review whether {header} is appropriate "
                        "and configure it on the web server "
                        "or hosting platform."
                    ),
                    "MEDIUM",
                    target,
                    source="web_scanner",
                )

    # Web Vulnerability Scanner
    vulnerability = get_result(
        modules.get("web_vulnerability_scanner", {})
    )

    checks = vulnerability.get("checks", {})

    if isinstance(checks, dict):
        xss_results = checks.get("xss_reflection", [])

        if isinstance(xss_results, list):
            for item in xss_results:
                if not isinstance(item, dict):
                    continue

                if item.get("status") != "POTENTIAL":
                    continue

                parameter = _normalize_text(
                    item.get("parameter"),
                    "unknown"
                )

                contexts = item.get("reflection_contexts", [])
                if not isinstance(contexts, list):
                    contexts = []

                contexts = [
                    value.strip()
                    for value in contexts
                    if isinstance(value, str) and value.strip()
                ]

                context_text = (
                    ", ".join(contexts)
                    if contexts
                    else "unknown"
                )

                add_finding(
                    findings,
                    f"Potential reflected XSS indicator: {parameter}",
                    "LOW",
                    "Web Application Security",
                    (
                        f"Parameter: {parameter}. "
                        f"HTML context: {context_text}. "
                        f"{_normalize_text(item.get('evidence'))}"
                    ),
                    (
                        "Manually inspect the response context and "
                        "verify whether user-controlled input is "
                        "properly encoded before treating this as XSS."
                    ),
                    confidence="LOW",
                    target=target,
                    source="web_vulnerability_scanner",
                    validation_status="POTENTIAL",
                    reliability="MEDIUM",
                    http_method=item.get("http_method"),
                    http_status=item.get("http_status"),
                    url=item.get("url"),
                    technical_context=item.get("technical_context"),
                )

        sql_results = checks.get("sql_error_signatures", [])

        if isinstance(sql_results, list):
            for item in sql_results:
                if not isinstance(item, dict):
                    continue

                if item.get("status") != "POTENTIAL":
                    continue

                parameter = _normalize_text(
                    item.get("parameter"),
                    "unknown"
                )

                signatures = item.get("matched_signatures", [])
                signature_text = ", ".join(
                    str(value) for value in signatures
                    if isinstance(value, str)
                )

                add_finding(
                    findings,
                    f"Potential SQL error disclosure: {parameter}",
                    "LOW",
                    "Web Application Security",
                    (
                        f"Parameter: {parameter}. "
                        f"Matched signatures: {signature_text}"
                    ),
                    (
                        "Review server-side query handling and use "
                        "parameterized queries. Confirm the behavior "
                        "manually before classifying it as SQL injection."
                    ),
                    confidence="LOW",
                    target=target,
                    source="web_vulnerability_scanner",
                    validation_status="POTENTIAL",
                    reliability="MEDIUM",
                    http_method=item.get("http_method"),
                    http_status=item.get("http_status"),
                    url=item.get("url"),
                    technical_context=item.get("technical_context"),
                )

    # POST form and JSON vulnerability indicators
    post_check_groups = (
        ("post_xss_reflection", "POST reflected XSS indicator"),
        ("post_sql_error_signatures", "POST SQL error disclosure"),
    )

    if isinstance(checks, dict):
        for check_name, finding_label in post_check_groups:
            results = checks.get(check_name, [])

            if not isinstance(results, list):
                continue

            for item in results:
                if not isinstance(item, dict):
                    continue

                if item.get("status") != "POTENTIAL":
                    continue

                parameter = _normalize_text(
                    item.get("parameter"),
                    "unknown",
                )

                if check_name == "post_xss_reflection":
                    contexts = item.get("reflection_contexts", [])

                    if not isinstance(contexts, list):
                        contexts = []

                    contexts = [
                        value.strip()
                        for value in contexts
                        if isinstance(value, str) and value.strip()
                    ]

                    context_text = (
                        ", ".join(contexts)
                        if contexts
                        else "unknown"
                    )

                    evidence_text = (
                        f"HTTP method: POST. Parameter: {parameter}. "
                        f"HTML context: {context_text}. "
                        f"{_normalize_text(item.get('evidence'))}"
                    )

                    recommendation = (
                        "Inspect the POST response and verify context-aware "
                        "output encoding. A reflected marker alone does not "
                        "confirm executable XSS."
                    )

                else:
                    signatures = item.get("matched_signatures", [])

                    if not isinstance(signatures, list):
                        signatures = []

                    signature_text = ", ".join(
                        value for value in signatures
                        if isinstance(value, str)
                    )

                    evidence_text = (
                        f"HTTP method: POST. Parameter: {parameter}. "
                        f"Matched signatures: {signature_text}"
                    )

                    recommendation = (
                        "Review server-side query handling and use "
                        "parameterized queries. Confirm the database "
                        "behavior manually before classifying this "
                        "as SQL injection."
                    )

                add_finding(
                    findings,
                    f"Potential {finding_label}: {parameter}",
                    "LOW",
                    "Web Application Security",
                    evidence_text,
                    recommendation,
                    confidence="LOW",
                    target=target,
                    source="web_vulnerability_scanner",
                    validation_status="POTENTIAL",
                    reliability="MEDIUM",
                    http_method=item.get("http_method"),
                    http_status=item.get("http_status"),
                    url=item.get("url"),
                    technical_context=item.get("technical_context"),
                )

    tls = get_result(
        modules.get("ssl_tls_intelligence", {})
    )

    certificate = tls.get("certificate", {})
    connection = tls.get("connection", {})

    if isinstance(certificate, dict):
        if certificate.get("currently_valid") is False:
            add_finding(
                findings,
                "TLS certificate is not currently valid",
                "HIGH",
                "TLS Certificate",
                "The certificate validity check returned false.",
                "Check the certificate dates and renew or replace it.",
                "HIGH",
                target,
                source="ssl_tls_intelligence",
            )

    if isinstance(connection, dict):
        version = connection.get("tls_version")

        if version in ("TLSv1", "TLSv1.0", "TLSv1.1"):
            add_finding(
                findings,
                "Deprecated TLS protocol version",
                "HIGH",
                "TLS Configuration",
                f"The server negotiated {version}.",
                (
                    "Disable deprecated TLS versions "
                    "and use TLS 1.2 or TLS 1.3."
                ),
                "HIGH",
                target,
                source="ssl_tls_intelligence",
            )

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
            (
                "If this domain sends email, "
                "publish and validate an SPF record."
            ),
            "MEDIUM",
            target,
            source="email_security_intelligence",
        )

    if isinstance(dmarc, dict) and dmarc.get("found") is False:
        add_finding(
            findings,
            "DMARC record not found",
            "INFO",
            "Email Security",
            "No DMARC record was returned by the DNS lookup.",
            "If this domain sends email, consider deploying DMARC.",
            "MEDIUM",
            target,
            source="email_security_intelligence",
        )

    if isinstance(dmarc, dict) and dmarc.get("found"):
        policy = dmarc.get("policy", "")

        if isinstance(policy, str) and policy.lower() == "none":
            add_finding(
                findings,
                "DMARC is in monitoring mode",
                "LOW",
                "Email Security",
                "The DMARC policy is p=none.",
                (
                    "Review DMARC reports and consider a stronger "
                    "policy after validating legitimate mail sources."
                ),
                "HIGH",
                target,
                source="email_security_intelligence",
            )

    if isinstance(mx, dict) and mx.get("found") is False:
        add_finding(
            findings,
            "MX record not found",
            "INFO",
            "Email Infrastructure",
            "No MX record was returned by the DNS lookup.",
            (
                "If the domain should receive email, "
                "verify its MX configuration."
            ),
            "MEDIUM",
            target,
            source="email_security_intelligence",
        )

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
                "Review the module error and repeat the analysis.",
                "HIGH",
                target,
                source=module_name,
            )

    return findings


def build_analysis(modules):
    findings = analyze_findings(modules)
    risk = calculate_findings_risk(findings)

    for finding in findings:
        evidence_items = finding.get("evidence_items", [])

        assessments = [
            assess_evidence_confidence(item)
            for item in evidence_items
            if isinstance(item, dict)
        ]

        if not assessments:
            finding["evidence_confidence"] = "LOW"
            finding["evidence_confidence_score"] = 1
            finding["evidence_assessments"] = []
            continue

        best_assessment = max(
            assessments,
            key=lambda item: item["confidence_score"],
        )

        finding["evidence_confidence"] = best_assessment["confidence"]
        finding["evidence_confidence_score"] = best_assessment["confidence_score"]
        finding["evidence_assessments"] = assessments

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "risk_assessment": risk,
    }

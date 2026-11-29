SEVERITY_WEIGHTS = {
    "INFO": 0,
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 25,
    "CRITICAL": 40,
}

RISK_THRESHOLDS = {
    "CRITICAL": 75,
    "HIGH": 50,
    "MEDIUM": 25,
    "LOW": 1,
}


def get_risk_level(score):
    if score >= RISK_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    if score >= RISK_THRESHOLDS["HIGH"]:
        return "HIGH"
    if score >= RISK_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    if score >= RISK_THRESHOLDS["LOW"]:
        return "LOW"
    return "INFO"


def calculate_risk_score(
    score,
    method="Cyberwolf shared heuristic risk engine.",
    finding_count=0,
    severity_counts=None,
):
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise TypeError("Risk score must be numeric.")

    score = max(0, min(100, int(score)))

    if severity_counts is None:
        severity_counts = {
            severity: 0 for severity in SEVERITY_WEIGHTS
        }

    return {
        "score": score,
        "level": get_risk_level(score),
        "finding_count": finding_count,
        "severity_counts": severity_counts,
        "method": method,
    }


def calculate_findings_risk(findings):
    if not isinstance(findings, (list, tuple)):
        raise TypeError("Findings must be a list or tuple.")

    score = 0
    counts = {
        severity: 0 for severity in SEVERITY_WEIGHTS
    }

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        severity = finding.get("severity", "INFO")

        if not isinstance(severity, str):
            severity = "INFO"

        severity = severity.upper()

        if severity not in SEVERITY_WEIGHTS:
            severity = "INFO"

        counts[severity] += 1
        score += SEVERITY_WEIGHTS[severity]

    return calculate_risk_score(
        score=score,
        method=(
            "Shared heuristic risk engine; "
            "weighted severity-based finding count. "
            "Not a validated security score."
        ),
        finding_count=len(findings),
        severity_counts=counts,
    )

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
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise TypeError("Risk score must be numeric.")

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

    if not isinstance(finding_count, int) or isinstance(finding_count, bool):
        raise TypeError("Finding count must be an integer.")

    if finding_count < 0:
        raise ValueError("Finding count cannot be negative.")

    score = max(0, min(100, int(score)))

    if severity_counts is None:
        severity_counts = {
            severity: 0 for severity in SEVERITY_WEIGHTS
        }
    elif not isinstance(severity_counts, dict):
        raise TypeError("Severity counts must be a dictionary.")

    normalized_counts = {
        severity: 0 for severity in SEVERITY_WEIGHTS
    }

    for severity, count in severity_counts.items():
        if severity not in SEVERITY_WEIGHTS:
            continue
        if not isinstance(count, int) or isinstance(count, bool):
            raise TypeError("Severity counts must be integers.")
        if count < 0:
            raise ValueError("Severity counts cannot be negative.")

        normalized_counts[severity] = count

    return {
        "score": score,
        "level": get_risk_level(score),
        "finding_count": finding_count,
        "severity_counts": normalized_counts,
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

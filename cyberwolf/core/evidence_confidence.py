CONFIDENCE_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
}


CONFIDENCE_MATRIX = {
    ("CONFIRMED", "HIGH"): "HIGH",
    ("CONFIRMED", "MEDIUM"): "HIGH",
    ("CONFIRMED", "LOW"): "MEDIUM",

    ("POTENTIAL", "HIGH"): "MEDIUM",
    ("POTENTIAL", "MEDIUM"): "MEDIUM",
    ("POTENTIAL", "LOW"): "LOW",

    ("UNVERIFIED", "HIGH"): "LOW",
    ("UNVERIFIED", "MEDIUM"): "LOW",
    ("UNVERIFIED", "LOW"): "LOW",
}


def assess_evidence_confidence(evidence):
    """
    Assess evidence confidence without changing vulnerability risk.

    Returns a confidence level and the factors used in the assessment.
    """

    if not isinstance(evidence, dict):
        raise TypeError("evidence must be a dictionary")

    validation_status = evidence.get(
        "validation_status",
        "UNVERIFIED",
    )

    reliability = evidence.get(
        "reliability",
        "MEDIUM",
    )

    if not isinstance(validation_status, str):
        validation_status = "UNVERIFIED"

    if not isinstance(reliability, str):
        reliability = "MEDIUM"

    validation_status = validation_status.strip().upper()
    reliability = reliability.strip().upper()

    if validation_status not in {
        "UNVERIFIED",
        "POTENTIAL",
        "CONFIRMED",
    }:
        validation_status = "UNVERIFIED"

    if reliability not in {
        "LOW",
        "MEDIUM",
        "HIGH",
    }:
        reliability = "MEDIUM"

    confidence = CONFIDENCE_MATRIX[
        (validation_status, reliability)
    ]

    return {
        "confidence": confidence,
        "validation_status": validation_status,
        "reliability": reliability,
        "confidence_score": CONFIDENCE_LEVELS[confidence],
    }


def assess_findings_confidence(findings):
    """
    Assess confidence for all findings and return an aggregate summary.
    """

    if not isinstance(findings, list):
        raise TypeError("findings must be a list")

    assessed_findings = []
    confidence_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        evidence_items = finding.get("evidence_items", [])

        if not isinstance(evidence_items, list):
            evidence_items = []

        evidence_assessments = [
            assess_evidence_confidence(item)
            for item in evidence_items
            if isinstance(item, dict)
        ]

        if not evidence_assessments:
            confidence = "LOW"
        else:
            confidence = max(
                evidence_assessments,
                key=lambda item: CONFIDENCE_LEVELS[
                    item["confidence"]
                ],
            )["confidence"]

        confidence_counts[confidence] += 1

        assessed_findings.append({
            "finding_id": finding.get("id"),
            "confidence": confidence,
            "evidence_count": len(evidence_assessments),
            "evidence_assessments": evidence_assessments,
        })

    return {
        "finding_count": len(assessed_findings),
        "confidence_counts": confidence_counts,
        "findings": assessed_findings,
    }

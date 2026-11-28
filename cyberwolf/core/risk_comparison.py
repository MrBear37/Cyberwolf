from collections import Counter
from datetime import datetime, timezone


def normalize_domain(report):
    target = report.get("target", {})
    return str(target.get("domain", "")).strip().lower().rstrip(".")


def get_findings(report):
    analysis = report.get("analysis", {})
    findings = analysis.get("findings", [])

    if not isinstance(findings, list):
        return []

    return [
        item for item in findings
        if isinstance(item, dict)
    ]


def finding_key(finding):
    title = str(finding.get("title", "")).strip().lower()
    category = str(finding.get("category", "")).strip().lower()

    return category, title


def finding_identity(finding):
    return (
        finding.get("category", "Unknown"),
        finding.get("title", "Unknown")
    )


def compare_reports(previous, current):
    previous_domain = normalize_domain(previous)
    current_domain = normalize_domain(current)

    if not previous_domain or not current_domain:
        raise ValueError("A report is missing its target domain.")

    if previous_domain != current_domain:
        raise ValueError(
            "Reports must belong to the same domain."
        )

    old_findings = get_findings(previous)
    new_findings = get_findings(current)

    old_counter = Counter(
        finding_key(item) for item in old_findings
    )

    new_counter = Counter(
        finding_key(item) for item in new_findings
    )

    old_lookup = {}
    new_lookup = {}

    for item in old_findings:
        old_lookup.setdefault(finding_key(item), []).append(item)

    for item in new_findings:
        new_lookup.setdefault(finding_key(item), []).append(item)

    resolved = []
    new_items = []
    ongoing = []

    all_keys = set(old_counter) | set(new_counter)

    for key in all_keys:
        old_count = old_counter[key]
        new_count = new_counter[key]

        if old_count > new_count:
            resolved.extend(
                old_lookup[key][new_count:old_count]
            )

        if new_count > old_count:
            new_items.extend(
                new_lookup[key][old_count:new_count]
            )

        shared_count = min(old_count, new_count)

        ongoing.extend(
            old_lookup[key][:shared_count]
        )

    old_risk = previous.get(
        "analysis", {}
    ).get("risk_assessment", {})

    new_risk = current.get(
        "analysis", {}
    ).get("risk_assessment", {})

    old_score = old_risk.get("score", 0)
    new_score = new_risk.get("score", 0)

    try:
        old_score = max(0, min(100, int(old_score)))
        new_score = max(0, min(100, int(new_score)))
    except (ValueError, TypeError):
        raise ValueError("A report contains an invalid risk score.")

    score_change = new_score - old_score

    if score_change < 0:
        trend = "IMPROVED"
    elif score_change > 0:
        trend = "WORSENED"
    else:
        trend = "UNCHANGED"

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domain": current_domain,
        "previous_scan": {
            "date": previous.get("created_at", "Unknown"),
            "score": old_score,
            "level": old_risk.get("level", "UNKNOWN"),
            "finding_count": len(old_findings)
        },
        "current_scan": {
            "date": current.get("created_at", "Unknown"),
            "score": new_score,
            "level": new_risk.get("level", "UNKNOWN"),
            "finding_count": len(new_findings)
        },
        "score_change": score_change,
        "trend": trend,
        "resolved_findings": resolved,
        "new_findings": new_items,
        "ongoing_findings": ongoing,
        "summary": {
            "resolved_count": len(resolved),
            "new_count": len(new_items),
            "ongoing_count": len(ongoing)
        },
        "method": (
            "Findings are matched by normalized title and category. "
            "Risk score is a heuristic indicator, not a validated "
            "security rating."
        )
    }

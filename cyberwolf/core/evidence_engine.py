from datetime import datetime, timezone
import hashlib


VALIDATION_ORDER = {
    "UNVERIFIED": 0,
    "POTENTIAL": 1,
    "CONFIRMED": 2,
}

RELIABILITY_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
}


def _normalize_level(value, allowed, default):
    if not isinstance(value, str):
        return default

    value = value.strip().upper()

    return value if value in allowed else default


def create_evidence(
    details,
    source="unknown",
    validation_status="UNVERIFIED",
    reliability="MEDIUM",
    observed_at=None,
):
    if not isinstance(details, str) or not details.strip():
        raise ValueError("Evidence details must be a non-empty string")

    if not isinstance(source, str) or not source.strip():
        source = "unknown"

    if observed_at is None:
        observed_at = datetime.now(timezone.utc).isoformat()

    if not isinstance(observed_at, str):
        raise TypeError("observed_at must be a string")

    return {
        "id": hashlib.sha256(
            f"{source.casefold()}|{details.casefold()}".encode("utf-8")
        ).hexdigest()[:16].upper(),
        "source": source.strip(),
        "observed_at": observed_at,
        "details": details.strip(),
        "validation_status": _normalize_level(
            validation_status,
            VALIDATION_ORDER,
            "UNVERIFIED",
        ),
        "reliability": _normalize_level(
            reliability,
            RELIABILITY_ORDER,
            "MEDIUM",
        ),
    }


def merge_evidence(evidence_items, new_evidence):
    if not isinstance(evidence_items, list):
        raise TypeError("evidence_items must be a list")

    if not isinstance(new_evidence, dict):
        raise TypeError("new_evidence must be a dictionary")

    evidence = dict(new_evidence)

    for existing in evidence_items:
        if not isinstance(existing, dict):
            continue

        if existing.get("id") != evidence.get("id"):
            continue

        old_status = _normalize_level(
            existing.get("validation_status"),
            VALIDATION_ORDER,
            "UNVERIFIED",
        )

        new_status = _normalize_level(
            evidence.get("validation_status"),
            VALIDATION_ORDER,
            "UNVERIFIED",
        )

        old_reliability = _normalize_level(
            existing.get("reliability"),
            RELIABILITY_ORDER,
            "MEDIUM",
        )

        new_reliability = _normalize_level(
            evidence.get("reliability"),
            RELIABILITY_ORDER,
            "MEDIUM",
        )

        if VALIDATION_ORDER[new_status] > VALIDATION_ORDER[old_status]:
            existing["validation_status"] = new_status

        if RELIABILITY_ORDER[new_reliability] > RELIABILITY_ORDER[old_reliability]:
            existing["reliability"] = new_reliability

        existing["observed_at"] = evidence.get(
            "observed_at",
            existing.get("observed_at"),
        )

        return existing

    evidence_items.append(evidence)

    return evidence


def validate_evidence(evidence, validation_status, reliability=None):
    if not isinstance(evidence, dict):
        raise TypeError("evidence must be a dictionary")

    status = _normalize_level(
        validation_status,
        VALIDATION_ORDER,
        None,
    )

    if status is None:
        raise ValueError("Invalid validation status")

    evidence["validation_status"] = status

    if reliability is not None:
        level = _normalize_level(
            reliability,
            RELIABILITY_ORDER,
            None,
        )

        if level is None:
            raise ValueError("Invalid reliability level")

        evidence["reliability"] = level

    return evidence


import json
from pathlib import Path
from datetime import datetime, timezone

REPORT_DIR = Path("reports")


def calculate_risk(result):
    """
    Calculate a heuristic risk score.

    Higher score means higher risk.
    This is not a validated security rating.
    """
    if not isinstance(result, dict):
        raise TypeError("Scan result must be a dictionary.")

    score = 0

    if result.get("https") is False:
        score += 30

    missing_headers = result.get("missing_headers", [])

    if not isinstance(missing_headers, (list, tuple, set)):
        missing_headers = []

    score += len(missing_headers) * 10
    score = max(0, min(100, score))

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

    return {
        "score": score,
        "level": level,
        "method": (
            "Heuristic risk score based on HTTPS and "
            "missing HTTP security headers."
        )
    }


def save_report(result):
    REPORT_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S"
    )

    filename = REPORT_DIR / f"report_{timestamp}.json"

    report = {
        "tool": "Cyberwolf",
        "version": "0.2.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scan": result,
        "risk": calculate_risk(result)
    }

    with filename.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return filename, report["risk"]

import json

from pathlib import Path
from datetime import datetime, timezone

from cyberwolf.core.risk_engine import calculate_risk_score


REPORT_DIR = Path("reports")


def calculate_risk(result):
    """
    Legacy web risk calculation.

    Uses the shared risk-level engine.
    This is a heuristic, not a validated security rating.
    """
    if not isinstance(result, dict):
        raise TypeError("Scan result must be a dictionary.")

    score = 0

    if result.get("https") is False:
        score += 30

    missing_headers = result.get("missing_headers", [])

    if isinstance(missing_headers, (list, tuple, set)):
        score += len(missing_headers) * 10

    return calculate_risk_score(
        score=score,
        method=(
            "Shared heuristic risk engine; "
            "HTTPS and missing HTTP security headers."
        ),
    )


def save_report(result):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = REPORT_DIR / f"report_{timestamp}.json"

    report = {
        "tool": "Cyberwolf",
        "version": "0.2.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scan": result,
        "risk": calculate_risk(result),
    }

    with filename.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
        )

    return filename, report["risk"]

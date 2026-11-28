
import json
from pathlib import Path
from datetime import datetime, timezone

REPORT_DIR = Path("reports")

def calculate_risk(result):
    score = 100

    if not result.get("https"):
        score -= 20

    missing = result.get("missing_headers", [])
    score -= len(missing) * 10

    score = max(0, min(100, score))

    if score >= 80:
        level = "LOW"
    elif score >= 50:
        level = "MEDIUM"
    else:
        level = "HIGH"

    return {
        "score": score,
        "level": level
    }


def save_report(result):
    REPORT_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    filename = REPORT_DIR / f"report_{timestamp}.json"

    report = {
        "tool": "Cyberwolf",
        "version": "0.2.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scan": result,
        "risk": calculate_risk(result)
    }

    with filename.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return filename, report["risk"]

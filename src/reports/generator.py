import json
from pathlib import Path
from datetime import datetime, timezone


REPORT_DIR = Path(__file__).resolve().parents[2] / "reports"


def generateReport(alerts):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    filename = datetime.now().strftime("report_%Y%m%d_%H%M%S.json")
    reportPath = REPORT_DIR / filename

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_alerts": len(alerts),
        "alerts": alerts
    }

    with reportPath.open("w") as file:
        json.dump(report, file, indent=4)

    return reportPath
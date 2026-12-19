"""Guest probe. Read the same report as the dashboard, with no expected answers."""
import hashlib
import json
from pathlib import Path
import sys


def inspect_report(folder: Path) -> dict:
    from vsai.dashboard.results import read_result

    result = read_result(folder)
    info = result["result_info"]
    summary = info.get("summary", {})
    return dict(json_sha256=hashlib.sha256((folder / "latest_scan.json").read_bytes()).hexdigest(),
                markdown_sha256=hashlib.sha256((folder / "report.md").read_bytes()).hexdigest(),
                state=info["state"], limits=summary.get("limits"), action=summary.get("action"),
                findings=[[row["status"], row["evidence_ids"], row["claim"], row["additional_claims"]]
                          for row in result["findings"]])


if __name__ == "__main__":
    sys.path.insert(0, "/app")
    print("REVIEW " + json.dumps(inspect_report(Path("/case")), sort_keys=True, separators=(",", ":")))

"""Publish and read the product dashboard's report pair without changing historical reports."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path


def publish_result(report: Path, data: dict, *, ai_requested: bool, analysis_count: int) -> None:
    """Replace the pointer only after the Markdown and complete JSON are available."""
    document = {
        **data,
        "report_name": report.name,
        "report_sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
        "run_id": os.environ.get("VSAI_DASHBOARD_RUN_ID") or uuid.uuid4().hex,
        "ai_requested": ai_requested,
        "analysis_count": analysis_count,
    }
    encoded = json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False)
    tmp = tempfile.NamedTemporaryFile(dir=report.parent, delete=False, mode="w", encoding="utf-8")
    path = Path(tmp.name)
    try:
        with tmp:
            tmp.write(encoded)
        path.replace(report.parent / "latest_scan.json")
    finally:
        path.unlink(missing_ok=True)


def _empty(state: str) -> dict:
    return {"snapshots": [], "findings": [], "role_comparisons": [], "result_info": {"state": state}}


def read_result(folder: Path, phase: str = "idle", run_id: str | None = None) -> dict:
    """Keep a failed or unfinished attempt distinct from an earlier saved result."""
    if phase in {"running", "failed", "timeout"}:
        return _empty(phase)
    latest = folder / "latest_scan.json"
    if latest.is_symlink():
        return _empty("invalid")
    try:
        with latest.open("rb") as src:
            saved_at = datetime.fromtimestamp(os.fstat(src.fileno()).st_mtime, timezone.utc)
            data = json.load(src)
    except FileNotFoundError:
        return _empty("empty" if phase == "idle" else "unverified")
    except (OSError, ValueError, RecursionError):
        return _empty("invalid")
    if not isinstance(data, dict):
        return _empty("invalid")
    if phase == "finished" and (not run_id or data.get("run_id") != run_id):
        return _empty("unverified")
    for field in ("snapshots", "findings", "role_comparisons"):
        rows = data.get(field)
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            return _empty("invalid")

    # Legacy reports lack a digest. Only show them as previously saved data.
    if phase == "finished" or "report_sha256" in data or "run_id" in data:
        name = data.get("report_name")
        if not isinstance(name, str) or Path(name).name != name or not name.endswith(".md"):
            return _empty("invalid")
        report = folder / name
        try:
            if (report.is_symlink() or not report.is_file() or
                    hashlib.sha256(report.read_bytes()).hexdigest() != data.get("report_sha256")):
                return _empty("unverified")
        except OSError:
            return _empty("unverified")
    info = {"state": "current" if phase == "finished" else "saved",
            "saved_at": saved_at.isoformat()}
    if not any(isinstance(s.get("url"), str) and s["url"].strip()
               and type(s.get("status_code")) is int and 100 <= s["status_code"] <= 599
               and not s.get("is_soft_404") for s in data["snapshots"]):
        info["state"] = "no_data"
    data["result_info"] = info
    return data

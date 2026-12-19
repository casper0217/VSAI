"""Publish and read the product dashboard's report pair without changing historical reports."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from vsai.core.finding_groups import HEADING, finding_section, group_indices
from vsai.core.report_references import HEADING as REFERENCE_HEADING, ReferenceReport
from vsai.core.report_summary import describe_result, usable_page


def _matches_summary(document: dict, markdown: bytes) -> bool:
    # Match only the opening blocks. Later page content is untrusted.
    heading, _, body = markdown.replace(b"\r\n", b"\n").partition(b"\n\n")
    if "report_counts" in document:
        summary = describe_result(document).markdown().encode() + b"\n\n"
        if not heading.startswith(b"# ") or not body.startswith(summary):
            return False
        body = body[len(summary):]
    elif body.startswith("## 한눈에 보는 점검 결과".encode()):
        return False
    if "references" in document:
        section = ReferenceReport.checked(document).markdown().encode() + b"\n\n"
        if not body.startswith(section):
            return False
        body = body[len(section):]
    elif body.startswith(REFERENCE_HEADING.encode()):
        return False
    if body.startswith(HEADING.encode()):
        expected = finding_section(document["findings"]).encode() + b"\n\n"
        return body.startswith(expected)
    # Older reports did not include the grouped section.
    return "finding_format" not in document


def publish_result(report: Path, data: dict, *, ai_requested: bool, analysis_count: int) -> None:
    """Replace the pointer only after the Markdown and complete JSON are available."""
    markdown = report.read_bytes()
    document = {
        **data,
        "report_name": report.name,
        "report_sha256": hashlib.sha256(markdown).hexdigest(),
        "run_id": os.environ.get("VSAI_DASHBOARD_RUN_ID") or uuid.uuid4().hex,
        "ai_requested": ai_requested,
        "analysis_count": analysis_count,
    }
    if "report_counts" in data:
        document["finding_format"] = 1
    if not _matches_summary(document, markdown):
        raise ValueError("Report summary differs from the recorded counts")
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

    try:
        groups = group_indices(data["findings"])
    except ValueError:
        return _empty("invalid")

    # Legacy reports lack a digest. Only show them as previously saved data.
    if phase == "finished" or any(k in data for k in ("report_sha256", "run_id", "report_counts", "references")):
        name = data.get("report_name")
        if not isinstance(name, str) or Path(name).name != name or not name.endswith(".md"):
            return _empty("invalid")
        report = folder / name
        try:
            if report.is_symlink() or not report.is_file():
                return _empty("unverified")
            markdown = report.read_bytes()
            if hashlib.sha256(markdown).hexdigest() != data.get("report_sha256"):
                return _empty("unverified")
            if not _matches_summary(data, markdown):
                return _empty("unverified")
        except (OSError, ValueError):
            return _empty("unverified")
    info = {"finding_groups": groups, "state": "current" if phase == "finished" else "saved",
            "saved_at": saved_at.isoformat(), "summary": asdict(describe_result(data))}
    if "references" in data:
        info["references"] = ReferenceReport.checked(data).display()
    if not any(map(usable_page, data["snapshots"])):
        info["state"] = "no_data"
    data["result_info"] = info
    return data

"""Shared execution records for local observation reports. No network or model calls."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from vsai.web.report_evidence import ReportEvidenceError, verify_har, verify_local

DEFAULT_RUNS_ROOT = Path("reports/runs")


@dataclass(frozen=True)
class ReportFormat:
    kind: str
    prefix: str
    result: str
    markdown: str
    attachments: tuple[str, ...]

    @property
    def artifacts(self) -> tuple[str, ...]:
        return ("manifest.json", self.result, self.markdown, *self.attachments)


HAR_REPORT = ReportFormat(
    "v43_track_a_har_offline_workflow_report", "har_workflow_v43",
    "workflow_report.json", "workflow_report.md", ("normalized_bundle.json",),
)
LOCAL_REPORT = ReportFormat(
    "v43_stack_a_normal_business_pilot", "stack_a_v43_normal_pilot",
    "result.json", "report.md", ("sanitized_observation_bundles.json", "sanitized_audit_correlation.json"),
)
VM_REPORT = ReportFormat(
    "stack_a_vm_record_review", "vm_review", "result.json", "report.md", ("vm_evidence.json",),
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ReportRun:
    format: ReportFormat
    run_id: str
    directory: Path | None
    started_at_utc: str

    def manifest(self, generated_at: str) -> dict:
        return {
            "run_id": self.run_id,
            "kind": self.format.kind,
            "created_at_utc": generated_at,
            "artifacts": list(self.format.artifacts),
            "result_file": self.format.result,
            "report_file": self.format.markdown,
        }

    def _status(self, state: str, *, artifact_sha256: dict[str, str] | None = None) -> None:
        assert self.directory is not None
        data = {
            "run_id": self.run_id, "kind": self.format.kind, "status": state,
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": None if state == "running" else utc_now(),
        }
        if artifact_sha256 is not None:
            data["artifact_sha256"] = artifact_sha256
        # Readers always see a complete JSON object, even during a transition.
        if self.directory.is_symlink():
            raise OSError("Linked report directory")
        root = self.directory.parent.resolve(strict=True) / self.directory.name
        dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        tmp = f".status-{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(data, stream, indent=2)
                os.replace(tmp, "run_status.json", src_dir_fd=dfd, dst_dir_fd=dfd)
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(tmp, dir_fd=dfd)
        finally:
            os.close(dfd)


def _unique_object(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return obj


def _reject_constant(_: str) -> None:
    raise ValueError("Non-finite number")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Non-finite number")
    return value


def _parse(data: bytes, *, as_list: bool = False):
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_constant=_reject_constant, parse_float=_finite_float)
    except (ValueError, RecursionError):
        raise ReportEvidenceError("Invalid report JSON") from None
    if not isinstance(value, list if as_list else dict):
        raise ReportEvidenceError("Invalid report object")
    return value


def _checked_result(directory: Path, layout: ReportFormat, run_id: str) -> tuple[dict, dict[str, str]]:
    if directory.is_symlink():
        raise ValueError("Linked report directory")
    documents, digests = {}, {}
    for name in layout.artifacts:
        path = directory / name
        if not path.is_file() or path.is_symlink():
            raise RuntimeError("Incomplete report artifacts")
        data = path.read_bytes()
        digests[name] = hashlib.sha256(data).hexdigest()
        if name != layout.markdown:
            documents[name] = _parse(data, as_list=name == "sanitized_observation_bundles.json")
        elif layout in (LOCAL_REPORT, VM_REPORT):
            documents[name] = data
    manifest = documents["manifest.json"]
    if (manifest.get("run_id") != run_id or manifest.get("kind") != layout.kind
            or manifest.get("artifacts") != list(layout.artifacts)
            or manifest.get("result_file") != layout.result
            or manifest.get("report_file") != layout.markdown):
        raise ValueError("Report manifest mismatch")
    result = documents[layout.result]
    if result.get("run_id") != run_id:
        raise ValueError("Report identity mismatch")
    try:
        if layout == HAR_REPORT:
            verify_har(result, manifest, documents["normalized_bundle.json"])
        elif layout == LOCAL_REPORT:
            verify_local(result, documents["sanitized_observation_bundles.json"],
                         documents["sanitized_audit_correlation.json"], manifest, documents[layout.markdown])
        elif layout == VM_REPORT:
            from vsai.web.vm_report import verify_saved
            verify_saved(manifest, result, documents["vm_evidence.json"], digests["vm_evidence.json"],
                         documents[layout.markdown])
        else:
            raise ValueError("Unknown report format")
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError, OverflowError):
        # Never echo validation input (which can include observation data).
        raise ReportEvidenceError("Report evidence or count mismatch") from None
    return result, digests


def load_report_with_digest(directory: str | Path) -> tuple[ReportFormat, dict, str]:
    """Return the digest of the exact result bytes checked against the saved observations."""
    folder = Path(directory)
    if folder.is_symlink():
        raise ValueError("Linked report directory")
    path = folder / "run_status.json"
    if path.is_symlink():
        raise ValueError("Unexpected report link")
    status = _parse(path.read_bytes())
    if status.get("status") != "completed":
        raise RuntimeError("Report run is not complete")
    for layout in (LOCAL_REPORT, HAR_REPORT, VM_REPORT):
        if status.get("kind") == layout.kind and isinstance(status.get("run_id"), str):
            result, digests = _checked_result(folder, layout, status["run_id"])
            if status.get("artifact_sha256") != digests:
                raise ReportEvidenceError("Report artifact digest missing or mismatched")
            return layout, result, digests[layout.result]
    raise ValueError("Unknown report format or missing run_id")


def load_report(directory: str | Path) -> tuple[ReportFormat, dict]:
    layout, result, _ = load_report_with_digest(directory)
    return layout, result


def load_run_result(directory: str | Path) -> dict:
    """Read a supported report without trusting paths supplied by the manifest."""
    return load_report(directory)[1]


@contextmanager
def record_run(
    layout: ReportFormat, *, run_id: str | None = None,
    runs_root: str | Path | None = None, output_dir: str | Path | None = None,
) -> Iterator[ReportRun]:
    """Reserve a fresh directory, or stay in memory when neither path is set."""
    if runs_root is not None and output_dir is not None:
        raise ValueError("Choose either runs_root or output_dir")
    now = datetime.now(timezone.utc)
    if run_id is None:
        run_id = f"{layout.prefix}_{now:%Y%m%dT%H%M%SZ}_{uuid.uuid4().hex[:6]}"
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", run_id):
        raise ValueError("Invalid run_id")
    directory = Path(output_dir) if output_dir is not None else None
    if runs_root is not None:
        directory = Path(runs_root) / run_id
    run = ReportRun(layout, run_id, directory, now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    if directory is None:
        yield run
        return

    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        run._status("running")
        yield run
        _, digests = _checked_result(directory, layout, run_id)
        # A saved result can legitimately describe a failed business check.
        run._status("completed", artifact_sha256=digests)
    except BaseException as exc:
        with suppress(OSError):  # A storage failure must not hide the original exception.
            run._status("interrupted" if isinstance(exc, (KeyboardInterrupt, SystemExit)) else "failed")
        raise


def publish_artifacts(directory: Path, files: dict[str, str]) -> None:
    """Create private files exclusively. Publish the complete manifest last."""
    if "manifest.json" not in files or any(
        not isinstance(name, str) or not name or name in (".", "..", "run_status.json")
        or "/" in name or "\\" in name or "\x00" in name for name in files
    ):
        raise ValueError("Invalid report filenames")
    if directory.is_symlink():
        raise ValueError("Linked report directory")
    # Pin the same directory for creation, publication, and rollback, even if
    # its name is subsequently replaced. Do not follow links at the final hop.
    root = directory.parent.resolve(strict=True) / directory.name
    dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created: list[str] = []
    try:
        staging = f".manifest-{uuid.uuid4().hex}.tmp"
        for name, content in files.items():
            if name == "manifest.json":
                continue
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
            created.append(name)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
        fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
        created.append(staging)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(files["manifest.json"])
        os.link(staging, "manifest.json", src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
    except BaseException:
        for name in reversed(created):
            with suppress(FileNotFoundError):
                os.unlink(name, dir_fd=dfd)
        raise
    else:
        os.unlink(staging, dir_fd=dfd)
    finally:
        os.close(dfd)

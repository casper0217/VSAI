"""Shared execution records for local observation reports. No network or model calls."""
from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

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

    def _status(self, state: str) -> None:
        assert self.directory is not None
        data = {
            "run_id": self.run_id, "kind": self.format.kind, "status": state,
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": None if state == "running" else utc_now(),
        }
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


def _read_object(path: Path) -> dict:
    if path.is_symlink():
        raise ValueError("Unexpected report link")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Invalid report object")
    return value


def _checked_result(directory: Path, layout: ReportFormat, run_id: str) -> dict:
    if directory.is_symlink():
        raise ValueError("Linked report directory")
    paths = [directory / name for name in layout.artifacts]
    if not all(p.is_file() and not p.is_symlink() for p in paths):
        raise RuntimeError("Incomplete report artifacts")
    manifest = _read_object(directory / "manifest.json")
    if (manifest.get("run_id") != run_id or manifest.get("kind") != layout.kind
            or manifest.get("artifacts") != list(layout.artifacts)
            or manifest.get("result_file") != layout.result
            or manifest.get("report_file") != layout.markdown):
        raise ValueError("Report manifest mismatch")
    result = _read_object(directory / layout.result)
    if result.get("run_id") != run_id:
        raise ValueError("Report identity mismatch")
    return result


def load_report(directory: str | Path) -> tuple[ReportFormat, dict]:
    """Return the checked layout and its result from a single status read."""
    folder = Path(directory)
    if folder.is_symlink():
        raise ValueError("Linked report directory")
    status = _read_object(folder / "run_status.json")
    if status.get("status") != "completed":
        raise RuntimeError("Report run is not complete")
    for layout in (LOCAL_REPORT, HAR_REPORT):
        if status.get("kind") == layout.kind and isinstance(status.get("run_id"), str):
            return layout, _checked_result(folder, layout, status["run_id"])
    raise ValueError("Unknown report format or missing run_id")


def load_run_result(directory: str | Path) -> dict:
    """Read either report layout without trusting paths supplied by the manifest."""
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
        _checked_result(directory, layout, run_id)
        # A saved result can legitimately describe a failed business check.
        run._status("completed")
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

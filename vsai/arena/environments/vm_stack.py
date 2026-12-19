"""Host-side acceptance checks for one fixed Stack A workflow on a disposable disk."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess

from .vm_runtime import stage_python

AUDIT_SCHEMA = "request-v1"
_PHASES = ("ready", "change", "verify", "repeat", "verify")
_IMAGES = ("baseline", "change", "restored", "repeat", None)
_FILES = ("web/observation_model.py", "arena/environments/stack_contracts.py",
          "arena/environments/stack_a/backend.py", "arena/environments/stack_a/blueprint.py",
          "arena/environments/stack_a/common_runtime.py", "arena/environments/stack_a/database.py")


def stage(tree: Path) -> None:
    stage_python(tree, libraries=("libsqlite3.so.0", "libssl.so.3"),
                 packages=("asyncio", "concurrent", "http", "logging", "multiprocessing", "sqlite3", "xml"),
                 extensions=("_asyncio", "_interpreters", "_multiprocessing", "_queue", "_sqlite3", "_ssl"),
                 distributions=("annotated_doc", "anyio", "click", "fastapi", "h11", "httpx", "httpcore",
                                "idna", "sniffio", "starlette", "uvicorn", "certifi", "opentelemetry-api"))
    # Namespace packages avoid broad application imports and unrelated research modules.
    for name in _FILES:
        target = tree / "app/vsai" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[2] / name, target)
    shutil.copyfile(Path(__file__).with_name("vm_stack_guest.py"), tree / "stack.py")
    (tree / "state").mkdir()
    (tree / "tmp").mkdir()


def _run(root: Path, args: list[str]) -> None:
    subprocess.run(args, check=True, cwd=root, timeout=15, stdin=subprocess.DEVNULL,
                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def create_disk(root: Path) -> None:
    # Only a new regular file in the per-run directory. No host mounts or privileged devices.
    with (root / "empty.raw").open("xb") as disk:
        disk.truncate(16 * 1024 * 1024)
    _run(root, ["/usr/sbin/mkfs.ext4", "-q", "-E", "lazy_itable_init=0,lazy_journal_init=0", "empty.raw"])
    _run(root, ["qemu-img", "convert", "-f", "raw", "-O", "qcow2", "empty.raw", "state.qcow2"])


class WorkflowMismatch(ValueError):
    """The selected item or database state does not match the workflow."""


def check_response(line: bytes, phase: str, previous: list[dict], *, browser: bool = False) -> dict:
    if not line.startswith(b"STACK ") or len(previous) >= len(_PHASES) or phase != _PHASES[len(previous)]:
        raise RuntimeError("Unexpected workflow step")
    record = json.loads(line[6:])
    if not isinstance(record, dict):
        raise ValueError("Invalid response")
    item, digest = record.get("item"), record.get("sha256")
    if (type(item) is not int or item <= 0 or not isinstance(digest, str)
            or not re.fullmatch("[a-f0-9]{64}", digest)):
        raise WorkflowMismatch("Invalid workflow identifiers")
    changed = phase in ("change", "repeat")
    if previous:
        restored = digest == previous[0]["sha256"]
        if item != previous[0]["item"] or restored == changed:
            raise WorkflowMismatch("Unexpected database state or item")
    expected = []
    if changed:
        expected = [[phase + "-login", 200, None, None], [phase + "-before", 200, item, "open"],
                    [phase + "-update", 200, item, "in_progress"], [phase + "-after", 200, item, "in_progress"]]
    canonical = dict(item=item, responses=expected, sha256=digest)
    if browser and changed:
        from .vm_browser import validate
        validate(record, phase)
        canonical = record
    if line != b"STACK " + json.dumps(canonical, separators=(",", ":")).encode():
        raise ValueError("Unexpected HTTP response sequence")
    return dict(phase=phase, **canonical)


def check_saved_audit(record: dict, entries: list) -> None:
    """Match independent SQLite projections to already validated observations."""
    if not isinstance(entries, list) or any(
        not isinstance(entry, list) or len(entry) != 5 or type(entry[4]) is not int
        or not all(isinstance(field, str) for field in entry[:4]) for entry in entries
    ):
        raise ValueError("Malformed audit projection")
    events = [tuple(entry) for entry in entries]
    if "ui" in record:
        from .vm_browser import check_audit
        check_audit(events, "owner", record["responses"])
        return
    # The server-only observations contain IDs and codes. Method and path come from the workflow.
    route = f"/api/work-items/{record['item']}"
    requests = [("anonymous", "POST", "/api/auth/login"), ("owner", "GET", route),
                ("owner", "PATCH", route), ("owner", "GET", route)]
    expected = [(response[0], actor, method, target, response[1])
                for response, (actor, method, target) in zip(record["responses"], requests)]
    count = 4 if record["phase"] in ("change", "repeat") else 0
    if events != expected or len(events) != count or len(record["responses"]) != count:
        raise ValueError("HTTP and audit history differ")


def _project_audit(events: list, owner: str) -> list:
    # Login sets the cookie on its response. Do not serialize the account, cookie or body.
    if not owner or owner == "anonymous":
        raise ValueError("Ambiguous audit owner")
    entries = []
    for rid, actor, method, path, status in events:
        if actor not in ("anonymous", owner):
            raise ValueError("Unexpected audit actor")
        entries.append([rid, "owner" if actor == owner else "anonymous", method, path, status])
    return entries


def _inspect(path: Path, record: dict) -> tuple[dict, tuple]:
    if hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
        raise ValueError("Guest and extracted database digests differ")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite integrity check failed")
        item, phase = record["item"], record["phase"]
        changed = phase in ("change", "repeat")
        row = db.execute("SELECT owner_role_id,status FROM work_items WHERE item_id=?", (item,)).fetchone()
        if not row or row[1] != ("in_progress" if changed else "open"):
            raise ValueError("Saved status does not match HTTP result")
        sessions = db.execute("SELECT role_id FROM sessions").fetchall()
        if sessions != ([(row[0],)] if changed else []):
            raise ValueError("Unexpected session state")
        events = db.execute("SELECT request_id,actor_role_id,method,path,status_code FROM audit_events "
                            "ORDER BY event_seq").fetchall()
        entries = _project_audit(events, row[0])
        check_saved_audit(record, entries)
        # Only the selected item's status and update time may change. Keep the other data local.
        stable = (
            db.execute("SELECT * FROM users ORDER BY role_id").fetchall(),
            db.execute("SELECT * FROM team_notices ORDER BY notice_id").fetchall(),
            db.execute("SELECT * FROM work_items WHERE item_id != ? ORDER BY item_id", (item,)).fetchall(),
            db.execute("SELECT synthetic_resource_id,title,description,scope,owner_role_id,team_id "
                       "FROM work_items WHERE item_id=?", (item,)).fetchone(),
        )
        return dict(status=row[1], audit_count=len(events), session_count=len(sessions), audit_events=entries), stable


def inspect_disk(root: Path, records: list[dict]) -> None:
    """Read the saved snapshots and final active disk independently after QEMU exits."""
    if tuple(record["phase"] for record in records) != _PHASES:
        raise ValueError("Incomplete workflow")
    baseline = None
    for index, (name, record) in enumerate(zip(_IMAGES, records)):
        raw, db = f"disk-{index}.raw", f"check-{index}.db"
        snapshot = ["-l", name] if name else []
        _run(root, ["qemu-img", "convert", "-f", "qcow2", "-O", "raw", *snapshot, "state.qcow2", raw])
        _run(root, ["/usr/sbin/debugfs", "-R", f"dump /app.db {db}", raw])
        counts, stable = _inspect(root / db, record)
        if index == 0:
            baseline = stable
        elif stable != baseline:
            raise ValueError("Unexpected changes outside the requested edit")
        record.update(counts)

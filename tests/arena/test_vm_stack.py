"""Offline controls for the fixed, guest-only Stack A workflow."""
from contextlib import closing
import hashlib
import json
import sqlite3
from unittest.mock import Mock

import pytest

from vsai.arena.environments import vm_check as vm, vm_stack as stack
from vsai.arena.environments.stack_a.blueprint import build_default_stack_a_blueprint
from vsai.arena.environments.stack_a.database import StackASqliteDatabaseAdapter

pytestmark = pytest.mark.fast


def observed(phase, item=7):
    changed = phase in ("change", "repeat")
    responses = [[phase + "-login", 200, None, None], [phase + "-before", 200, item, "open"],
                 [phase + "-update", 200, item, "in_progress"], [phase + "-after", 200, item, "in_progress"]]
    return dict(item=item, responses=responses if changed else [], sha256=("b" if changed else "a") * 64)


def packet(record):
    return b"STACK " + json.dumps(record, separators=(",", ":")).encode()


@pytest.mark.parametrize("fault", ["response", "status", "other", "sequence", "extra", "missing", "stale", "type"])
def test_wrong_response_cannot_pass(fault):
    ready = observed("ready")
    data = observed("change")
    if fault == "response":
        data["responses"][2][1] = 500
    elif fault == "status":
        data["responses"][3][3] = "open"
    elif fault == "other":
        data = observed("change", 8)
    elif fault == "sequence":
        data["responses"].reverse()
    elif fault == "extra":
        data["unknown"] = 0
    elif fault == "missing":
        data["responses"].pop()
    elif fault == "stale":
        data["sha256"] = ready["sha256"]
    else:
        data["item"] = True
    with pytest.raises(ValueError):
        stack.check_response(packet(data), "change", [ready])


def test_restore_requires_same_database_and_distinct_replay_ids():
    prev = [observed("ready"), observed("change")]
    with pytest.raises(ValueError):
        stack.check_response(packet({**observed("verify"), "sha256": "c"*64}), "verify", prev)
    prev.append(observed("verify"))
    with pytest.raises(ValueError):
        stack.check_response(packet(observed("change")), "repeat", prev)
    with pytest.raises(RuntimeError):
        stack.check_response(packet(observed("verify")), "verify", prev)


def seed(path, changed):
    StackASqliteDatabaseAdapter().initialize_and_seed(build_default_stack_a_blueprint(), str(path), 4301)
    with closing(sqlite3.connect(path)) as db:
        item, owner = db.execute("SELECT item_id,owner_role_id FROM work_items WHERE status='open' "
                                 "ORDER BY item_id LIMIT 1").fetchone()
        if changed:
            db.execute("UPDATE work_items SET status='in_progress' WHERE item_id=?", (item,))
            db.execute("INSERT INTO sessions VALUES ('local',?,'time')", (owner,))
            route = f"/api/work-items/{item}"
            for label, actor, method, target in [
                ("login", "anonymous", "POST", "/api/auth/login"), ("before", owner, "GET", route),
                ("update", owner, "PATCH", route), ("after", owner, "GET", route),
            ]:
                db.execute("INSERT INTO audit_events VALUES(NULL,?,?,?,?,200,'policy','time')",
                           ("change-" + label, actor, method, target))
            db.commit()
    phase = "change" if changed else "ready"
    return dict(phase=phase, **observed(phase, item))


def inspect(path, record):
    record["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return stack._inspect(path, record)


def test_only_status_and_timestamp_may_change(tmp_path):
    before, changed = tmp_path / "base.db", tmp_path / "change.db"
    empty, baseline = inspect(before, seed(before, False))
    record = seed(changed, True)
    counts, stable = inspect(changed, record)
    assert empty == dict(status="open", audit_count=0, session_count=0, audit_events=[])
    events = counts.pop("audit_events")
    route = f"/api/work-items/{record['item']}"
    assert events == [
        ["change-login", "anonymous", "POST", "/api/auth/login", 200],
        ["change-before", "owner", "GET", route, 200],
        ["change-update", "owner", "PATCH", route, 200],
        ["change-after", "owner", "GET", route, 200],
    ]
    assert counts == dict(status="in_progress", audit_count=4, session_count=1)
    assert baseline == stable
    with closing(sqlite3.connect(changed)) as db:
        db.execute("UPDATE work_items SET title='changed'")
        db.commit()
    with pytest.raises(ValueError, match="digests"):
        stack._inspect(changed, record)
    assert inspect(changed, record)[1] != baseline


@pytest.mark.parametrize("sql", [
    "UPDATE work_items SET status='open'",
    "DELETE FROM sessions",
    "UPDATE sessions SET role_id='other'",
    "DELETE FROM audit_events WHERE method='PATCH'",
    "UPDATE audit_events SET actor_role_id='anonymous' WHERE method='PATCH'",
    "UPDATE audit_events SET actor_role_id='other' WHERE method='POST'",
    "UPDATE audit_events SET path='/other' WHERE method='PATCH'",
    "UPDATE audit_events SET request_id='repeat-update' WHERE method='PATCH'",
    "UPDATE audit_events SET status_code=500 WHERE method='GET'",
    "UPDATE audit_events SET method='GET' WHERE method='PATCH'",
])
def test_http_success_cannot_override_persistence_or_audit_errors(tmp_path, sql):
    path = tmp_path / "case.db"
    record = seed(path, True)
    with closing(sqlite3.connect(path)) as db:
        db.execute(sql)
        db.commit()
    with pytest.raises(ValueError):
        inspect(path, record)


def test_complete_snapshot_order_and_final_active_disk(monkeypatch, tmp_path):
    phases = ["ready", "change", "verify", "repeat", "verify"]
    monitor, serial, process, console = Mock(), Mock(), Mock(), Mock()
    lines = []
    for phase in phases:
        marker = "MODIFIED" if phase in ("change", "repeat") else "BASELINE"
        lines.extend([f"VSAI {phase} 12345678-1234-1234-1234-123456789abc lo {marker} {marker}".encode(),
                      packet(observed(phase))])
    serial.read.side_effect = lines
    version = dict(major=10, minor=2, micro=1)
    replies = [{}, *([{}, {"running": False}, "", {}] * 6), {}]
    monitor.read.side_effect = [json.dumps({"QMP": {"version": {"qemu": version}}}),
                                *(json.dumps({"return": reply}) for reply in replies)]
    monkeypatch.setattr(vm, "_Lines", Mock(side_effect=[monitor, serial]))
    process.wait.return_value = 0
    run = vm._exercise(process, console, stack_a=True)
    commands = [json.loads(call.args[0]) for call in process.stdin.write.call_args_list]
    assert [c["arguments"]["command-line"] for c in commands if c["execute"] == "human-monitor-command"] == [
        "savevm baseline", "savevm change", "loadvm baseline", "savevm restored", "savevm repeat", "loadvm baseline"]
    records = run["workflow"]
    assert [r["phase"] for r in records] == phases
    calls = []
    monkeypatch.setattr(stack, "_run", lambda root, cmd: calls.append(cmd))
    monkeypatch.setattr(stack, "_inspect", lambda path, record: ({}, ("stable",)))
    stack.inspect_disk(tmp_path, records)
    copies = [cmd for cmd in calls if cmd[0] == "qemu-img"]
    assert [cmd[cmd.index("-l")+1] if "-l" in cmd else None for cmd in copies] == [
        "baseline", "change", "restored", "repeat", None]
    with pytest.raises(ValueError, match="Incomplete"):
        stack.inspect_disk(tmp_path, records[:-1])
    monkeypatch.setattr(stack, "_inspect", lambda path, r: ({}, (r["phase"],)))
    with pytest.raises(ValueError, match="outside"):
        stack.inspect_disk(tmp_path, records)


def test_guest_failure_is_not_replayed_or_echoed():
    lines = Mock()
    lines.read.return_value = b"STACK_ERROR private-marker"
    with pytest.raises(RuntimeError, match="Stack A failed") as exc:
        vm._expect(lines, "change")
    assert "private-marker" not in str(exc.value)
    with pytest.raises(ValueError):
        vm.check_vm(None, "", stack_a=True, review=True)

"""Browser acceptance controls without starting a VM, web server or browser."""
import hashlib
import json

import pytest

from vsai.arena.environments import vm_browser as browser, vm_check, vm_stack

pytestmark = pytest.mark.fast


def evidence():
    auth = ("GET", "/api/auth/me", 200, None)
    notice = ("GET", "/api/notices", 200, None)
    before = ("GET", "/api/work-items", 200, "open")
    after = ("GET", "/api/work-items", 200, "in_progress")
    trace = [
        ("GET", "/api/auth/me", 401, None), ("POST", "/api/auth/login", 200, None),
        before, notice, auth, notice, before,
        ("PATCH", "/api/work-items/7", 200, "in_progress"), notice, after, auth, after, notice,
    ]
    return dict(item=7, responses=[[f"change-{n}", *entry] for n, entry in enumerate(trace, 1)],
                sha256="a"*64, version="100.0.0.1",
                ui=[[status, status] for status in ("open", "open", "in_progress", "in_progress")])


def check(data, enabled=True):
    return vm_stack.check_response(b"STACK " + json.dumps(data, separators=(",", ":")).encode(),
                                   "change", [dict(item=7, sha256="b"*64)], browser=enabled)


def audit(rows):
    return [(r[0], "anonymous" if i < 2 else "owner", *r[1:4]) for i, r in enumerate(rows)]


def test_parallel_completion_can_differ_from_audit_order():
    data = evidence()
    events = audit(data["responses"])
    for pos in (2, 5, 8, 11):
        data["responses"][pos:pos+2] = data["responses"][pos:pos+2][::-1]
    record = check(data)
    browser.check_audit(events, "owner", record["responses"])
    assert record["ui"] == data["ui"]
    with pytest.raises(ValueError):
        check(data, enabled=False)


@pytest.mark.parametrize("at", range(4))
@pytest.mark.parametrize("field", [0, 1])
def test_missing_or_changed_display_and_attribute_are_independent(at, field):
    data = evidence()
    data["ui"][at][field] = "open" if at >= 2 else None
    with pytest.raises(ValueError):
        check(data)


@pytest.mark.parametrize("fault", [
    "missing", "unexpected", "extra", "stale", "duplicate", "wrong_item", "wrong_method", "other_round",
    "failed", "type", "control", "before", "after", "reload", "no_browser", "unauthenticated",
])
def test_reject_incomplete_or_wrong_browser_evidence(fault):
    data = evidence()
    rows = data["responses"]
    if fault == "missing":
        rows.pop()
    elif fault == "unexpected":
        data["extra"] = "private-marker"
    elif fault == "extra":
        rows.append(rows[-1])
    elif fault == "stale":
        rows[0][3] = 200
    elif fault == "duplicate":
        rows[3][0] = rows[2][0]
    elif fault == "wrong_item":
        rows[7][2] = "/api/work-items/8"
    elif fault == "wrong_method":
        rows[7][1] = "GET"
    elif fault == "other_round":
        rows[7][0] = "repeat-8"
    elif fault == "failed":
        rows[7][3] = 500
    elif fault == "type":
        rows[7][3] = 200.0
    elif fault == "no_browser":
        del data["ui"]
    elif fault == "unauthenticated":
        rows[10][3] = 401
    else:
        index = {"before": 2, "control": 6, "after": 9, "reload": 11}[fault]
        rows[index][4] = "done"
    with pytest.raises(ValueError) as exc:
        check(data)
    assert "private-marker" not in str(exc.value)


@pytest.mark.parametrize("fault", ["count", "actor", "method", "path", "id", "status", "order"])
def test_require_full_audit_identity(fault):
    rows = check(evidence())["responses"]
    events = audit(rows)
    if fault == "count":
        events.pop()
    elif fault == "order":
        events[7], events[8] = events[8], events[7]
    else:
        wrong = list(events[7])
        wrong[["id", "actor", "method", "path", "status"].index(fault)] = "other"
        events[7] = tuple(wrong)
    with pytest.raises(ValueError):
        browser.check_audit(events, "owner", rows)


def test_browser_guest_is_networkless_and_modes_are_separate():
    args = vm_check._command(9, browser=True)
    assert args[args.index("-nic")+1] == "none"
    assert "-nodefaults" in args and "-sandbox" in args
    assert not {"-netdev", "-net", "-virtfs", "-fsdev", "-device"} & set(args)
    with pytest.raises(ValueError):
        vm_check.check_vm(None, "", review=True, browser=True)


def test_only_referenced_frontend_bundle_is_copied(tmp_path):
    tree, dist = tmp_path / "guest", tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "assets/extra.js").write_bytes(b"unused")
    with pytest.raises(ValueError):
        browser.stage_frontend(tree, dist)
    (dist / "index.html").write_text('<script src="/assets/index-test.js"></script>')
    asset = dist / "assets/index-test.js"
    with pytest.raises(ValueError):
        browser.stage_frontend(tree, dist)
    asset.write_bytes(b"bundle")
    browser.stage_frontend(tree, dist)
    assert [p.name for p in (tree / "ui/assets").iterdir()] == ["index-test.js"]
    package = tree / "driver/package"
    package.mkdir(parents=True)
    (package / "browsers.json").write_text(json.dumps({"browsers": [
        {"name": "chromium-headless-shell", "browserVersion": "100.0.0.1"}]}))
    records = [dict(phase=phase, **evidence()) for phase in ("change", "repeat")]
    assert browser.verify_build(tree, records) == hashlib.sha256(b"bundle").hexdigest()
    records[-1]["version"] = "101.0.0.0"
    with pytest.raises(ValueError, match="Chromium version"):
        browser.verify_build(tree, records)


def test_failure_diagnostics_allow_only_stage_and_http_codes():
    from unittest.mock import Mock

    stream = Mock()
    stream.read.return_value = b"STACK_ERROR browser dashboard 401 200 500"
    with pytest.raises(RuntimeError, match="repeat/dashboard.*401.*200.*500"):
        vm_check._expect(stream, "repeat")
    stream.read.return_value = b"STACK_ERROR browser dashboard 401 private-marker"
    with pytest.raises(RuntimeError, match="Stack A failed") as exc:
        vm_check._expect(stream, "repeat")
    assert "private-marker" not in str(exc.value)

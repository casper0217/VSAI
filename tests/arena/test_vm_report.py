"""Offline saved VM report tests. No browser, account, model or virtual disk required."""
from hashlib import sha256
import json
import sys

import pytest

from vsai.web.report_evidence import ReportEvidenceError
from vsai.web.report_run import VM_REPORT, load_report
from vsai.web.run_summary import SummaryConfig, SummarySettingsError, summarize_run
from vsai.web.vm_report import main, write_report

pytestmark = pytest.mark.fast


def trace(browser=True):
    steps = []
    for phase in ("ready", "change", "verify", "repeat", "verify"):
        changed = phase in ("change", "repeat")
        row = dict(phase=phase, item=42, responses=[], sha256={"change": "c", "repeat": "b"}.get(phase, "a") * 64,
                   status="in_progress" if changed else "open", session_count=int(changed))
        if changed and browser:
            row.update(version="150.0.1.3", ui=[])
            events = [("GET", "/api/auth/me", 401, None), ("POST", "/api/auth/login", 200, None)]
            for i, state in enumerate(("open", "open", "in_progress", "in_progress")):
                row["ui"].append([state, state])
                if i in (1, 3):
                    events.append(("GET", "/api/auth/me", 200, None))
                if i == 2:
                    events.append(("PATCH", "/api/work-items/42", 200, state))
                events.extend([("GET", "/api/notices", 200, None), ("GET", "/api/work-items", 200, state)])
            row["responses"] = [[f"{phase}-{i}", *event] for i, event in enumerate(events, 1)]
            row["responses"][-2:] = row["responses"][-2:][::-1]
        elif changed:
            row["responses"] = [[phase + "-login", 200, None, None], [phase + "-before", 200, 42, "open"],
                                [phase + "-update", 200, 42, "in_progress"], [phase + "-after", 200, 42, "in_progress"]]
        row["audit_events"] = []
        if changed and browser:
            row["audit_events"] = [[r[0], "anonymous" if i < 2 else "owner", *r[1:4]]
                                   for i, r in enumerate(row["responses"])]
            row["audit_events"][-2:] = row["audit_events"][-2:][::-1]
        elif changed:
            row["audit_events"] = [
                [phase + "-login", "anonymous", "POST", "/api/auth/login", 200],
                [phase + "-before", "owner", "GET", "/api/work-items/42", 200],
                [phase + "-update", "owner", "PATCH", "/api/work-items/42", 200],
                [phase + "-after", "owner", "GET", "/api/work-items/42", 200],
            ]
        row["audit_count"] = len(row["responses"])
        steps.append(row)
    data = dict(audit_schema="request-v1", qemu="10.2.1", acceleration="tcg", guest_interfaces=["lo"], same_boot=True,
                memory_and_disk=["BASELINE", "MODIFIED", "BASELINE", "MODIFIED", "BASELINE"],
                workflow=steps, kernel_sha256="e"*64, initrd_sha256="f"*64,
                disk_checked_after_shutdown=True, elapsed_seconds=50.5)
    if browser:
        data["frontend_sha256"] = "1"*64
    return data


def review(tmp_path, data, **kwargs):
    file = tmp_path / "source"
    raw = data if isinstance(data, bytes) else json.dumps(data, sort_keys=True).encode()
    file.write_bytes(raw)
    folder, result = write_report(file, runs_root=tmp_path / "runs", **kwargs)
    assert file.read_bytes() == raw
    assert result["source_sha256"] == sha256(raw).hexdigest()
    assert load_report(folder) == (VM_REPORT, result)
    return folder, result


@pytest.mark.parametrize("browser", [True, False])
def test_success_round_trip_and_scope(tmp_path, browser):
    raw = json.dumps(trace(browser), sort_keys=True, indent=1).replace("\n", "\r\n").encode()
    folder, result = review(tmp_path, raw, browser=browser, expected=sha256(raw).hexdigest())
    assert result["state"] == "consistent" and result["reason"] is None
    assert result["counts"] == dict(responses=26 if browser else 8, screen_checks=8 if browser else None, restores=2)
    assert (folder / "vm_evidence.json").read_bytes() == raw
    report = (folder / "report.md").read_text()
    assert "지정한 기준과 일치" in report and "요청별 대조" in report
    assert result["audit_matched"] == result["counts"]["responses"]
    assert "개별 감사 행은 저장본에 없어" not in report
    assert ("화면 상태는 확인하지 않았습니다" in report) == (not browser)
    assert "| 두 번째 복원 | 열림 | 0 | 0 |" in report
    summary = summarize_run(folder)
    assert summary.evidence_check == "saved_vm_record_consistent" and summary.attempts == 0
    assert summary.facts.startswith(result["facts"]) and "다시 확인할 수 없" in summary.facts
    assert review(tmp_path, raw, browser=browser)[0] != folder


@pytest.mark.parametrize(("change", "reason"), [
    (lambda d: d.pop("same_boot"), "fields"),
    (lambda d: d.update(same_boot=1), "environment"),
    (lambda d: d.update(guest_interfaces=["lo", "eth0"]), "environment"),
    (lambda d: d.update(disk_checked_after_shutdown=False), "environment"),
    (lambda d: d["memory_and_disk"].pop(), "environment"),
    (lambda d: d.update(elapsed_seconds=True), "invalid"),
    (lambda d: d.update(frontend_sha256="private-marker"), "invalid"),
    (lambda d: d.update(unexpected="private-marker"), "invalid"),
    (lambda d: d["workflow"].pop(), "steps"),
    (lambda d: d["workflow"].append({}), "sequence"),
    (lambda d: d["workflow"][2].update(phase="change"), "sequence"),
    (lambda d: d["workflow"][1].pop("ui"), "screen"),
    (lambda d: d["workflow"][3]["ui"].pop(), "screen"),
    (lambda d: d["workflow"][3]["ui"][-1].__setitem__(0, "open"), "display"),
    (lambda d: d["workflow"][3].update(version="151.0.1.3"), "display"),
    (lambda d: d["workflow"][3]["responses"].pop(), "responses"),
    (lambda d: d["workflow"][3]["responses"][0].__setitem__(0, "change-1"), "http"),
    (lambda d: d["workflow"][1]["responses"][7].__setitem__(2, "/private-marker"), "http"),
    (lambda d: d["workflow"][1].update(audit_count=13.0), "counts"),
    (lambda d: d["workflow"][3].update(session_count=True), "counts"),
    (lambda d: d["workflow"][4].update(session_count=1), "counts"),
    (lambda d: d["workflow"][4].update(status="in_progress"), "counts"),
    (lambda d: d["workflow"][4].update(sha256="b"*64), "sequence"),
    (lambda d: d["workflow"][3].update(item=43), "sequence"),
    (lambda d: d["workflow"][2].pop("audit_count"), "storage"),
])
def test_incomplete_or_inconsistent_is_held_without_copying_raw_data(tmp_path, change, reason):
    data = trace()
    change(data)
    folder, result = review(tmp_path, data)
    assert result["reason"] == reason and "counts" not in result
    held = json.loads((folder / "vm_evidence.json").read_bytes())
    assert held["held"] == reason and set(held) <= {"held", "step"}
    if reason == "display":
        assert "두 번째 변경" in result["facts"]
    assert result["action"] in (folder / "report.md").read_text()
    assert all(b"private-marker" not in path.read_bytes() for path in folder.iterdir())
    summary = summarize_run(folder)
    assert summary.status == "held" and summary.evidence_check == "vm_review_held"
    assert summary.blocked_by == reason and "판단 보류" in (folder / "report.md").read_text()


@pytest.mark.parametrize(("raw", "state"), [
    (b"", "missing"), (b"{", "invalid"), (b'{"qemu":1,"qemu":2}', "invalid"),
    (b'{"x":NaN}', "invalid"), (b'{"x":1e500}', "invalid"), (b"\xff", "invalid"),
    (b"VM check incomplete after 79.61s: Browser unverified at repeat/sign-in\n", "interrupted"),
    (b"VM check incomplete after 9.31s: private-marker", "interrupted"),
])
def test_interruption_is_not_an_empty_success(tmp_path, raw, state):
    folder, result = review(tmp_path, raw)
    assert result["state"] == state
    assert b"private-marker" not in (folder / "report.md").read_bytes()


def test_explicit_scope_and_hash_fail_closed(tmp_path):
    assert review(tmp_path, trace(False))[1]["reason"] == "screen"
    assert review(tmp_path, trace(), browser=False)[1]["reason"] == "invalid"
    assert review(tmp_path, trace(), expected="a"*64)[1]["reason"] == "digest"
    data = trace(False)
    data["workflow"][1]["responses"][2][2] = 42.0
    assert review(tmp_path, data, browser=False)[1]["reason"] == "http"


@pytest.mark.parametrize("file", ["report.md", "vm_evidence.json", "result.json", "manifest.json"])
def test_rewriting_file_and_its_status_digest_does_not_bypass_recheck(tmp_path, file):
    folder, _ = review(tmp_path, trace())
    target = folder / file
    if file == "report.md":
        target.write_text("incorrect conclusion")
    else:
        data = json.loads(target.read_bytes())
        if file == "result.json":
            data["counts"]["responses"] = 26.0
        elif file == "manifest.json":
            data["mode"] = "server"
        else:
            data["workflow"][1]["audit_count"] -= 1
        target.write_text(json.dumps(data))
    status_path = folder / "run_status.json"
    status = json.loads(status_path.read_bytes())
    status["artifact_sha256"][file] = sha256(target.read_bytes()).hexdigest()
    status_path.write_text(json.dumps(status))
    with pytest.raises(ReportEvidenceError):
        summarize_run(folder)


@pytest.mark.parametrize("provider", ["local", "openai"])
def test_no_model_or_ledger_for_vm(tmp_path, provider):
    folder, _ = review(tmp_path, trace())
    with pytest.raises(SummarySettingsError):
        summarize_run(folder, SummaryConfig(provider=provider, model="unused"))


def test_cli_exit_status_and_path_boundaries(tmp_path, monkeypatch, capsys):
    source = tmp_path / "input"
    monkeypatch.setattr(sys, "argv", ["vm_report", str(source), "--runs-root", str(tmp_path / "runs")])
    source.write_text(json.dumps(trace()))
    assert main() == 0
    source.write_bytes(b"private-marker")
    assert main() == 1
    assert "private-marker" not in capsys.readouterr().out
    link = tmp_path / "linked"
    link.symlink_to(source)
    with pytest.raises(ValueError):
        write_report(link, runs_root=tmp_path)
    source.write_bytes(b"x"*65537)
    with pytest.raises(ValueError):
        write_report(source, runs_root=tmp_path)


@pytest.mark.parametrize("browser", [True, False])
@pytest.mark.parametrize("fault", ["wrong_id", "other_round", "duplicate", "actor", "method", "path",
                                   "code", "float", "extra_field", "reorder", "swap_ids", "after_restore"])
def test_same_count_does_not_prove_audit_identity(tmp_path, browser, fault):
    data = trace(browser)
    rows = data["workflow"][3]["audit_events"]
    i = 7 if browser else 2
    if fault == "duplicate":
        rows[i] = rows[i-1].copy()
    elif fault == "reorder":
        rows[i], rows[i+1] = rows[i+1], rows[i]
    elif fault == "swap_ids":
        rows[i][0], rows[i+1][0] = rows[i+1][0], rows[i][0]
    elif fault == "extra_field":
        rows[i].append("private-marker")
    elif fault == "after_restore":
        data["workflow"][4]["audit_events"].append(rows[0])
    else:
        column, value = {"wrong_id": (0, "other"), "other_round": (0, data["workflow"][1]["audit_events"][i][0]),
                         "actor": (1, "anonymous"), "method": (2, "GET"), "path": (3, "/private-marker"),
                         "code": (4, 500), "float": (4, 200.0)}[fault]
        rows[i][column] = value
    folder, result = review(tmp_path, data, browser=browser)
    assert result["reason"] == "audit_mismatch" and result["state"] == "mismatch"
    assert "audit_matched" not in result and summarize_run(folder).status == "held"
    assert all(b"private-marker" not in path.read_bytes() for path in folder.iterdir())


@pytest.mark.parametrize("fault,reason", [("missing", "audit_missing"), ("dropped", "audit_missing"),
                                         ("stripped", "audit_unavailable"), ("marker", "invalid"),
                                         ("schema", "invalid")])
def test_cannot_downgrade_to_counts_only(tmp_path, fault, reason):
    data = trace()
    if fault == "missing":
        del data["workflow"][0]["audit_events"]
    if fault == "dropped":
        data["workflow"][1]["audit_events"].pop()
    if fault in ("marker", "stripped"):
        del data["audit_schema"]
    if fault == "stripped":
        for step in data["workflow"]:
            del step["audit_events"]
    if fault == "schema":
        data["audit_schema"] = "unknown"
    folder, result = review(tmp_path, data)
    assert result["reason"] == reason and summarize_run(folder).status == "held"


def test_reordered_parallel_requests_need_their_own_ids(tmp_path):
    data = trace()
    rows = data["workflow"][1]["audit_events"]
    for i in (2, 5, 8, 11):
        rows[i], rows[i+1] = rows[i+1], rows[i]
    assert review(tmp_path, data)[1]["audit_matched"] == 26
    rows[2][0], rows[3][0] = rows[3][0], rows[2][0]
    assert review(tmp_path, data)[1]["reason"] == "audit_mismatch"


@pytest.mark.parametrize("mode", ["browser", "stack-a", "failure", "invalid", "storage_error"])
def test_live_cli_publishes_exact_review_or_hold(tmp_path, monkeypatch, capsys, mode):
    from vsai.arena.environments import vm_check

    root = tmp_path / "runs"
    if mode == "storage_error":
        root.write_text("original")

    def fake_check(*args, **kwargs):
        if mode == "failure":
            raise RuntimeError("Browser unverified at repeat/sign-in, HTTP [401]")
        data = trace(kwargs["browser"])
        if mode == "invalid":
            data["workflow"][3]["audit_events"][0][0] = "private-marker"
        return data

    monkeypatch.setattr(vm_check, "check_vm", fake_check)
    monkeypatch.setattr(sys, "argv", ["vm_check", "--kernel", "fixture", "--sha256", "a"*64,
                                      "--stack-a" if mode == "stack-a" else "--browser", "--report-root", str(root)])
    exit_code = vm_check.main()
    out, err = capsys.readouterr()
    if mode == "storage_error":
        assert exit_code == 2 and not out and root.read_text() == "original"
        return
    folder, = root.iterdir()
    assert str(folder / "report.md") in err
    _, result = load_report(folder)
    if mode in ("failure", "invalid"):
        assert exit_code == 1 and not out and "private-marker" not in err
        assert result["reason"] == ("login" if mode == "failure" else "audit_mismatch")
        assert summarize_run(folder).status == "held"
    else:
        assert exit_code == 0 and out.encode() == (folder / "vm_evidence.json").read_bytes()
        assert result["audit_matched"] == (26 if mode == "browser" else 8)


def test_saved_rows_are_rechecked_even_if_artifact_and_source_hashes_are_replaced(tmp_path):
    folder, _ = review(tmp_path, trace())
    path = folder / "vm_evidence.json"
    data = json.loads(path.read_bytes())
    data["workflow"][1]["audit_events"][0][4] = 200
    path.write_text(json.dumps(data))
    digest = sha256(path.read_bytes()).hexdigest()
    for name in ("result.json", "manifest.json"):
        doc = folder / name
        previous = json.loads(doc.read_bytes())["source_sha256"]
        doc.write_text(doc.read_text().replace(previous, digest))
    doc = folder / "report.md"
    doc.write_text(doc.read_text().replace(previous, digest))
    status = folder / "run_status.json"
    saved = json.loads(status.read_bytes())
    for name in saved["artifact_sha256"]:
        saved["artifact_sha256"][name] = sha256((folder / name).read_bytes()).hexdigest()
    status.write_text(json.dumps(saved))
    with pytest.raises(ReportEvidenceError):
        load_report(folder)


@pytest.mark.parametrize("browser", [False, True])
def test_every_single_audit_swap_replacement_and_omission(browser):
    from itertools import combinations, permutations
    from vsai.web.vm_report import _problem

    data = trace(browser)
    rows = [step["audit_events"] for step in data["workflow"]]
    locations = [(n, i) for n, events in enumerate(rows) for i in range(len(events))]
    assert len(locations) == (26 if browser else 8)
    for (a, i), (b, j) in combinations(locations, 2):
        left, right = rows[a][i], rows[b][j]
        left[0], right[0] = right[0], left[0]
        assert _problem(data, browser)["held"] == "audit_mismatch"
        left[0], right[0] = right[0], left[0]
    for (a, i), (b, j) in permutations(locations, 2):
        original = rows[a][i]
        rows[a][i] = rows[b][j]
        assert _problem(data, browser)["held"] == "audit_mismatch"
        rows[a][i] = original
    for a, i in locations:
        original = rows[a].pop(i)
        assert _problem(data, browser)["held"] == "audit_missing"
        rows[a].insert(i, original)
    assert _problem(data, browser) is None


def test_all_concurrent_completion_orders_and_independent_digest(tmp_path):
    from itertools import product
    from vsai.web.vm_report import _problem

    for bits in product((False, True), repeat=8):
        data = trace()
        for reverse, (n, i) in zip(bits, product((1, 3), (2, 5, 8, 11)), strict=True):
            if reverse:
                rows = data["workflow"][n]["audit_events"]
                rows[i], rows[i+1] = rows[i+1], rows[i]
        assert _problem(data, True) is None

    # A mutually consistent rewrite cannot be distinguished by agreement alone.
    original = json.dumps(data, sort_keys=True).encode()
    for field in ("audit_events", "responses"):
        pair = data["workflow"][1][field]
        pair[2][0], pair[3][0] = pair[3][0], pair[2][0]
    assert review(tmp_path, data)[1]["state"] == "consistent"
    assert review(tmp_path, data, expected=sha256(original).hexdigest())[1]["reason"] == "digest"


def page_trace():
    data = trace()
    data["page_schema"] = "page-counts-v1"
    for row in data["workflow"][1::2]:
        row["pages"] = [dict(
            document=dict(forms=2, hidden_inputs=1, scripts=2, inline=1, same_origin=1, other_origin=0, unclassified=0),
            cookies=dict(total=1, http_only=1, secure=1, strict=0, lax=1, none=0, unknown=0),
        ) for _ in row["ui"]]
    return data


@pytest.mark.parametrize("channel", ["document", "cookies", None])
def test_page_channels_are_independent_of_business_result(tmp_path, channel):
    data = page_trace()
    if channel:
        data["workflow"][3]["pages"][0][channel] = None
    folder, result = review(tmp_path, data)
    pages = result["page_coverage"]
    assert result["state"] == "consistent" and result["audit_matched"] == 26
    assert pages["status"] == ("partial" if channel else "complete")
    assert pages["document"]["totals"]["forms"] == (14 if channel == "document" else 16)
    assert pages["cookies"]["totals"]["http_only"] == (7 if channel == "cookies" else 8)
    facts = summarize_run(folder).facts
    assert ("일부 미확인" in facts) == bool(channel)
    assert result["facts"] in (folder / "report.md").read_text()


@pytest.mark.parametrize("change", [
    lambda data, rows: data.pop("page_schema"),
    lambda data, rows: data.update(page_schema="unknown"),
    lambda data, rows: data["workflow"][3].pop("pages"),
    lambda data, rows: rows.pop(),
    lambda data, rows: rows[0].pop("cookies"),
    lambda data, rows: rows[0]["document"].update(forms=False),
    lambda data, rows: rows[0]["document"].update(forms="2"),
    lambda data, rows: rows[0]["document"].update(hidden_inputs=-1),
    lambda data, rows: rows[0]["document"].update(other_origin=1),
    lambda data, rows: rows[0]["cookies"].update(secure=2),
    lambda data, rows: rows[0]["cookies"].update(none=1),
    lambda data, rows: rows[0]["cookies"].update(name="private-marker"),
])
def test_malformed_page_evidence_is_held(tmp_path, change):
    data = page_trace()
    change(data, data["workflow"][1]["pages"])
    folder, result = review(tmp_path, data)
    assert result["state"] != "consistent" and "page_coverage" not in result
    assert b"private-marker" not in (folder / "vm_evidence.json").read_bytes()


@pytest.mark.parametrize("stage", [
    "control-reload", "reload", "before-reload", "reload-session", "reload-lists", "reload-ui",
    "before-edit", "edit", "edit-response", "edit-lists", "edit-ui",
])
def test_interruption_preserves_only_the_verified_stage(tmp_path, stage):
    from unittest.mock import Mock
    from vsai.arena.environments.vm_check import _expect

    stream = Mock()
    stream.read.return_value = f"STACK_ERROR browser {stage} 401 200".encode()
    with pytest.raises(RuntimeError) as error:
        _expect(stream, "repeat")
    raw = f"VM check incomplete after 12.34s: {error.value}\nprivate-marker".encode()
    folder, result = review(tmp_path, raw)
    assert result["reason"] == ("reload" if stage == "control-reload" else stage)
    label = "업무 변경" if "edit" in stage else "새로고침"
    assert result["state"] == "interrupted" and label in summarize_run(folder).facts
    assert all(b"private-marker" not in path.read_bytes() for path in folder.iterdir())

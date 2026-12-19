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
        row["audit_count"] = len(row["responses"])
        steps.append(row)
    data = dict(qemu="10.2.1", acceleration="tcg", guest_interfaces=["lo"], same_boot=True,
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
    assert "지정한 기준과 일치" in report and "개별 감사 행" in report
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

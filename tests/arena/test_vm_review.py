"""Use the product reader in-process. The isolated fast tests do not boot QEMU."""
import hashlib
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from vsai.arena.environments import vm_check as vm, vm_review as review
from vsai.arena.environments.vm_review_guest import inspect_report

pytestmark = pytest.mark.fast


def packet(result):
    return b"REVIEW " + json.dumps(result, sort_keys=True, separators=(",", ":")).encode()


def test_fixed_inputs_and_product_sources_only(tmp_path):
    raw, md = review.fixture()
    assert len(raw) == 4096
    assert hashlib.sha256(raw).hexdigest() == "d790ddaf59872f983f5754ef6cbf4d1eaea3aff47c527fd208423558f240174e"
    assert hashlib.sha256(md).hexdigest() == "1de53835333f56430697d350788d1c40ed20f0c5077e90e06f0294b92b620cef"
    review._stage_product(tmp_path, (raw, md))
    files = {p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()}
    assert files == {"probe.py", "case/latest_scan.json", "case/report.md",
                     *("app/vsai/" + name for name in review._PRODUCT)}
    assert not any("arena" in name or "learning" in name or "tests" in name for name in files)
    assert (tmp_path / "app/vsai/dashboard/results.py").read_bytes() == (
        Path(review.__file__).parents[2] / "dashboard/results.py").read_bytes()
    assert b"INCONCLUSIVE" not in (tmp_path / "probe.py").read_bytes()


@pytest.mark.parametrize("phase", ["ready", "change", "document", "verify"])
def test_dashboard_result_and_evidence_match_host(tmp_path, phase):
    raw, md = review.fixture()
    if phase == "change":
        raw = raw.replace(b'"E2"', b'"E9"')
    if phase == "document":
        md += b"changed\n"
    (tmp_path / "latest_scan.json").write_bytes(raw)
    (tmp_path / "report.md").write_bytes(md)
    actual = inspect_report(tmp_path)
    assert review.check_response(packet(actual), phase, review.fixture()) == actual
    if phase in {"change", "document"}:
        assert actual["state"] == "unverified" and actual["findings"] == []
        assert actual["action"] is None and actual["limits"] is None
    else:
        assert actual["state"] == "saved"
        assert actual["findings"][0][:2] == ["INCONCLUSIVE", ["E1", "E2"]]


@pytest.mark.parametrize("fault", ["stale", "leak", "status", "id", "claim", "action", "hash", "extra", "error"])
def test_wrong_or_incomplete_guest_response_never_passes(fault):
    inputs = review.fixture()
    result = review.expected("ready", inputs)
    phase = "verify"
    if fault == "stale":
        phase = "change"
    elif fault == "leak":
        phase = "document"
        result = {**review.expected(phase, inputs), "findings": result["findings"]}
    elif fault == "status":
        result["findings"][0][0] = "CONFIRMED"
    elif fault == "id":
        result["findings"][0][1].reverse()
    elif fault == "claim":
        result["findings"][0][3].clear()
    elif fault == "action":
        result["action"] = None
    elif fault == "hash":
        result["json_sha256"] = "0" * 64
    elif fault == "extra":
        result["other"] = True
    with pytest.raises(RuntimeError):
        review.check_response(b"Traceback" if fault == "error" else packet(result), phase, inputs)


def test_independent_damage_rounds_reuse_one_snapshot(monkeypatch):
    inputs = review.fixture()
    phases = ["ready", "change", "verify", "document", "verify"]
    boot = "12345678-1234-1234-1234-123456789abc"
    serial, monitor, process, console = Mock(), Mock(), Mock(), Mock()
    lines = []
    for phase in phases:
        marker = "MODIFIED" if phase == "change" else "BASELINE"
        lines.extend([f"VSAI {phase} {boot} lo {marker} {marker}".encode(),
                      packet(review.expected(phase, inputs))])
    serial.read.side_effect = lines
    version = {"major": 10, "minor": 2, "micro": 1}
    replies = [{}, *([{}, {"running": False}, "", {}] * 3), {}]
    monitor.read.side_effect = [json.dumps({"QMP": {"version": {"qemu": version}}}),
                                *(json.dumps({"return": reply}) for reply in replies)]
    monkeypatch.setattr(vm, "_Lines", Mock(side_effect=[monitor, serial]))
    process.wait.return_value = 0
    run = vm._exercise(process, console, inputs)
    assert [r["phase"] for r in run["reviews"]] == phases
    assert [call.args[0] for call in console.sendall.call_args_list] == [
        b"change\n", b"verify\n", b"document\n", b"verify\n"]
    commands = [json.loads(call.args[0]) for call in process.stdin.write.call_args_list]
    assert [c["arguments"]["command-line"] for c in commands if c["execute"] == "human-monitor-command"] == [
        "savevm baseline", "loadvm baseline", "loadvm baseline"]

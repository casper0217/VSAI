"""End-to-end evidence check for the loopback-only Stack A normal workflow."""
import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from vsai.arena.environments.stack_a import v43_normal_pilot as pilot
from vsai.web.report_run import LOCAL_REPORT, load_run_result
from vsai.web.run_summary import SummaryConfig, summarize_run


def test_stack_a_report_matches_live_sqlite(tmp_path, monkeypatch, capsys):
    # Read the live table independently before the first reset. Keep rows in memory only.
    original_reset = pilot.StackALifecycleManager.reset_state
    baseline = None

    def capture_before_reset(manager, handle, seed):
        nonlocal baseline
        if baseline is None:
            uri = Path(handle.sqlite_db_path).as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                baseline = Counter(db.execute(
                    "SELECT request_id, method, path, status_code, actor_role_id "
                    "FROM audit_events WHERE path != '/api/health'"
                ))
        return original_reset(manager, handle, seed)

    monkeypatch.setattr(pilot.StackALifecycleManager, "reset_state", capture_before_reset)
    original_pilot = pilot.run_stack_a_v43_normal_pilot
    monkeypatch.setattr(pilot, "run_stack_a_v43_normal_pilot", lambda: original_pilot(runs_root=tmp_path))
    exit_code = pilot.main()
    cli = json.loads(capsys.readouterr().out)
    folder = Path(cli["run_dir"])

    def read(name):
        return json.loads((folder / name).read_bytes())

    status = read("run_status.json")
    assert status["status"] == "completed"
    assert status["artifact_sha256"] == {
        name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in LOCAL_REPORT.artifacts
    }
    bundles = read("sanitized_observation_bundles.json")
    observed = Counter()
    sources = set()
    for bundle in bundles:
        for event in bundle["network_events"]:
            req, resp = event["request"], event["response"]
            assert urlsplit(req["raw_url"]).hostname == "127.0.0.1"
            path = req["canonical_path"]
            if not path.startswith("/api/") or path == "/api/health":
                continue
            rid = resp["response_request_id"] or req["request_id"]
            sources.add(bundle["collector_kind"])
            observed[rid, req["method"], path, resp["final_status_code"], req["actor_role_id"]] += 1

    assert sources == {"httpx_client", "playwright_cdp"}
    # Keep assertion output aggregate-only, even on failed checks.
    assert baseline is not None and baseline.total() > 0
    assert (observed - baseline).total() == (baseline - observed).total() == 0
    total = baseline.total()
    assert len({key[0] for key in baseline if key[0]}) == total
    saved = load_run_result(folder)
    counts = saved["data_contract_consistency"]["audit_correlation_summary"]
    assert counts["matched_business_request_ids_count"] == counts["audit_fields_matched_count"] == total
    assert counts["audit_fields_mismatch_count"] == counts["audit_fields_unverified_count"] == 0
    assert saved["overall_passed"] is cli["overall_passed"] is True and exit_code == 0
    assert saved["temp_dir_cleaned_after_stop"] and not saved["health_after_stop"]
    summary = summarize_run(folder, SummaryConfig(provider="offline"))
    assert summary.attempts == 0 and summary.cost_usd == 0
    assert f"업무 요청 {total}건" in summary.facts and f"대조는 일치 {total}건" in summary.facts
    assert "종합 검사 결과는 통과" in summary.facts
    health = next(b["browser_health"] for b in bundles if b["collector_kind"] == "playwright_cdp")
    assert f"콘솔 오류 {health['console_errors']}건" in summary.facts

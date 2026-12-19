"""End-to-end evidence check for the loopback-only Stack A normal workflow."""
import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.exception_handlers import http_exception_handler
from starlette.exceptions import HTTPException
from playwright.sync_api import BrowserContext

from vsai.arena.environments.stack_a import lifecycle
from vsai.arena.environments.stack_a import v43_normal_pilot as pilot
from vsai.web.report_run import LOCAL_REPORT, load_run_result
from vsai.web.run_summary import SummaryConfig, summarize_run


def _with_session_outage(monkeypatch):
    """Use the real middleware and SQLite writer even for the simulated outage."""
    original_factory = lifecycle.create_stack_a_fastapi_app

    def create_app(**kwargs):
        app = original_factory(**kwargs)

        @app.exception_handler(HTTPException)
        async def unavailable(request, exc):
            if (request.url.path == "/api/auth/me" and exc.status_code == 401
                    and request.headers.get("sec-fetch-dest") == "empty"):
                exc = HTTPException(status_code=503)
            return await http_exception_handler(request, exc)

        return app

    monkeypatch.setattr(lifecycle, "create_stack_a_fastapi_app", create_app)


@pytest.mark.parametrize("scenario", ["normal", "session-outage", "connection-reset", "response-lost"])
def test_stack_a_report_matches_live_sqlite(tmp_path, monkeypatch, capsys, scenario):
    outage = scenario == "session-outage"
    lost = scenario == "response-lost"
    disconnected = lost or scenario == "connection-reset"
    if outage:
        _with_session_outage(monkeypatch)

    # Observe attempts independently of the collector and of server-side persistence.
    new_page = BrowserContext.new_page
    attempts = Counter()

    def instrument(context):
        page = new_page(context)

        def route_request(route):
            url = urlsplit(route.request.url)
            if url.hostname != "127.0.0.1":
                attempts["external"] += 1
                return route.abort()
            if url.path.startswith("/api/") and url.path != "/api/health":
                attempts["started"] += 1
                if disconnected and url.path == "/api/auth/me" and not attempts["aborted"]:
                    attempts["aborted"] += 1
                    if lost:
                        # Complete the read-only local request, then withhold the response from the page.
                        response = route.fetch(max_redirects=0)
                        attempts["server_reply"] = response.status
                        response.dispose()
                    return route.abort("connectionreset")
            return route.continue_()

        page.route("**/*", route_request)
        return page

    monkeypatch.setattr(BrowserContext, "new_page", instrument)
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
    assert (observed - baseline).total() == 0
    assert (baseline - observed).total() == int(lost)
    if lost:
        assert attempts["server_reply"] == 401
        assert all(key[1:4] == ("GET", "/api/auth/me", 401) for key in baseline - observed)
    total = observed.total()
    assert len({key[0] for key in baseline if key[0]}) == baseline.total()
    saved = load_run_result(folder)
    counts = saved["data_contract_consistency"]["audit_correlation_summary"]
    assert counts["sqlite_only_business_request_ids_count"] == int(lost)
    assert counts["matched_business_request_ids_count"] == counts["audit_fields_matched_count"] == total
    assert counts["audit_fields_mismatch_count"] == counts["audit_fields_unverified_count"] == 0
    assert sum(n for (_, _, _, code, _), n in baseline.items() if 500 <= code < 600) == int(outage)
    assert cli["business_passed"] is True
    assert attempts["external"] == 0 and attempts["aborted"] == int(disconnected)
    browser = next(b for b in bundles if b["collector_kind"] == "playwright_cdp")
    received = sum(e["request"]["canonical_path"].startswith("/api/") and
                   e["request"]["canonical_path"] != "/api/health" for e in browser["network_events"])
    assert received + int(disconnected) == attempts["started"]
    assert saved["overall_passed"] is cli["overall_passed"] is (scenario == "normal")
    assert exit_code == int(scenario != "normal")
    expected = {"normal": [], "session-outage": ["business_api_server_error"],
                "connection-reset": ["browser_api_failed_before_response"],
                "response-lost": ["bidirectional_observation_completeness_failed",
                                  "browser_api_failed_before_response"]}
    assert cli["failed_gates"] == expected[scenario]
    assert cli["browser_api"] == browser["browser_api"] == {
        "started": attempts["started"], "responses": received,
        "failed_before_response": int(disconnected), "failed_after_response": 0, "pending": 0,
    }
    assert counts["business_api_5xx_count"] == counts["browser_business_api_5xx_count"] == int(outage)
    assert counts["browser_business_api_4xx_count"] == int(scenario == "normal")
    assert f"**업무 API 5xx:** {int(outage)}건" in (folder / LOCAL_REPORT.markdown).read_text()
    assert saved["temp_dir_cleaned_after_stop"] and not saved["health_after_stop"]
    summary = summarize_run(folder, SummaryConfig(provider="offline"))
    assert summary.attempts == 0 and summary.cost_usd == 0
    assert f"업무 요청 {total}건" in summary.facts and f"대조는 일치 {total}건" in summary.facts
    assert ("종합 검사 결과는 통과" if scenario == "normal" else "종합 검사 결과는 실패") in summary.facts
    assert f"업무 API 5xx {int(outage)}건" in summary.facts
    assert f"응답 전 실패 {int(disconnected)}건" in summary.facts
    assert f"감사 기록에만 있는 요청 ID는 {int(lost)}개" in summary.facts
    assert f"응답 전 실패 {int(disconnected)}건" in (folder / LOCAL_REPORT.markdown).read_text()
    health = next(b["browser_health"] for b in bundles if b["collector_kind"] == "playwright_cdp")
    assert health["console_errors"] == 1 and health["uncaught_page_errors"] == 0
    assert "콘솔 오류 1건" in summary.facts

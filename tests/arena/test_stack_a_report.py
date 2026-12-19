"""End-to-end evidence check for the loopback-only Stack A normal workflow."""
import hashlib
import json
import shutil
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


def _simulate_lost_update(monkeypatch, target, *, missing):
    """Discard one change in the test's ephemeral DB after the real 200 response was formed."""
    factory = lifecycle.create_stack_a_fastapi_app
    reverted = []

    def create_app(**kwargs):
        app = factory(**kwargs)

        @app.middleware("http")
        async def lose_update(request, call_next):
            response = await call_next(request)
            if request.method == "PATCH" and response.status_code == 200:
                item_id = int(request.path_params["item_id"])
                with closing(sqlite3.connect(app.state.db_path)) as db:
                    scope, status = db.execute(
                        "SELECT scope, status FROM work_items WHERE item_id = ?", (item_id,)
                    ).fetchone()
                    kind = ("browser" if request.headers.get("sec-fetch-dest") == "empty" else
                            "private" if scope == "private_owner" else "team")
                    if kind == target:
                        if missing:
                            db.execute("DELETE FROM work_items WHERE item_id = ?", (item_id,))
                        else:
                            db.execute("UPDATE work_items SET status = 'open' WHERE item_id = ?", (item_id,))
                        db.commit()
                        reverted.append((item_id, status))
            return response

        return app

    monkeypatch.setattr(lifecycle, "create_stack_a_fastapi_app", create_app)
    return reverted


@pytest.mark.parametrize("scenario", [
    "normal", "session-outage", "connection-reset", "response-lost",
    "private-not-saved", "team-not-saved", "browser-not-saved", "browser-missing",
])
def test_stack_a_report_matches_live_sqlite(tmp_path, monkeypatch, capsys, scenario):
    outage = scenario == "session-outage"
    lost = scenario == "response-lost"
    disconnected = lost or scenario == "connection-reset"
    if outage:
        _with_session_outage(monkeypatch)
    missing = scenario == "browser-missing"
    target = scenario.split("-")[0] if missing or scenario.endswith("-not-saved") else None
    reverted = _simulate_lost_update(monkeypatch, target, missing=missing) if target else []
    final_states = {}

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
                final_states.update(db.execute("SELECT item_id, status FROM work_items"))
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
    if target:
        assert len(reverted) == 1
        item_id, original_status = reverted[0]
        assert original_status == ("done" if target == "team" else "in_progress")
        if missing:
            assert item_id not in final_states
        else:
            assert final_states[item_id] == "open"
        assert any(method == "PATCH" and path == f"/api/work-items/{item_id}" and code == 200
                   for _, method, path, code, _ in baseline)
    assert cli["business_passed"] is (target is None)
    business = saved["normal_business_completeness"]
    reason = "unverified" if missing else "mismatch"
    outcomes = {k: reason if k == target else "matched" for k in ("private", "team", "browser")}
    assert cli["work_item_updates"] == business["work_item_updates"] == outcomes
    http = business["httpx_multi_role"]
    ui = business["playwright_react_spa"]
    for kind in ("private", "team"):
        key = http["created_ids"][f"alice_{kind}"]
        assert http["update_states"][kind]["before_reset"] == final_states[key]
    assert ui["status_trace"]["before_reset_sqlite"] == final_states.get(ui["item_id"])
    assert http["all_passed"] and ui["all_passed"] is (target != "browser")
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
    if target:
        assert f"work_item_status_{reason}" in cli["failed_gates"]
    else:
        assert cli["failed_gates"] == expected[scenario]
    assert cli["browser_api"] == browser["browser_api"] == {
        "started": attempts["started"], "responses": received,
        "failed_before_response": int(disconnected), "failed_after_response": 0, "pending": 0,
    }
    assert counts["business_api_5xx_count"] == counts["browser_business_api_5xx_count"] == int(outage)
    assert counts["browser_business_api_4xx_count"] == int(not outage and not disconnected)
    assert f"**업무 API 5xx:** {int(outage)}건" in (folder / LOCAL_REPORT.markdown).read_text()
    assert saved["temp_dir_cleaned_after_stop"] and not saved["health_after_stop"]
    summary = summarize_run(folder, SummaryConfig(provider="offline"))
    assert summary.attempts == 0 and summary.cost_usd == 0
    assert f"업무 요청 {total}건" in summary.facts and f"대조는 일치 {total}건" in summary.facts
    assert ("종합 검사 결과는 통과" if scenario == "normal" else "종합 검사 결과는 실패") in summary.facts
    assert f"업무 API 5xx {int(outage)}건" in summary.facts
    assert (f"업무 상태 변경 3건 중 일치 {3 - int(bool(target))}건, "
            f"불일치 {int(bool(target) and not missing)}건, 확인 불가 {int(missing)}건") in summary.facts
    assert "업무 상태 변경과 SQLite 대조" in (folder / LOCAL_REPORT.markdown).read_text()
    assert f"응답 전 실패 {int(disconnected)}건" in summary.facts
    assert f"감사 기록에만 있는 요청 ID는 {int(lost)}개" in summary.facts
    assert f"응답 전 실패 {int(disconnected)}건" in (folder / LOCAL_REPORT.markdown).read_text()
    health = next(b["browser_health"] for b in bundles if b["collector_kind"] == "playwright_cdp")
    assert health["console_errors"] == 1 and health["uncaught_page_errors"] == 0
    assert "콘솔 오류 1건" in summary.facts

    if scenario == "normal":
        # Expected from the seven workflow steps, the React templates and the server's cookie policy.
        pages = [state["page_counts"] for state in browser["application_states"]]
        assert [p["document"]["forms"] for p in pages] == [1, 0, 1, 0, 0, 1, 1]
        assert all(p["document"]["scripts"] == p["document"]["same_origin"] == 1
                   and p["document"]["hidden_inputs"] == 0 for p in pages)
        for page, count in zip(pages, [0, 1, 1, 1, 1, 1, 0], strict=True):
            assert page["cookies"] == dict(total=count, http_only=count, secure=0,
                                           strict=0, lax=count, none=0, unknown=0)
        assert cli["browser_coverage"]["pages"]["status"] == "complete"
        # Leave the original intact. Recomputing a digest cannot make contradictory evidence valid.
        copy = shutil.copytree(folder, tmp_path / "edited" / folder.name)
        http["update_states"]["team"]["before_reset"] = "open"
        result_path = copy / LOCAL_REPORT.result
        result_path.write_text(json.dumps(saved))
        status["artifact_sha256"][result_path.name] = hashlib.sha256(result_path.read_bytes()).hexdigest()
        (copy / "run_status.json").write_text(json.dumps(status))
        with pytest.raises(ValueError, match="evidence"):
            summarize_run(copy, SummaryConfig(provider="offline"))

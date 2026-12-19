"""Browser observations remain distinct from the business result, including on reload."""
import json
from hashlib import sha256

import pytest
from pydantic import ValidationError

from vsai.web import browser_coverage as bc
from vsai.web.collectors import PlaywrightObservationCollector
from vsai.web.observation_model import (
    NormalizedObservationBundle, NormalizedApplicationState, audit_observation_bundle_protection,
    correlate_observation_with_audit_events,
)
from vsai.web.report_run import LOCAL_REPORT, publish_artifacts, record_run
from vsai.web.run_summary import summarize_run

ZERO = dict(console_warnings=0, console_errors=0, uncaught_page_errors=0)


def sample(*, skipped=0, **extra):
    states = [
        NormalizedApplicationState(route_path="/", storage_counts={"local": 0, "session": 1},
                                   visible_form_actions=("private-form",)),
        NormalizedApplicationState(route_path="/", storage_counts={"local": None, "session": 0}),
        NormalizedApplicationState(route_path="/", local_storage_key_names=()),
    ]
    return NormalizedObservationBundle(
        bundle_id="fixture", collector_kind="playwright_cdp", target_app_id="example",
        collected_at_utc="2026-12-19T01:00:00Z", application_states=tuple(states),
        skipped_snapshots=skipped, **extra)


def publish(folder, local_artifacts, bundle):
    with record_run(LOCAL_REPORT, runs_root=folder) as run:
        files = local_artifacts(run, matched=True)
        result = json.loads(files["result.json"])
        contract = result["data_contract_consistency"]
        contract["bundles_count"] += 1
        contract["bundle_audits"].append(audit_observation_bundle_protection(bundle))
        workflow = dict(application_states_count=len(bundle.application_states),
                        storage_counts_by_snapshot=bc.storage_snapshots(bundle),
                        browser_health=bundle.browser_health.model_dump() if bundle.browser_health else None,
                        browser_coverage=bc.coverage(bundle))
        if bundle.browser_api is not None:
            # This local page has a document navigation but deliberately no business API.
            workflow["browser_api"] = bundle.browser_api.model_dump()
            gate = result["verification_gate"]
            gate["failed_gates"] = bundle.browser_api.failure_reasons()
            gate["gates"]["browser_api_complete"] = not gate["failed_gates"]
            result["overall_passed"] = gate["overall_passed"] = not gate["failed_gates"]
            http = NormalizedObservationBundle.model_validate(json.loads(files["sanitized_observation_bundles.json"])[0])
            audit = correlate_observation_with_audit_events([http, bundle], [
                dict(request_id="id-a", path="/api/items", actor_role_id="anonymous", method="GET", status_code=200)])
            files["sanitized_audit_correlation.json"] = json.dumps(audit)
            contract["audit_correlation_summary"] = audit["summary"]
        result["normal_business_completeness"] = {"playwright_react_spa": workflow}
        files["result.json"] = json.dumps(result)
        files["report.md"] = bc.markdown(workflow)
        files["manifest.json"] = json.dumps(dict(json.loads(files["manifest.json"]), browser_coverage=bc.FORMAT))
        name = "sanitized_observation_bundles.json"
        files[name] = json.dumps([*json.loads(files[name]), bundle.model_dump(mode="json")])
        publish_artifacts(run.directory, files)
    return run.directory


@pytest.mark.fast
@pytest.mark.parametrize("metadata,text", [
    ({}, "미기록입니다"), ({"browser_health": ZERO}, "콘솔 오류 0건"),
    ({"browser_health_unavailable": True}, "수집을 시작하지 못해"),
])
def test_partial_coverage_is_never_inferred_as_success(tmp_path, local_artifacts, metadata, text):
    folder = publish(tmp_path, local_artifacts, sample(skipped=2, **metadata))
    facts = summarize_run(folder).facts
    for view in (facts, (folder / "report.md").read_text()):
        assert text in view and "일부 미확인" in view and "생략은 2회" in view
        assert "화면 기록 3회 중 폼 식별자가 있는 시점은 1회" in view
        assert "로컬 저장소는 비어 있음 1회, 항목 있음 0회, 접근 불가 1회, 미기록 1회" in view
        assert "세션 저장소는 비어 있음 1회, 항목 있음 1회, 접근 불가 0회, 미기록 1회" in view
        assert "private-form" not in view
        assert ("콘솔 오류 0건" in view) == ("browser_health" in metadata)


@pytest.mark.fast
@pytest.mark.parametrize("bad", [
    dict(browser_health=ZERO, browser_health_unavailable=True), dict(browser_health_unavailable=1),
    dict(skipped=-1), dict(skipped=False), dict(skipped="0"),
])
def test_reject_ambiguous_measurement(bad):
    with pytest.raises(ValidationError):
        sample(**bad)


@pytest.mark.fast
@pytest.mark.parametrize("field", [
    "count", "bool", "missing", "null", "changed", "reordered", "health", "coverage", "complete",
    "form", "skipped", "manifest", "markdown", "duplicate",
])
def test_recomputed_digest_does_not_hide_disagreement(tmp_path, local_artifacts, field):
    folder = publish(tmp_path, local_artifacts, sample(browser_health=ZERO))
    path = folder / "result.json"
    doc = json.loads(path.read_bytes())
    w = doc["normal_business_completeness"]["playwright_react_spa"]
    rows = w["storage_counts_by_snapshot"]
    info = w["browser_coverage"]
    if field == "count":
        w["application_states_count"] = 2
    elif field == "missing":
        del w["storage_counts_by_snapshot"]
    elif field in {"bool", "null", "changed"}:
        rows[0]["local"] = {"bool": False, "null": None, "changed": 123}[field]
    elif field == "reordered":
        rows.reverse()
    elif field == "health":
        w["browser_health"]["console_errors"] = 1
    elif field == "coverage":
        del w["browser_coverage"]
    elif field == "form":
        info["snapshots_with_forms"] = 2
    elif field == "skipped":
        info["skipped"] = 2
    elif field == "complete":
        info["status"] = "complete"
    elif field == "manifest":
        path = folder / "manifest.json"
        doc = json.loads(path.read_bytes())
        del doc["browser_coverage"]
    if field in {"markdown", "duplicate"}:
        path = folder / "report.md"
        text = path.read_text()
        path.write_text(text * 2 if field == "duplicate" else text.replace("일부 미확인", "측정 완료"))
    else:
        path.write_text(json.dumps(doc))
    status = folder / "run_status.json"
    data = json.loads(status.read_bytes())
    data["artifact_sha256"][path.name] = sha256(path.read_bytes()).hexdigest()
    status.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="evidence"):
        summarize_run(folder)


@pytest.mark.parametrize("failure", [False, True])
def test_chromium_coverage_to_saved_summary(monkeypatch, tmp_path, local_artifacts, failure):
    from playwright.sync_api import Error, Page

    on = Page.on

    def register(page, event, handler):
        if failure and event == "pageerror":
            raise Error("private-listener")
        return on(page, event, handler)

    monkeypatch.setattr(Page, "on", register)

    def workflow(page, entry, snapshot):
        page.context.set_offline(True)
        page.route("**/*", lambda route: route.fulfill(status=200, content_type="text/html", body="<form></form>"))
        page.goto(entry)
        snapshot("one", "anonymous", "start")
        page.evaluate("""() => {
            sessionStorage.setItem('private-name', 'private-value');
            Object.defineProperty(window, 'localStorage', {
                get() { throw new DOMException('private-message', 'SecurityError'); }
            });
        }""")
        snapshot("two", "anonymous", "changed")
        snapshot("three", "anonymous", "capped")

    bundle = PlaywrightObservationCollector(workflow_fn=workflow).collect(
        target_app_id="example", actor_role_id="anonymous", entry_url="http://127.0.0.1/", max_steps=2)
    folder = publish(tmp_path, local_artifacts, bundle)
    facts = summarize_run(folder).facts
    assert ("수집을 시작하지 못해" in facts) == failure
    assert ("콘솔 오류 0건" in facts) == (not failure)
    assert "생략은 1회" in facts and "폼 식별자가 있는 시점은 2회" in facts
    assert "로컬 저장소는 비어 있음 1회, 항목 있음 0회, 접근 불가 1회" in facts
    assert "세션 저장소는 비어 있음 1회, 항목 있음 1회" in facts
    assert all(event.request.canonical_path == "/" for event in bundle.network_events)
    assert "종합 검사 결과는 실패" in facts
    assert all(b"private-" not in p.read_bytes() for p in folder.iterdir())

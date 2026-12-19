"""Compare normal business observations with independent server records, using synthetic data."""
import json

import pytest

from vsai.arena.environments.stack_a import evaluate_domain_verification_gate
from vsai.arena.environments.stack_a import v43_normal_pilot as pilot
from vsai.web.observation_model import (
    NormalizedHttpRequest, NormalizedHttpResponse, NormalizedNetworkEvent,
    NormalizedObservationBundle, correlate_observation_with_audit_events,
)
from vsai.web.report_run import LOCAL_REPORT, publish_artifacts, record_run
from vsai.web.run_summary import SummaryConfig, summarize_run

pytestmark = pytest.mark.fast


def correlation(*, change=None, duplicate=False):
    def event(i, path):
        url = "http://127.0.0.1" + path
        return NormalizedNetworkEvent(
            event_id=i, collector_kind="httpx_client",
            request=NormalizedHttpRequest(method="GET", raw_url=url, canonical_path=path),
            response=NormalizedHttpResponse(first_status_code=200, final_status_code=200,
                                            final_url=url, response_request_id=i),
        )

    bundle = NormalizedObservationBundle(
        bundle_id="synthetic", target_app_id="test", collector_kind="httpx_client",
        collected_at_utc="2026-12-19T00:00:00Z",
        network_events=(event("one", "/api/items"), event("two", "/api/health"), event("three", "/")),
    )
    row = dict(request_id="one", actor_role_id="anonymous", method="GET", path="/api/items", status_code=200)
    row.update(change or {})
    return correlate_observation_with_audit_events([bundle], [row, row] if duplicate else [row])


def gate(counts):
    view = {"data_contract": {"audit_correlation_summary": counts}}
    return evaluate_domain_verification_gate(view, require_audit_event_match=True)["gates"]["audit_event_match_passed"]


@pytest.mark.parametrize("change", [{"method": "POST"}, {"path": "/api/different-private-path"},
                                    {"status_code": 409}, {"status_code": "200"}, {"method": None}])
def test_same_id_and_actor_cannot_mask_a_different_event(change):
    audit = correlation(change=change)
    counts = audit["summary"]
    assert counts["matched_business_request_ids_count"] == 1 and counts["actor_accuracy_passed"]
    assert counts["audit_fields_mismatch_count"] == 1
    assert not gate(counts)
    assert "different-private-path" not in json.dumps(audit)


def test_exclude_health_and_non_api_rows():
    counts = correlation()["summary"]
    assert counts["total_observed_events_count"] == 3
    assert counts["audit_fields_matched_count"] == 1
    assert counts["audit_fields_mismatch_count"] == counts["audit_fields_unverified_count"] == 0
    assert gate(counts)
    for invalid in (None, True, 0, "1"):
        assert not gate(dict(counts, audit_fields_matched_count=invalid))


@pytest.mark.parametrize("kwargs", [{"duplicate": True}, {"change": {"request_id": "other"}}])
def test_non_unique_or_missing_server_evidence_is_unverified(kwargs):
    counts = correlation(**kwargs)["summary"]
    assert counts["audit_fields_unverified_count"] == 1
    assert counts["audit_fields_matched_count"] == counts["audit_fields_mismatch_count"] == 0
    assert not gate(counts)


def test_report_rejects_mismatched_row_and_totals(tmp_path, local_artifacts):
    with pytest.raises(ValueError, match="evidence"):
        with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
            files = local_artifacts(run, matched=True)
            audit = json.loads(files["sanitized_audit_correlation.json"])
            audit["sanitized_records"][0]["audit_fields_match"] = False
            files["sanitized_audit_correlation.json"] = json.dumps(audit)
            publish_artifacts(run.directory, files)


def test_business_success_does_not_override_failed_audit(tmp_path, local_artifacts, monkeypatch, capsys):
    with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
        files = local_artifacts(run, matched=True, audit_status=409)
        result = json.loads(files["result.json"])
        result["normal_business_completeness"] = {"overall_passed": True}
        result["reset_reproducibility"] = {"reset_matches_initial_deterministically": True}
        files["result.json"] = json.dumps(result)
        publish_artifacts(run.directory, files)
    monkeypatch.setattr(pilot, "run_stack_a_v43_normal_pilot", lambda: {"run_dir": str(run.directory)})
    assert pilot.main() == 1
    out = json.loads(capsys.readouterr().out)
    assert out["overall_passed"] is False and out["business_passed"] is True
    assert "audit_event_mismatch_or_unverified" in out["failed_gates"]
    facts = summarize_run(run.directory, SummaryConfig()).facts
    assert "불일치 1건" in facts and "종합 검사 결과는 실패" in facts


def test_legacy_report_does_not_infer_unmeasured_fields(tmp_path, local_artifacts):
    with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
        files = local_artifacts(run, matched=True)
        result = json.loads(files["result.json"])
        audit = json.loads(files["sanitized_audit_correlation.json"])
        del result["verification_gate"]["gates"]["audit_event_match_passed"]
        del audit["sanitized_records"][0]["audit_fields_match"]
        for key in list(audit["summary"]):
            if key.startswith("audit_fields_"):
                del audit["summary"][key]
        result["data_contract_consistency"]["audit_correlation_summary"] = audit["summary"]
        files["result.json"] = json.dumps(result)
        files["sanitized_audit_correlation.json"] = json.dumps(audit)
        publish_artifacts(run.directory, files)
    facts = summarize_run(run.directory, SummaryConfig()).facts
    assert "대조는 미측정" in facts and "콘솔 오류 0건" not in facts


@pytest.mark.parametrize("reported_errors", [None, 0, 1, True])
def test_console_errors_must_agree_with_bundle(tmp_path, local_artifacts, reported_errors):
    from contextlib import nullcontext
    from vsai.web.observation_model import NormalizedObservationBundle, audit_observation_bundle_protection

    valid = type(reported_errors) is int and reported_errors == 1
    with nullcontext() if valid else pytest.raises(ValueError, match="evidence"):
        with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
            files = local_artifacts(run, matched=True)
            result = json.loads(files["result.json"])
            bundles = json.loads(files["sanitized_observation_bundles.json"])
            health = {"console_warnings": 0, "console_errors": 1, "uncaught_page_errors": 0}
            browser = dict(bundles[0], bundle_id="browser", collector_kind="playwright_cdp",
                           network_events=[], browser_health=health)
            bundles.append(browser)
            contract = result["data_contract_consistency"]
            contract["bundles_count"] += 1
            contract["bundle_audits"].append(audit_observation_bundle_protection(
                NormalizedObservationBundle.model_validate(browser)))
            result["normal_business_completeness"] = {"playwright_react_spa": {
                "browser_health": None if reported_errors is None else dict(health, console_errors=reported_errors),
            }}
            files["result.json"] = json.dumps(result)
            files["sanitized_observation_bundles.json"] = json.dumps(bundles)
            publish_artifacts(run.directory, files)
    if valid:
        facts = summarize_run(run.directory, SummaryConfig()).facts
        assert "콘솔 오류 1건" in facts and "종합 검사 결과는 통과" in facts

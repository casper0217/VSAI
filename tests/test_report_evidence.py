"""Synthetic records only. Verify counts before summaries, model I/O or accounting."""
import hashlib
import json

import httpx
import pytest

from vsai.web.har_importer import HarObservationCollector, generate_business_workflow_report
from vsai.web.report_run import HAR_REPORT, LOCAL_REPORT, load_run_result, publish_artifacts, record_run
from vsai.web.run_summary import SummaryConfig, summarize_run
from vsai.web.summary_usage import SummaryBudget

pytestmark = pytest.mark.fast


@pytest.fixture
def observed():
    entries = [{"request": {"method": "GET", "url": "https://example.invalid/"},
                "response": {"status": 200, "headers": [{"name": "X-Request-ID", "value": "id-a"}]}},
               {"request": {"method": "GET", "url": "https://example.invalid/"}, "response": {"status": 204}},
               {}, {}]
    return HarObservationCollector(har_source={"log": {"version": "1.2", "entries": entries}}
                                   ).import_har_with_metadata(target_app_id="sample", max_steps=3)


@pytest.fixture
def saved(tmp_path, observed):
    folder = tmp_path / "saved"
    generate_business_workflow_report(observed, output_dir=folder)
    return folder


def test_manifest_and_all_artifacts_bound_to_completion(saved):
    status = json.loads((saved / "run_status.json").read_bytes())
    assert status["artifact_sha256"] == {
        f: hashlib.sha256((saved / f).read_bytes()).hexdigest() for f in HAR_REPORT.artifacts}
    summary = summarize_run(saved, SummaryConfig())
    assert "요청 ID가 없는 항목은 1건" in summary.facts
    assert summary.evidence_check == "saved_observations_consistent"


@pytest.mark.parametrize("name", HAR_REPORT.artifacts)
def test_post_save_changes_block_summary_before_budget_and_transport(saved, name):
    ledger = saved.parent / "usage.sqlite3"
    config = SummaryConfig(provider="local", model="mock", budget=SummaryBudget(ledger=ledger))
    path = saved / name
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="digest"):
        summarize_run(saved, config, transport=httpx.MockTransport(lambda r: pytest.fail("called model")))
    assert not ledger.exists()


@pytest.mark.parametrize("change", ["missing_id", "skipped", "source", "truncated", "bundle"])
def test_disagreements_do_not_become_completed_reports(observed, tmp_path, change):
    counts = observed["completeness"]
    if change == "missing_id":
        counts["missing_request_id_count"] = 0
    elif change == "skipped":
        counts["skipped_malformed_entries"].clear()
    elif change == "source":
        observed["provenance"]["source_sha256"] = "0" * 64
    elif change == "truncated":
        counts.update(truncated_by_max_steps_count=0, total_raw_entries=3)
    else:
        observed["protection_audit"]["bundle_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        generate_business_workflow_report(observed, output_dir=tmp_path / "bad")
    status = json.loads((tmp_path / "bad/run_status.json").read_bytes())
    assert status["status"] == "failed" and "artifact_sha256" not in status


@pytest.mark.parametrize("change", ["count", "link", "audit", "gate", "hash"])
def test_local_claims_must_agree_with_saved_observations(tmp_path, local_artifacts, change):
    with pytest.raises(ValueError):
        with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
            files = local_artifacts(run)
            result = json.loads(files["result.json"])
            audit = json.loads(files["sanitized_audit_correlation.json"])
            contract = result["data_contract_consistency"]
            if change == "count":
                contract["audit_correlation_summary"]["missing_request_id_count"] = 0
                audit["summary"]["missing_request_id_count"] = 0
            elif change == "link":
                audit["sanitized_records"][0]["event_id"] = "unrelated"
            elif change == "audit":
                audit["summary"]["matched_business_request_ids_count"] = 1
            elif change == "gate":
                result["overall_passed"] = True
            else:
                contract["bundle_audits"][0]["bundle_sha256"] = "0" * 64
            files["result.json"] = json.dumps(result)
            files["sanitized_audit_correlation.json"] = json.dumps(audit)
            publish_artifacts(run.directory, files)


def test_matching_run_id_and_recomputed_file_hash_do_not_validate_wrong_count(saved):
    status_path = saved / "run_status.json"
    result_path = saved / HAR_REPORT.result
    report = json.loads(result_path.read_bytes())
    report["completeness"]["missing_request_id_count"] = 0
    result_path.write_text(json.dumps(report))
    status = json.loads(status_path.read_bytes())
    status.setdefault("artifact_sha256", {})[result_path.name] = hashlib.sha256(result_path.read_bytes()).hexdigest()
    status_path.write_text(json.dumps(status))
    with pytest.raises(ValueError, match="count"):
        load_run_result(saved)


def test_consistent_local_match_can_be_summarized(tmp_path, local_artifacts):
    with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
        publish_artifacts(run.directory, local_artifacts(run, matched=True))
    summary = summarize_run(run.directory, SummaryConfig())
    assert "고유 요청 ID는 1개" in summary.facts and "종합 검사 결과는 통과" in summary.facts


@pytest.mark.parametrize("change", ["missing_digest", "duplicate_key", "extra_field", "empty_bundle"])
def test_unverifiable_inputs_are_never_upgraded_in_place(saved, change):
    path = saved / "run_status.json"
    if change == "missing_digest":
        status = json.loads(path.read_bytes())
        del status["artifact_sha256"]
        path.write_text(json.dumps(status))
    elif change == "duplicate_key":
        path.write_text('{"status":"failed",' + path.read_text()[1:])
    else:
        path = saved / "normalized_bundle.json"
        path.write_text("{}" if change == "empty_bundle" else '{"ignored":0,' + path.read_text()[1:])
    before = path.read_bytes()
    with pytest.raises(ValueError):
        summarize_run(saved, SummaryConfig())
    assert path.read_bytes() == before


def test_in_memory_report_rejects_false_complete_label(observed):
    observed["completeness"].update(completeness_grade="complete", is_complete=True)
    with pytest.raises(ValueError, match="evidence"):
        generate_business_workflow_report(observed)


@pytest.mark.parametrize("change", ["missing_gate", "wrong_actor", "boolean_count"])
def test_inconsistent_positive_claim_is_rejected(tmp_path, local_artifacts, change):
    with pytest.raises(ValueError, match="evidence"):
        with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
            files = local_artifacts(run, matched=True)
            result = json.loads(files["result.json"])
            audit = json.loads(files["sanitized_audit_correlation.json"])
            if change == "missing_gate":
                del result["verification_gate"]["gates"]["observed_actor_accuracy_passed"]
            elif change == "wrong_actor":
                audit["sanitized_records"][0]["sqlite_audit_actor_role_id"] = "other"
            else:
                result["data_contract_consistency"]["bundles_count"] = True
            files["result.json"] = json.dumps(result)
            files["sanitized_audit_correlation.json"] = json.dumps(audit)
            publish_artifacts(run.directory, files)


@pytest.mark.parametrize("raw, expected", [(None, 0), (0, 0), ("200", 0), (700, 0), (200, 200), (503, 503)])
def test_synthetic_har_preserves_unknown_response_status(tmp_path, raw, expected):
    from vsai.web.har_importer import build_synthetic_har_from_stack_run

    response = {} if raw is None else {"final_status_code": raw}
    event = {"request": {"method": "GET", "canonical_path": "/api/items"}, "response": response}
    (tmp_path / "sanitized_observation_bundles.json").write_text(json.dumps({
        "sample": [{"network_events": [event]}]
    }))
    har = build_synthetic_har_from_stack_run(tmp_path, group_label="sample",
                                             inject_synthetic_redaction_probe_headers=False)
    exported = har["log"]["entries"][0]["response"]
    assert exported["status"] == expected
    if expected != 200:
        assert exported["statusText"] != "OK"
    imported = HarObservationCollector(har_source=har).import_har_with_metadata(target_app_id="sample")
    assert imported["completeness"]["missing_status_count"] == int(not expected)
    folder = tmp_path / "saved"
    generate_business_workflow_report(imported, output_dir=folder)
    facts = summarize_run(folder, SummaryConfig()).facts
    assert ("응답 상태를 확인할 수 없는 항목은 1건" in facts) == (not expected)
    if not expected:
        imported["completeness"]["missing_status_count"] = 0
        with pytest.raises(ValueError, match="evidence"):
            generate_business_workflow_report(imported)

from __future__ import annotations

import copy
import sqlite3
from contextlib import closing
from pathlib import Path

from vsai.arena.environments.stack_a.common_runtime import (
    evaluate_domain_verification_gate,
    evaluate_stacks_logical_equivalence,
)
from vsai.arena.environments.stack_a.database import compute_domain1_logical_state, StackASqliteDatabaseAdapter
from vsai.arena.environments.stack_a.blueprint import build_default_stack_a_blueprint
from vsai.arena.environments.stack_a.v43_normal_pilot import (
    REQUIRED_DOMAIN1_HTTP_CHECKS,
    REQUIRED_DOMAIN1_TRACE_KEYS,
    evaluate_required_checks,
)
from vsai.web.observation_model import (
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    correlate_observation_with_audit_events,
)


def _make_v43_clean_summary() -> dict:
    return {
        "health_before_stop": True,
        "health_after_stop": False,
        "temp_dir_cleaned_after_stop": True,
        "frontend_bundle_ready": True,
        "normal_business": {
            "httpx_checks_passed": len(REQUIRED_DOMAIN1_HTTP_CHECKS),
            "httpx_checks_total": len(REQUIRED_DOMAIN1_HTTP_CHECKS),
            "httpx_required_passed": len(REQUIRED_DOMAIN1_HTTP_CHECKS),
            "httpx_required_total": len(REQUIRED_DOMAIN1_HTTP_CHECKS),
            "httpx_missing_keys": [],
            "httpx_check_keys": sorted(REQUIRED_DOMAIN1_HTTP_CHECKS),
            "httpx_all_passed": True,
            "playwright_required_passed": 12,
            "playwright_required_total": 12,
            "playwright_missing_keys": [],
            "playwright_all_passed": True,
            "playwright_status_trace": {
                key: "in_progress" if key.startswith("after_update") else "open"
                for key in REQUIRED_DOMAIN1_TRACE_KEYS
            },
            "visited_routes": ["/login", "/work-items"],
            "overall_passed": True,
        },
        "data_contract": {
            "bundles_count": 7,
            "all_bundles_protected": True,
            "audit_correlation_privacy_passed": True,
            "audit_correlation_summary": {
                "business_api_observed_events_count": 89,
                "unique_business_request_ids_count": 89,
                "sqlite_unique_business_request_ids_count": 89,
                "matched_business_request_ids_count": 89,
                "unmatched_business_request_ids_count": 0,
                "observed_only_business_request_ids_count": 0,
                "sqlite_only_business_request_ids_count": 0,
                "bidirectional_completeness_passed": True,
                "missing_request_id_count": 0,
                "duplicate_request_id_count": 0,
                "observed_duplicate_request_id_count": 0,
                "sqlite_duplicate_request_id_count": 0,
                "business_non_auth_checked_count": 71,
                "business_non_auth_actor_matched_count": 71,
                "business_non_auth_actor_mismatch_count": 0,
                "auth_transition_actor_mismatch_count": 0,
                "total_actor_mismatch_count": 0,
                "unknown_actor_business_events_count": 0,
                "actor_accuracy_passed": True,
            },
        },
        "reset_lineage": {
            "initial_sha256": "1" * 64,
            "initial_logical_db_sha256": "a" * 64,
            "final_logical_db_sha256": "b" * 64,
            "excluded_timestamp_columns": ["updated_at_utc"],
            "same_seed_reset_matches": True,
            "cross_seed_data_changed": True,
            "cross_seed_lineage_consistent": True,
            "overall_reset_passed": True,
        },
        "resource_usage": {
            "network_events_playwright": 61,
        },
        "overall_passed": True,
    }


# ---------------------------------------------------------------------------
# [3-1] 양방향 요청 ID 완전성 (관측 누락 1건 부정 대조군 FAIL)
# ---------------------------------------------------------------------------


def test_defect_3_1_bidirectional_request_id_completeness_rejects_dropped_observation() -> None:
    """업무 관측 1건이 누락(88/89)되면 sqlite_only=1, bidirectional=False로 종합 판정이 FAIL이어야 한다."""
    ev1 = NormalizedNetworkEvent(
        event_id="ev-1",
        collector_kind="httpx_client",
        request=NormalizedHttpRequest(
            request_id="rid-1",
            method="GET",
            raw_url="http://127.0.0.1/api/work-items",
            canonical_path="/api/work-items",
            actor_role_id="syn_alice",
            assigned_actor_role_id="syn_alice",
        ),
        response=NormalizedHttpResponse(
            first_status_code=200,
            final_status_code=200,
            final_url="http://127.0.0.1/api/work-items",
            response_request_id="rid-1",
        ),
    )
    ev_health = NormalizedNetworkEvent(
        event_id="ev-h",
        collector_kind="httpx_client",
        request=NormalizedHttpRequest(
            request_id="rid-health",
            method="GET",
            raw_url="http://127.0.0.1/api/health",
            canonical_path="/api/health",
            actor_role_id="anonymous",
            assigned_actor_role_id="anonymous",
        ),
        response=NormalizedHttpResponse(
            first_status_code=200,
            final_status_code=200,
            final_url="http://127.0.0.1/api/health",
            response_request_id="rid-health",
        ),
    )
    bundle = NormalizedObservationBundle(
        bundle_id="obs-bidir-1",
        target_app_id="test-app",
        collector_kind="httpx_client",
        collected_at_utc="2026-12-16T08:00:00Z",
        network_events=(ev1, ev_health),
    )
    # SQLite에는 업무 이벤트가 2건(rid-1, rid-update-dropped) + healthcheck 1건 기록됨 -> 관측 1건 누락!
    raw_audits = [
        {"request_id": "rid-health", "actor_role_id": "anonymous", "method": "GET", "path": "/api/health", "status_code": 200, "policy_version": "v1"},
        {"request_id": "rid-1", "actor_role_id": "syn_alice", "method": "GET", "path": "/api/work-items", "status_code": 200, "policy_version": "v1"},
        {"request_id": "rid-update-dropped", "actor_role_id": "syn_carol", "method": "POST", "path": "/api/work-items/5", "status_code": 200, "policy_version": "v1"},
    ]
    corr = correlate_observation_with_audit_events([bundle], raw_audits)
    s = corr["summary"]
    assert s["unique_business_request_ids_count"] == 1
    assert s["sqlite_unique_business_request_ids_count"] == 2
    assert s["observed_only_business_request_ids_count"] == 0
    assert s["sqlite_only_business_request_ids_count"] == 1
    assert s["bidirectional_completeness_passed"] is False

    # 종합 판정 게이트에 반영 시 반드시 FAIL
    dropped_summary = _make_v43_clean_summary()
    dropped_summary["data_contract"]["audit_correlation_summary"]["unique_business_request_ids_count"] = 88
    dropped_summary["data_contract"]["audit_correlation_summary"]["matched_business_request_ids_count"] = 88
    dropped_summary["data_contract"]["audit_correlation_summary"]["sqlite_unique_business_request_ids_count"] = 89
    dropped_summary["data_contract"]["audit_correlation_summary"]["sqlite_only_business_request_ids_count"] = 1
    dropped_summary["data_contract"]["audit_correlation_summary"]["bidirectional_completeness_passed"] = False
    gate = evaluate_domain_verification_gate(
        dropped_summary,
        expected_http_keys=REQUIRED_DOMAIN1_HTTP_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS,
    )
    assert gate["overall_passed"] is False
    assert "bidirectional_observation_completeness_failed" in gate["failed_gates"]


# ---------------------------------------------------------------------------
# [3-2] 필수 HTTP·SPA 업무 검사 키 집합 강제
# ---------------------------------------------------------------------------


def test_defect_3_2_required_http_check_keys_reject_incomplete_suite() -> None:
    """필수 HTTP 검사를 축소하거나 비우면 반드시 FAIL이어야 한다."""
    full_checks = {k: True for k in REQUIRED_DOMAIN1_HTTP_CHECKS}
    assert evaluate_required_checks(full_checks, REQUIRED_DOMAIN1_HTTP_CHECKS)["all_passed"] is True

    shrunk_checks = dict(full_checks)
    removed_key = REQUIRED_DOMAIN1_HTTP_CHECKS[-1]
    del shrunk_checks[removed_key]
    shrunk_eval = evaluate_required_checks(shrunk_checks, REQUIRED_DOMAIN1_HTTP_CHECKS)
    assert shrunk_eval["all_passed"] is False
    assert removed_key in shrunk_eval["missing_keys"]

    # 요약에서 전부 통과한 것처럼 보여도 expected_http_keys 대조 및 missing_keys로 차단
    shrunk_sum = _make_v43_clean_summary()
    shrunk_sum["normal_business"]["httpx_checks_passed"] = len(shrunk_checks)
    shrunk_sum["normal_business"]["httpx_checks_total"] = len(shrunk_checks)
    shrunk_sum["normal_business"]["httpx_required_passed"] = len(shrunk_checks)
    shrunk_sum["normal_business"]["httpx_required_total"] = len(shrunk_checks)
    shrunk_sum["normal_business"]["httpx_check_keys"] = sorted(shrunk_checks.keys())
    gate_shrunk = evaluate_domain_verification_gate(
        shrunk_sum,
        expected_http_keys=REQUIRED_DOMAIN1_HTTP_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS,
    )
    assert gate_shrunk["overall_passed"] is False
    assert "required_business_checks_failed_or_missing" in gate_shrunk["failed_gates"]

    assert evaluate_required_checks({}, REQUIRED_DOMAIN1_HTTP_CHECKS)["all_passed"] is False


# ---------------------------------------------------------------------------
# [3-3] 빈 상태 전이 차단 + 최종 논리 DB 해시(타임스탬프 열만 제외) 대조
# ---------------------------------------------------------------------------


def test_defect_3_3_empty_status_trace_and_final_logical_db_hash_equivalence(tmp_path: Path) -> None:
    """빈 상태 전이({})가 양쪽 스택에 동일해도 FAIL이어야 하며, 타임스탬프 외 실제 DB 차이는 탐지해야 한다."""
    sa = _make_v43_clean_summary()
    sb = _make_v43_clean_summary()
    eq_ok = evaluate_stacks_logical_equivalence({"stack_a": sa, "stack_b": sb}, required_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS)
    assert eq_ok["logical_business_outcome_equivalent"] is True

    # 1) 양쪽 스택 모두 playwright_status_trace = {} -> 이전에는 {} == {}로 통과했으나 이제 FAIL
    sa_empty = copy.deepcopy(sa)
    sb_empty = copy.deepcopy(sb)
    sa_empty["normal_business"]["playwright_status_trace"] = {}
    sb_empty["normal_business"]["playwright_status_trace"] = {}
    eq_empty = evaluate_stacks_logical_equivalence(
        {"stack_a": sa_empty, "stack_b": sb_empty},
        required_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS,
    )
    assert eq_empty["logical_business_outcome_equivalent"] is False
    assert "playwright_status_trace_empty_or_missing_required_keys" in eq_empty["failed_reasons"]
    assert evaluate_domain_verification_gate(sa_empty, expected_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS)["overall_passed"] is False

    # 2) 최종 논리 DB 해시 불일치 -> FAIL
    sb_diff_db = copy.deepcopy(sb)
    sb_diff_db["reset_lineage"]["final_logical_db_sha256"] = "c" * 64
    eq_diff = evaluate_stacks_logical_equivalence(
        {"stack_a": sa, "stack_b": sb_diff_db},
        required_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS,
    )
    assert eq_diff["logical_business_outcome_equivalent"] is False
    assert "final_logical_db_sha256_mismatch" in eq_diff["failed_reasons"]

    # The remaining app exercises the shared SQLite comparison contract.
    db = str(tmp_path / "work.sqlite3")
    StackASqliteDatabaseAdapter().initialize_and_seed(build_default_stack_a_blueprint(), db, seed=4301)
    before = compute_domain1_logical_state(db)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE work_items SET updated_at_utc = '2026-12-16T23:59:59Z'")
    after = compute_domain1_logical_state(db)
    assert before["logical_state_sha256"] == after["logical_state_sha256"]
    assert "updated_at_utc" in after["excluded_timestamp_columns"]
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE work_items SET title = title || ' updated'")
    assert compute_domain1_logical_state(db)["logical_state_sha256"] != before["logical_state_sha256"]

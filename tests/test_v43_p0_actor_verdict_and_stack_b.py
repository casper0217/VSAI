from __future__ import annotations

import copy
from pathlib import Path

import httpx
import pytest

from vsai.arena.environments.stack_a import (
    StackALifecycleManager,
    build_default_stack_a_blueprint,
    build_meeting_room_booking_blueprint,
    evaluate_domain_verification_gate,
)
from vsai.arena.environments.stack_a.meeting_rooms import MeetingRoomsLifecycleManager
from vsai.arena.environments.stack_a.v43_normal_pilot import _run_playwright_react_spa_workflow
from vsai.arena.environments.stack_a.v43_two_domain_comparison_pilot import _run_domain2_playwright_workflow
from vsai.arena.environments.stack_b.meeting_rooms import StackBMeetingRoomsLifecycleManager
from vsai.arena.environments.stack_b.v43_stack_a_vs_b_pilot import run_stack_a_vs_b_meeting_rooms_pilot
from vsai.arena.environments.stack_contracts import DEFAULT_V43_STACK_CATALOG
from vsai.web.collectors import _resolve_request_and_next_actor
from vsai.web.observation_model import (
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    correlate_observation_with_audit_events,
)


# ---------------------------------------------------------------------------
# [P0-1] 관측 사용자 정확성 — 사용자 전환 / 단일 사용자 / UNKNOWN 폴백 회귀 테스트
# ---------------------------------------------------------------------------


def test_p0_1_observed_actor_with_user_switching_single_user_and_unknown_fallback() -> None:
    """사용자 전환 업무(syn_alice -> syn_carol -> syn_alice), 단일 사용자 업무, UNKNOWN 폴백을 검증한다."""
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")

    # 1) 사용자 전환이 있는 정상 업무 (회의실 예약·승인: syn_alice <-> syn_carol)
    bp_rooms = build_meeting_room_booking_blueprint()
    mgr2 = MeetingRoomsLifecycleManager(purpose="dev")
    h2 = mgr2.boot(bp_rooms, stack_a, seed=4421)
    try:
        pw_sum, pw_bundle = _run_domain2_playwright_workflow(
            h2.frontend_base_url,
            h2.sqlite_db_path,
            bp_rooms.blueprint_id,
            h2.policy_version,
        )
        assert pw_sum["all_passed"] is True

        # 승인 API 호출의 실제 관측 주체가 syn_carol이어야 함 (최초 배정 사용자 syn_alice와 분리)
        decision_events = [
            e for e in pw_bundle.network_events if e.request.canonical_path.endswith("/decision")
        ]
        assert len(decision_events) == 1
        assert decision_events[0].request.actor_role_id == "syn_carol"
        assert decision_events[0].request.assigned_actor_role_id == "syn_alice"

        # 화면 상태 스냅샷에서도 syn_carol 구간이 syn_carol로, 로그인 전/로그아웃 후는 anonymous로 기록
        carol_states = [s for s in pw_bundle.application_states if s.actor_role_id == "syn_carol"]
        alice_states = [s for s in pw_bundle.application_states if s.actor_role_id == "syn_alice"]
        anon_states = [s for s in pw_bundle.application_states if s.actor_role_id == "anonymous"]
        assert len(carol_states) >= 2
        assert len(alice_states) >= 3
        assert len(anon_states) >= 2

        # SQLite 감사 로그와 대조 시 사용자 불일치 0건
        raw_audits = mgr2.collect_raw_audit_events(h2)
        corr = correlate_observation_with_audit_events([pw_bundle], raw_audits)
        s = corr["summary"]
        assert s["business_non_auth_checked_count"] > 0
        assert s["business_non_auth_actor_mismatch_count"] == 0
        assert s["total_actor_mismatch_count"] == 0
        assert s["unknown_actor_business_events_count"] == 0
        assert s["actor_accuracy_passed"] is True
    finally:
        mgr2.stop(h2)

    # 2) 사용자 전환이 없는 단일 사용자 정상 업무 (도메인 1: syn_alice)
    bp_ops = build_default_stack_a_blueprint()
    mgr1 = StackALifecycleManager(purpose="dev")
    h1 = mgr1.boot(bp_ops, stack_a, seed=4321)
    try:
        pw_sum1, pw_bundle1 = _run_playwright_react_spa_workflow(
            h1.frontend_base_url,
            h1.sqlite_db_path,
            bp_ops.blueprint_id,
            h1.policy_version,
        )
        assert pw_sum1["all_passed"] is True
        raw_audits1 = mgr1.collect_raw_audit_events(h1)
        corr1 = correlate_observation_with_audit_events([pw_bundle1], raw_audits1)
        assert corr1["summary"]["total_actor_mismatch_count"] == 0
        assert corr1["summary"]["actor_accuracy_passed"] is True
    finally:
        mgr1.stop(h1)

    # 3) 사용자 식별 불가 시 UNKNOWN 명시 및 감사 정확성 실패 처리
    req_a, next_a = _resolve_request_and_next_actor(
        canonical_path="/api/auth/login",
        status_code=200,
        parsed_json={"authenticated": True},
        current_actor="anonymous",
    )
    assert req_a == "anonymous"
    assert next_a == "UNKNOWN"

    req_me, next_me = _resolve_request_and_next_actor(
        canonical_path="/api/auth/me",
        status_code=200,
        parsed_json={"authenticated": True},
        current_actor="anonymous",
    )
    assert req_me == "UNKNOWN" and next_me == "UNKNOWN"

    unk_bundle = NormalizedObservationBundle(
        bundle_id="obs-unk-1",
        target_app_id="test-app",
        collector_kind="playwright_cdp",
        collected_at_utc="2026-12-16T06:20:00Z",
        network_events=(
            NormalizedNetworkEvent(
                event_id="ev-unk",
                collector_kind="playwright_cdp",
                request=NormalizedHttpRequest(
                    request_id="rid-unk-1",
                    method="GET",
                    raw_url="http://127.0.0.1/api/rooms",
                    canonical_path="/api/rooms",
                    actor_role_id="UNKNOWN",
                    assigned_actor_role_id="syn_alice",
                ),
                response=NormalizedHttpResponse(
                    first_status_code=200,
                    final_status_code=200,
                    final_url="http://127.0.0.1/api/rooms",
                    response_request_id="rid-unk-1",
                ),
            ),
        ),
    )
    unk_corr = correlate_observation_with_audit_events(
        [unk_bundle],
        [{"request_id": "rid-unk-1", "actor_role_id": "syn_carol", "method": "GET", "path": "/api/rooms", "status_code": 200, "policy_version": "v1"}],
    )
    assert unk_corr["summary"]["unknown_actor_business_events_count"] == 1
    assert unk_corr["summary"]["business_non_auth_actor_mismatch_count"] == 1
    assert unk_corr["summary"]["actor_accuracy_passed"] is False


# ---------------------------------------------------------------------------
# [P0-2] 종합 판정 신뢰성 — 오프라인 모의 부정 대조군 전 항목 FAIL + 정상 PASS
# ---------------------------------------------------------------------------


def _make_clean_domain_summary() -> dict:
    return {
        "health_before_stop": True,
        "health_after_stop": False,
        "temp_dir_cleaned_after_stop": True,
        "frontend_bundle_ready": True,
        "normal_business": {
            "httpx_checks_passed": 26,
            "httpx_checks_total": 26,
            "httpx_required_passed": 26,
            "httpx_required_total": 26,
            "httpx_missing_keys": [],
            "httpx_all_passed": True,
            "playwright_required_passed": 12,
            "playwright_required_total": 12,
            "playwright_missing_keys": [],
            "playwright_all_passed": True,
            "playwright_status_trace": {
                "after_create_ui": "pending",
                "after_create_sqlite": "pending",
                "unchanged_reload_ui": "pending",
                "after_approve_ui": "approved",
                "after_approve_sqlite": "approved",
                "after_relogin_ui": "approved",
                "after_cancel_ui": "cancelled",
                "after_cancel_sqlite": "cancelled",
            },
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
            "initial_logical_db_sha256": "a" * 64,
            "final_logical_db_sha256": "b" * 64,
            "same_seed_reset_matches": True,
            "cross_seed_data_changed": True,
            "cross_seed_lineage_consistent": True,
            "overall_reset_passed": True,
        },
    }


def test_p0_2_overall_verdict_gate_rejects_every_failure_condition_and_accepts_clean() -> None:
    """요청 ID 0/89, 감사 프라이버시 실패, 결측, 관측/SQLite 중복, 사용자 불일치, 초기화 불일치, 빈 입력 모두 FAIL이어야 한다."""
    clean = _make_clean_domain_summary()
    res_clean = evaluate_domain_verification_gate(clean)
    assert res_clean["overall_passed"] is True
    assert res_clean["failed_gates"] == []

    # 1) 독립 검증 재현 사례 A: 도메인 2 요청 ID 일치 0/89
    c_unmatched = copy.deepcopy(clean)
    c_unmatched["data_contract"]["audit_correlation_summary"]["matched_business_request_ids_count"] = 0
    c_unmatched["data_contract"]["audit_correlation_summary"]["unmatched_business_request_ids_count"] = 89
    r_unmatched = evaluate_domain_verification_gate(c_unmatched)
    assert r_unmatched["overall_passed"] is False
    assert "request_id_missing_or_unmatched_or_empty" in r_unmatched["failed_gates"]

    # 2) 독립 검증 재현 사례 B: 감사 대조 자료 개인정보 보호 실패
    c_audit_priv = copy.deepcopy(clean)
    c_audit_priv["data_contract"]["audit_correlation_privacy_passed"] = False
    r_audit_priv = evaluate_domain_verification_gate(c_audit_priv)
    assert r_audit_priv["overall_passed"] is False
    assert "audit_correlation_privacy_failed" in r_audit_priv["failed_gates"]

    # 3) 관측 번들 보호 실패
    c_bundle_priv = copy.deepcopy(clean)
    c_bundle_priv["data_contract"]["all_bundles_protected"] = False
    assert evaluate_domain_verification_gate(c_bundle_priv)["overall_passed"] is False

    # 4) 요청 ID 결측
    c_missing = copy.deepcopy(clean)
    c_missing["data_contract"]["audit_correlation_summary"]["missing_request_id_count"] = 1
    assert evaluate_domain_verification_gate(c_missing)["overall_passed"] is False

    # 5) 관측 측 요청 ID 중복
    c_obs_dup = copy.deepcopy(clean)
    c_obs_dup["data_contract"]["audit_correlation_summary"]["observed_duplicate_request_id_count"] = 1
    r_obs_dup = evaluate_domain_verification_gate(c_obs_dup)
    assert r_obs_dup["overall_passed"] is False
    assert "observed_duplicate_request_id_detected" in r_obs_dup["failed_gates"]

    # 6) SQLite 측 요청 ID 중복
    c_sql_dup = copy.deepcopy(clean)
    c_sql_dup["data_contract"]["audit_correlation_summary"]["sqlite_duplicate_request_id_count"] = 2
    r_sql_dup = evaluate_domain_verification_gate(c_sql_dup)
    assert r_sql_dup["overall_passed"] is False
    assert "sqlite_duplicate_request_id_detected" in r_sql_dup["failed_gates"]

    # 7) 관측 업무 사용자 불일치
    c_actor = copy.deepcopy(clean)
    c_actor["data_contract"]["audit_correlation_summary"]["business_non_auth_actor_mismatch_count"] = 1
    c_actor["data_contract"]["audit_correlation_summary"]["total_actor_mismatch_count"] = 1
    c_actor["data_contract"]["audit_correlation_summary"]["actor_accuracy_passed"] = False
    r_actor = evaluate_domain_verification_gate(c_actor)
    assert r_actor["overall_passed"] is False
    assert "observed_actor_accuracy_failed" in r_actor["failed_gates"]

    # 8) 초기화 및 실행 메타데이터 불일치
    c_reset = copy.deepcopy(clean)
    c_reset["reset_lineage"]["cross_seed_lineage_consistent"] = False
    assert evaluate_domain_verification_gate(c_reset)["overall_passed"] is False

    c_stop = copy.deepcopy(clean)
    c_stop["health_after_stop"] = True
    assert evaluate_domain_verification_gate(c_stop)["overall_passed"] is False

    # 9) 필수 검사 항목 누락 및 빈 입력
    c_miss_key = copy.deepcopy(clean)
    c_miss_key["normal_business"]["playwright_missing_keys"] = ["spa_logout_returns_to_login"]
    assert evaluate_domain_verification_gate(c_miss_key)["overall_passed"] is False

    assert evaluate_domain_verification_gate({})["overall_passed"] is False

    c_zero_obs = copy.deepcopy(clean)
    c_zero_obs["data_contract"]["audit_correlation_summary"]["business_api_observed_events_count"] = 0
    assert evaluate_domain_verification_gate(c_zero_obs)["overall_passed"] is False


# ---------------------------------------------------------------------------
# [Stack B] Vue 3 + TS + FastAPI + SQLite 회의실 예약·승인 및 Stack A vs B 비교 검증
# ---------------------------------------------------------------------------


def test_v43_stack_b_vue_meeting_rooms_lifecycle_isolation_and_a_vs_b_pilot(tmp_path: Path) -> None:
    """Stack B(Vue) 기동·HTML 서빙·초기화 계보·Stack D 차단 및 Stack A vs B 동일 업무 비교를 검증한다."""
    bp = build_meeting_room_booking_blueprint()
    stack_b = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_b_vue_fastapi_sqlite")
    stack_d = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_d_vue_express_sqlite_eval_only")
    mgr = StackBMeetingRoomsLifecycleManager(purpose="dev")

    # Stack D는 Stack B 관리자에서도 개발 목적 실행 차단
    with pytest.raises(PermissionError):
        mgr.boot(bp, stack_d, seed=4401)

    handle = mgr.boot(bp, stack_b, seed=4401)
    try:
        with httpx.Client(base_url=handle.backend_base_url, timeout=3.0) as c:
            h = c.get("/api/health").json()
            assert h["stack_id"] == "stack_b_vue_fastapi_sqlite"
            assert h["frontend_bundle_ready"] is True
            spa = c.get("/rooms")
            assert spa.status_code == 200
            assert "VSAI Stack B (Vue)" in spa.text

        sha_4401 = mgr.get_current_db_state_sha256(handle)
        h_4402 = mgr.reset_state(handle, seed=4402)
        assert mgr.get_current_db_state_sha256(h_4402) != sha_4401
        assert h_4402.active_seed == 4402
        assert h_4402.policy_version == f"{bp.version}-seed4402"
    finally:
        mgr.stop(handle)
    assert not Path(handle.sqlite_db_path).exists()

    # Stack A vs Stack B 비교 파일럿 E2E + 덮어쓰기 차단
    out = run_stack_a_vs_b_meeting_rooms_pilot(run_id="stack_a_vs_b_pytest_smoke_01", runs_root=tmp_path)
    res = out["result"]
    assert res["overall_passed"] is True
    assert res["stack_a"]["overall_passed"] is True
    assert res["stack_b"]["overall_passed"] is True
    assert res["logical_equivalence"]["logical_business_outcome_equivalent"] is True
    assert res["stack_a"]["data_contract"]["audit_correlation_summary"]["total_actor_mismatch_count"] == 0
    assert res["stack_b"]["data_contract"]["audit_correlation_summary"]["total_actor_mismatch_count"] == 0
    with pytest.raises(FileExistsError):
        run_stack_a_vs_b_meeting_rooms_pilot(run_id="stack_a_vs_b_pytest_smoke_01", runs_root=tmp_path)

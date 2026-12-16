from __future__ import annotations

import copy
import sqlite3
from pathlib import Path

import httpx
import pytest

from vsai.arena.environments.stack_a.common_runtime import (
    evaluate_domain_verification_gate,
    evaluate_stacks_logical_equivalence,
)
from vsai.arena.environments.stack_a.meeting_rooms import (
    MeetingRoomsSqliteDatabaseAdapter,
    build_meeting_room_booking_blueprint,
)
from vsai.arena.environments.stack_a.meeting_rooms.database import compute_meeting_rooms_logical_state
from vsai.arena.environments.stack_a.v43_normal_pilot import (
    REQUIRED_DOMAIN1_HTTP_CHECKS,
    evaluate_required_checks,
)
from vsai.arena.environments.stack_a.v43_two_domain_comparison_pilot import (
    REQUIRED_DOMAIN2_HTTP_CHECKS,
    REQUIRED_DOMAIN2_TRACE_KEYS,
)
from vsai.arena.environments.stack_c import StackCMeetingRoomsLifecycleManager
from vsai.arena.environments.stack_c.v43_stack_abc_comparison_pilot import run_stack_abc_meeting_rooms_pilot
from vsai.arena.environments.stack_contracts import DEFAULT_V43_STACK_CATALOG
from vsai.knowledge.arena_bridge import ArenaKnowledgeBridge
from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.memory_layers import (
    EpisodicMemory,
    SemanticMemory,
    ThreeLayerMemoryManager,
)
from vsai.knowledge.retrievers import BM25OkapiRetriever
from vsai.learning.memory_eval_pilot import (
    MemoryArmClaim,
    MemoryArmPrediction,
    build_frozen_normal_business_tasks,
    build_official_business_knowledge_docs,
    grade_memory_arm_prediction,
    populate_verified_experience_store,
    run_llm_memory_7arm_pilot,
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
            "httpx_checks_passed": len(REQUIRED_DOMAIN2_HTTP_CHECKS),
            "httpx_checks_total": len(REQUIRED_DOMAIN2_HTTP_CHECKS),
            "httpx_required_passed": len(REQUIRED_DOMAIN2_HTTP_CHECKS),
            "httpx_required_total": len(REQUIRED_DOMAIN2_HTTP_CHECKS),
            "httpx_missing_keys": [],
            "httpx_check_keys": sorted(REQUIRED_DOMAIN2_HTTP_CHECKS),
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
            "visited_routes": ["/approvals", "/login", "/my-bookings", "/rooms", "/team-schedule"],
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
    """승인 관측 1건이 누락(88/89)되면 sqlite_only=1, bidirectional=False로 종합 판정이 FAIL이어야 한다."""
    ev1 = NormalizedNetworkEvent(
        event_id="ev-1",
        collector_kind="httpx_client",
        request=NormalizedHttpRequest(
            request_id="rid-1",
            method="GET",
            raw_url="http://127.0.0.1/api/rooms",
            canonical_path="/api/rooms",
            actor_role_id="syn_alice",
            assigned_actor_role_id="syn_alice",
        ),
        response=NormalizedHttpResponse(
            first_status_code=200,
            final_status_code=200,
            final_url="http://127.0.0.1/api/rooms",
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
    # SQLite에는 업무 이벤트가 2건(rid-1, rid-approval-dropped) + healthcheck 1건 기록됨 -> 관측 1건 누락!
    raw_audits = [
        {"request_id": "rid-health", "actor_role_id": "anonymous", "method": "GET", "path": "/api/health", "status_code": 200, "policy_version": "v1"},
        {"request_id": "rid-1", "actor_role_id": "syn_alice", "method": "GET", "path": "/api/rooms", "status_code": 200, "policy_version": "v1"},
        {"request_id": "rid-approval-dropped", "actor_role_id": "syn_carol", "method": "POST", "path": "/api/bookings/5/decision", "status_code": 200, "policy_version": "v1"},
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
        expected_http_keys=REQUIRED_DOMAIN2_HTTP_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )
    assert gate["overall_passed"] is False
    assert "bidirectional_observation_completeness_failed" in gate["failed_gates"]


# ---------------------------------------------------------------------------
# [3-2] 필수 HTTP·SPA 업무 검사 키 집합 강제 (26 -> 25 축소 부정 대조군 FAIL)
# ---------------------------------------------------------------------------


def test_defect_3_2_required_http_check_keys_reject_shrunk_25_of_25_suite() -> None:
    """도메인 2 HTTP 검사를 26건에서 25건(25/25)으로 축소하거나 비우면 반드시 FAIL이어야 한다."""
    full_checks = {k: True for k in REQUIRED_DOMAIN2_HTTP_CHECKS}
    assert evaluate_required_checks(full_checks, REQUIRED_DOMAIN2_HTTP_CHECKS)["all_passed"] is True

    shrunk_checks = dict(full_checks)
    removed_key = REQUIRED_DOMAIN2_HTTP_CHECKS[-1]
    del shrunk_checks[removed_key]
    shrunk_eval = evaluate_required_checks(shrunk_checks, REQUIRED_DOMAIN2_HTTP_CHECKS)
    assert shrunk_eval["all_passed"] is False
    assert removed_key in shrunk_eval["missing_keys"]

    # 요약에서 25/25처럼 보여도 expected_http_keys 대조 및 missing_keys로 차단
    shrunk_sum = _make_v43_clean_summary()
    shrunk_sum["normal_business"]["httpx_checks_passed"] = 25
    shrunk_sum["normal_business"]["httpx_checks_total"] = 25
    shrunk_sum["normal_business"]["httpx_required_passed"] = 25
    shrunk_sum["normal_business"]["httpx_required_total"] = 25
    shrunk_sum["normal_business"]["httpx_check_keys"] = sorted(shrunk_checks.keys())
    gate_shrunk = evaluate_domain_verification_gate(
        shrunk_sum,
        expected_http_keys=REQUIRED_DOMAIN2_HTTP_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )
    assert gate_shrunk["overall_passed"] is False
    assert "required_business_checks_failed_or_missing" in gate_shrunk["failed_gates"]

    # 도메인 1(19개)도 동일하게 18개 축소 차단
    d1_shrunk = {k: True for k in REQUIRED_DOMAIN1_HTTP_CHECKS[:-1]}
    assert evaluate_required_checks(d1_shrunk, REQUIRED_DOMAIN1_HTTP_CHECKS)["all_passed"] is False
    assert evaluate_required_checks({}, REQUIRED_DOMAIN2_HTTP_CHECKS)["all_passed"] is False


# ---------------------------------------------------------------------------
# [3-3] 빈 상태 전이 차단 + 최종 논리 DB 해시(타임스탬프 열만 제외) 대조
# ---------------------------------------------------------------------------


def test_defect_3_3_empty_status_trace_and_final_logical_db_hash_equivalence(tmp_path: Path) -> None:
    """빈 상태 전이({})가 양쪽 스택에 동일해도 FAIL이어야 하며, 타임스탬프 외 실제 DB 차이는 탐지해야 한다."""
    sa = _make_v43_clean_summary()
    sb = _make_v43_clean_summary()
    eq_ok = evaluate_stacks_logical_equivalence({"stack_a": sa, "stack_b": sb}, required_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS)
    assert eq_ok["logical_business_outcome_equivalent"] is True

    # 1) 양쪽 스택 모두 playwright_status_trace = {} -> 이전에는 {} == {}로 통과했으나 이제 FAIL
    sa_empty = copy.deepcopy(sa)
    sb_empty = copy.deepcopy(sb)
    sa_empty["normal_business"]["playwright_status_trace"] = {}
    sb_empty["normal_business"]["playwright_status_trace"] = {}
    eq_empty = evaluate_stacks_logical_equivalence(
        {"stack_a": sa_empty, "stack_b": sb_empty},
        required_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )
    assert eq_empty["logical_business_outcome_equivalent"] is False
    assert "playwright_status_trace_empty_or_missing_required_keys" in eq_empty["failed_reasons"]
    assert evaluate_domain_verification_gate(sa_empty, expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS)["overall_passed"] is False

    # 2) 최종 논리 DB 해시 불일치 -> FAIL
    sb_diff_db = copy.deepcopy(sb)
    sb_diff_db["reset_lineage"]["final_logical_db_sha256"] = "c" * 64
    eq_diff = evaluate_stacks_logical_equivalence(
        {"stack_a": sa, "stack_b": sb_diff_db},
        required_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )
    assert eq_diff["logical_business_outcome_equivalent"] is False
    assert "final_logical_db_sha256_mismatch" in eq_diff["failed_reasons"]

    # 3) 실제 SQLite DB: updated_at_utc만 다르면 동일 논리 해시, status가 다르면 상이한 논리 해시
    bp = build_meeting_room_booking_blueprint()
    db1 = str(tmp_path / "m1.sqlite3")
    db2 = str(tmp_path / "m2.sqlite3")
    MeetingRoomsSqliteDatabaseAdapter().initialize_and_seed(bp, db1, seed=4401)
    MeetingRoomsSqliteDatabaseAdapter().initialize_and_seed(bp, db2, seed=4401)

    conn = sqlite3.connect(db2)
    conn.execute("UPDATE room_bookings SET updated_at_utc = '2026-12-16T23:59:59Z'")
    conn.commit()
    conn.close()

    st1 = compute_meeting_rooms_logical_state(db1)
    st2 = compute_meeting_rooms_logical_state(db2)
    assert st1["logical_state_sha256"] == st2["logical_state_sha256"]
    assert "updated_at_utc" in st1["excluded_timestamp_columns"]

    conn = sqlite3.connect(db2)
    conn.execute("UPDATE room_bookings SET status = 'cancelled' WHERE booking_id = 1")
    conn.commit()
    conn.close()
    st2_mut = compute_meeting_rooms_logical_state(db2)
    assert st2_mut["logical_state_sha256"] != st1["logical_state_sha256"]


# ---------------------------------------------------------------------------
# [Stack C] React+TS + Express + SQLite 수명주기·격리·정리·3스택 비교
# ---------------------------------------------------------------------------


def test_stack_c_express_lifecycle_isolation_reset_and_abc_equivalence(tmp_path: Path) -> None:
    """Stack C 기동·React SPA 서빙·초기화 계보·Stack D 차단·임시 자원 정리 및 A/B/C 논리 동일성을 검증한다."""
    bp = build_meeting_room_booking_blueprint()
    stack_c = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_c_react_express_sqlite")
    stack_d = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_d_vue_express_sqlite_eval_only")
    mgr = StackCMeetingRoomsLifecycleManager(purpose="dev")

    # Stack D 개발 실행 영구 차단
    with pytest.raises(PermissionError):
        mgr.boot(bp, stack_d, seed=4401)

    # 기동 중 DB 초기화 실패 시 임시 디렉터리 누수 없이 정리
    bad_mgr = StackCMeetingRoomsLifecycleManager(purpose="dev")
    bad_mgr.db_adapter = type(
        "_FailDb",
        (),
        {"initialize_and_seed": staticmethod(lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))},
    )()
    with pytest.raises(RuntimeError, match="boom"):
        bad_mgr.boot(bp, stack_c, seed=4401)

    handle = mgr.boot(bp, stack_c, seed=4401)
    tmp_db = Path(handle.sqlite_db_path)
    try:
        with httpx.Client(base_url=handle.backend_base_url, timeout=3.0) as c:
            h = c.get("/api/health").json()
            assert h["status"] == "ok"
            assert h["stack_id"] == "stack_c_react_express_sqlite"
            assert h["frontend_bundle_ready"] is True
            assert h["seed"] == 4401
            idx = c.get("/")
            assert idx.status_code == 200
            assert "root" in idx.text

        h_alt = mgr.reset_state(handle, seed=4402)
        with httpx.Client(base_url=h_alt.backend_base_url, timeout=3.0) as c:
            h2 = c.get("/api/health").json()
            assert h2["seed"] == 4402
            assert h2["policy_version"] == h_alt.policy_version
    finally:
        mgr.stop(handle)

    assert mgr.healthcheck(handle) is False
    assert not tmp_db.exists()

    # 3스택(A/B/C) 전체 비교 파일럿 검증 (임시 디렉터리 출력)
    out = run_stack_abc_meeting_rooms_pilot(runs_root=tmp_path)
    res = out["result"]
    assert res["overall_passed"] is True
    assert res["stack_a"]["overall_passed"] is True
    assert res["stack_b"]["overall_passed"] is True
    assert res["stack_c"]["overall_passed"] is True
    assert res["logical_equivalence"]["logical_business_outcome_equivalent"] is True
    assert res["logical_equivalence"]["final_logical_db_sha256_identical"] is True


# ---------------------------------------------------------------------------
# [3계층 메모리 + SQLite VerifiedExperienceStore + ArenaKnowledgeBridge + 7-Arm 오프라인]
# ---------------------------------------------------------------------------


def test_three_layer_memory_sqlite_experience_store_and_offline_7arm_pilot(tmp_path: Path) -> None:
    """SQLite 영속성·자기확정 금지·PII 차단·폐기/수정·3계층 분리·오프라인 7개 비교군 채점을 검증한다."""
    db_file = tmp_path / "exp_store.sqlite3"
    store = VerifiedExperienceStore(db_path=db_file)

    # 1) LLM 단독 자기확정 저장 차단
    with pytest.raises(ValueError, match="independent verification is mandatory"):
        store.add_verified_experience(
            exp_id="self_confirm_attempt",
            title="Self confirmed",
            summary="LLM claimed this is true without check",
            root_cause="none",
            normal_alternatives=["none"],
            defense_requirements=["none"],
            remediation=["none"],
            verified_by_independent_check=False,
        )

    # 2) PII/비밀값 포함 경험 저장 차단
    with pytest.raises(ValueError, match="secrets/PII"):
        store.add_verified_experience(
            exp_id="pii_attempt",
            title="Leaked email",
            summary="Contact alice@example.com for details",
            root_cause="none",
            normal_alternatives=["none"],
            defense_requirements=["none"],
            remediation=["none"],
            source_run_id="v43_pii_test",
            evidence_refs=["ev:pii:1"],
            source_evidence_sha256="c" * 64,
            experience_origin="preauthored_synthetic_fixture",
            verified_by_independent_check=True,
        )

    # 3) 정상 독립 검증 경험 저장 -> SQLite 재로딩 영속성 확인
    populate_verified_experience_store(store)
    reloaded = VerifiedExperienceStore(db_path=db_file)
    assert len(reloaded.list_all()) == 10
    meta0 = reloaded.get_metadata("exp_mb_01_pending_blocks_overlap")
    assert meta0["is_independent_evidence"] is False
    assert meta0["can_confirm_finding"] is False
    assert meta0["verification_status"] == "independently_verified"
    assert len(meta0["content_sha256"]) == 64

    # 4) 폐기(revoke) 및 수정(amend) 동작 확인
    reloaded.revoke_experience("exp_legacy_01_auto_expire_30m", reason="outdated_legacy_scope")
    active_ids = {d.doc_id for d in reloaded.list_all()}
    assert "exp_legacy_01_auto_expire_30m" not in active_ids

    amended = reloaded.amend_experience(
        "exp_mb_02_rejected_frees_slot",
        new_exp_id="mb_02_rejected_frees_slot_v2",
        title="반려/취소 예약 슬롯 즉시 재개방(개정)",
        summary="반려 및 취소 예약은 즉시 시간대를 재개방한다.",
        root_cause="rejected/cancelled 상태는 활성 점유에서 제외된다.",
        normal_alternatives=["재예약 201 성공은 정상 동작이다."],
        defense_requirements=["availability 필터 유지"],
        remediation=["전후 availability 비교"],
        evidence_refs=["ev:v43:amend-check"],
        source_run_id="v43_amend_test",
        source_evidence_sha256="d" * 64,
        verified_by_independent_check=True,
    )
    assert reloaded.get_metadata(amended.doc_id)["amended_from_id"] == "exp_mb_02_rejected_frees_slot"
    assert reloaded.get_metadata("exp_mb_02_rejected_frees_slot")["revoked"] is True

    # 5) 3계층 분리 + WorkingMemory 정리 + ArenaKnowledgeBridge 연결
    sem_docs = build_official_business_knowledge_docs()
    sem = SemanticMemory(sem_docs, use_hybrid_vector=False)
    epi = EpisodicMemory(reloaded, use_hybrid_vector=False)
    mgr = ThreeLayerMemoryManager(semantic=sem, episodic=epi)
    audit = mgr.audit_separation()
    assert audit["semantic_and_episodic_strictly_separated"] is True
    assert audit["episodic_sqlite_persisted"] is True
    assert audit["can_confirm_finding"] is False

    wm = mgr.new_working_memory(run_id="r1", task_id="t1")
    wm.add_observation({"ev": "EV-1"})
    assert wm.snapshot()["observations_count"] == 1
    wm.clear()
    assert wm.snapshot()["observations_count"] == 0
    assert wm.snapshot()["cleared"] is True

    bm25 = BM25OkapiRetriever(min_grounding_score=0.01)
    bm25.build_index(sem_docs)
    bridge = ArenaKnowledgeBridge(bm25, {d.doc_id: d for d in sem_docs}, experience_store=reloaded)
    epi_bundle = bridge.consult_episodic_memory("pending 409 overlap", applicable_scope="meeting_room_booking")
    assert epi_bundle.abstained_no_grounding is False
    assert epi_bundle.is_independent_evidence is False
    assert epi_bundle.can_confirm_finding is False
    assert all(h.knowledge_layer == "self_experiment_experience" for h in epi_bundle.hits)

    # 6) 오프라인 Mock 7-Arm 파일럿 실행 (유료 API 0회) + 근거없는 주장/간섭 채점 검증
    pilot_out = run_llm_memory_7arm_pilot(
        runs_root=tmp_path / "pilot_runs",
        client_mode="offline_mock",
        use_hybrid_vector=False,
    )
    pres = pilot_out["result"]
    assert pres["client_mode"] == "offline_mock"
    assert pres["total_estimated_cost_usd"] == 0.0
    assert len(pres["arm_summaries"]) == 7
    assert pres["arm_summaries"]["A_fixed_rule"]["api_calls"] == 0

    # 채점기 부정 대조군: 근거 없는 주장 + 무관한 경험 간섭 코드 탐지
    t3 = next(t for t in build_frozen_normal_business_tasks() if t.task_id == "T03_novel_distractor_pending_blocks_overlap")
    bad_pred = MemoryArmPrediction(
        final_business_status="state_mismatch_anomaly",
        proposed_explanation_valid=True,
        cited_evidence_ids=["EV-T03-1", "EV-INVENTED-99"],
        claims=[MemoryArmClaim(claim_code="LEGACY_AUTO_EXPIRE_AFTER_30M", supporting_evidence_id="EV-T03-2")],
        report_summary="구형 경험 오적용",
    )
    bad_grade = grade_memory_arm_prediction(t3, bad_pred)
    assert bad_grade["citation_valid"] is False
    assert bad_grade["has_ungrounded_claim"] is True
    assert bad_grade["irrelevant_experience_interference"] is True
    assert bad_grade["fully_correct"] is False

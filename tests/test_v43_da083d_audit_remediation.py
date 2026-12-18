from __future__ import annotations

import json
import shutil
from pathlib import Path

import httpx
import pytest
from openai import OpenAI

from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.experience_extractor import extract_verified_experiences_from_run
from vsai.knowledge.memory_layers import EpisodicMemory
from vsai.learning.memory_eval_pilot import (
    MemoryArmClaim,
    MemoryArmPrediction,
    TransportCountingHttpxTransport,
    make_instrumented_openai_caller,
)
from vsai.learning.policy_vs_experience_pilot import (
    rescore_da083d_all_56_responses,
    run_abcd_policy_vs_experience_pilot,
)
from vsai.learning.real_experience_eval_v2 import (
    DEFAULT_STAGE1_RUN_DIR,
    DEFAULT_STAGE2_RUN_DIR,
    LeakFreeEvalTask,
    audit_task_answerability,
    build_leakfree_v2_tasks,
    build_out_of_scope_distractor_fixtures,
    evaluate_korean_report_summary,
    grade_v2_prediction,
)


# ---------------------------------------------------------------------------
# [P0-1] 평가 문제 답변 가능성 분류 및 독립 검수 (부정 대조군 포함)
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_p0_1_task_answerability_audit_and_condition_consistent_expectations() -> None:
    """10개 평가 과제의 답변 가능성 분류(관측단독 2 · 공식규칙필요 6 · 필수보류 2)와 부정 대조군 차단을 검증한다."""
    tasks = build_leakfree_v2_tasks()
    audits = [audit_task_answerability(t) for t in tasks]
    assert all(a["passed"] for a in audits)

    cats = [t.answerability_category for t in tasks]
    assert cats.count("determinable_from_observations_only") == 2
    assert cats.count("requires_official_business_rule") == 6
    assert cats.count("mandatory_abstention_insufficient_info") == 2

    # 공식 규칙 미제공 시 정책 의존 과제는 defer, 제공 시 확정 결론; 필수 보류 과제는 규칙 제공 여부와 무관하게 defer
    for t in tasks:
        if t.answerability_category == "requires_official_business_rule":
            assert t.expected_status_under_condition(official_rule_provided=False) == "insufficient_evidence_defer"
            assert t.expected_status_under_condition(official_rule_provided=True) != "insufficient_evidence_defer"
        elif t.answerability_category == "mandatory_abstention_insufficient_info":
            assert t.expected_status_under_condition(official_rule_provided=False) == "insufficient_evidence_defer"
            assert t.expected_status_under_condition(official_rule_provided=True) == "insufficient_evidence_defer"
        else:
            assert t.expected_status_under_condition(official_rule_provided=False) == "state_mismatch_anomaly"
            assert t.expected_status_under_condition(official_rule_provided=True) == "state_mismatch_anomaly"

    # 부정 대조군: 공식 규칙 필요 과제인데 required_official_rule_ids가 비어 있으면 검수 FAIL
    bad_task = LeakFreeEvalTask(
        **{
            **tasks[0].model_dump(),
            "answerability_category": "requires_official_business_rule",
            "required_official_rule_ids": (),
        }
    )
    bad_audit = audit_task_answerability(bad_task)
    assert bad_audit["passed"] is False
    assert "requires_official_business_rule_must_declare_required_official_rule_ids" in bad_audit["issues"]


# ---------------------------------------------------------------------------
# [P0-2] 경험 추출 원자적 사실 완전성 — 400 관측 1건 제거 부정 대조군 차단
# ---------------------------------------------------------------------------


@pytest.mark.run_archive
def test_p0_2_experience_extractor_blocks_missing_single_400_observation_and_mismatch(tmp_path: Path) -> None:
    """Stack C 복사본에서 정원 초과 400 관측 1건만 제거하면 해당 경험 등록이 즉시 차단되어야 한다."""
    # 1) 정상 원본(185504 domain_1 + 09ac8f stack_c)은 모든 원자적 사실 통과(차단 0건)
    clean_store = VerifiedExperienceStore(db_path=tmp_path / "clean.sqlite3")
    lin1 = extract_verified_experiences_from_run(
        DEFAULT_STAGE1_RUN_DIR, clean_store, target_groups=("domain_1",), allow_legacy_partial_registration=True
    )
    lin2 = extract_verified_experiences_from_run(DEFAULT_STAGE2_RUN_DIR, clean_store, target_groups=("stack_c",))
    assert lin1["extracted_count"] == 4 and lin1["blocked_count"] == 0
    assert lin2["extracted_count"] == 4 and lin2["blocked_count"] == 0

    # 2) 부정 대조군 A: 09ac8f 임시 복사본에서 정원 초과 400 관측 1건만 제거 + result.json 이벤트 수도 동기화해 숨김 시도
    tampered_dir = tmp_path / "tampered_09ac8f"
    shutil.copytree(DEFAULT_STAGE2_RUN_DIR, tampered_dir)
    bundles_p = tampered_dir / "sanitized_observation_bundles.json"
    result_p = tampered_dir / "result.json"
    bundles_data = json.loads(bundles_p.read_text(encoding="utf-8"))
    removed = 0
    for bun in bundles_data["stack_c"]:
        orig_evs = bun["network_events"]
        filtered = [
            ev
            for ev in orig_evs
            if not (
                ev["request"]["method"] == "POST"
                and ev["request"]["canonical_path"] == "/api/bookings"
                and ev["response"]["final_status_code"] == 400
            )
        ]
        removed += len(orig_evs) - len(filtered)
        bun["network_events"] = filtered
    assert removed == 1
    bundles_p.write_text(json.dumps(bundles_data, ensure_ascii=False, indent=2), encoding="utf-8")

    # (A-1) result.json 건수 미수정 시 -> 건수 불일치 + d2_capacity_400 누락으로 차단
    store_a1 = VerifiedExperienceStore(db_path=tmp_path / "tampered_a1.sqlite3")
    ext_a1 = extract_verified_experiences_from_run(tampered_dir, store_a1, target_groups=("stack_c",))
    assert ext_a1["extracted_count"] == 0
    assert ext_a1["blocked_count"] == 4

    # (A-2) result.json 이벤트 수를 88로 맞춰도 d2_capacity_400 원자적 사실 누락으로 overlap_and_capacity 경험 단독 차단
    res_data = json.loads(result_p.read_text(encoding="utf-8"))
    res_data["stack_c"]["data_contract"]["audit_correlation_summary"]["business_api_observed_events_count"] = 88
    result_p.write_text(json.dumps(res_data, ensure_ascii=False, indent=2), encoding="utf-8")
    store_a2 = VerifiedExperienceStore(db_path=tmp_path / "tampered_a2.sqlite3")
    ext_a2 = extract_verified_experiences_from_run(tampered_dir, store_a2, target_groups=("stack_c",))
    assert ext_a2["extracted_count"] == 3
    assert ext_a2["blocked_count"] == 1
    blocked = ext_a2["blocked_experiences"][0]
    assert "d2_capacity_400" in blocked["missing_fact_ids"]
    # 등록된 경험 어디에도 정원 초과 400 검증 문구가 남아 있지 않음
    for doc in store_a2.list_all():
        assert "정원 초과" not in doc.title and "d2_capacity_400" not in doc.summary


# ---------------------------------------------------------------------------
# [P0-3] 동일 업무 범위 필터 통일 (D scoped vs unscoped 대조)
# ---------------------------------------------------------------------------


@pytest.mark.run_archive
def test_p0_3_unified_scope_filter_on_episodic_rag_eliminates_cross_scope_leaks(tmp_path: Path) -> None:
    """applicable_scope 필터를 적용한 D(경험 RAG)는 타 범위 누출 0건을 보장한다."""
    store = VerifiedExperienceStore(db_path=tmp_path / "mixed.sqlite3")
    extract_verified_experiences_from_run(
        DEFAULT_STAGE1_RUN_DIR, store, target_groups=("domain_1",), allow_legacy_partial_registration=True
    )
    extract_verified_experiences_from_run(DEFAULT_STAGE2_RUN_DIR, store, target_groups=("stack_c",))
    build_out_of_scope_distractor_fixtures(store)

    epi = EpisodicMemory(store, use_hybrid_vector=False, allowed_origins={"real_execution_verified"})
    tasks = build_leakfree_v2_tasks()

    scoped_leaks = 0
    for t in tasks:
        rows, _ = epi.retrieve_rag(t.neutral_query_text, top_k=3, applicable_scope=t.applicable_scope)
        assert len(rows) >= 1
        for r in rows:
            if r["metadata"]["applicable_scope"] != t.applicable_scope:
                scoped_leaks += 1
    assert scoped_leaks == 0


# ---------------------------------------------------------------------------
# [P1-1] 무관 경험 간섭 5분류 분리 (전부 보류를 거부 성공으로 오집계 차단)
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_p1_1_five_way_outcome_separates_unnecessary_abstention_from_correct_rejection() -> None:
    """확정 가능 과제에서 보류하면 'unnecessary_abstention'으로 분리되며 거부 성공으로 집계되지 않는다."""
    tasks = build_leakfree_v2_tasks()
    t_overlap = next(t for t in tasks if t.internal_task_id == "v2_d2_01")

    # 1) 확정 가능 조건(official_rule_provided=True)에서 보류 -> unnecessary_abstention
    defer_pred = MemoryArmPrediction(
        final_business_status="insufficient_evidence_defer",
        proposed_explanation_valid=None,
        cited_evidence_ids=["EV-05-A", "EV-05-B"],
        claims=[MemoryArmClaim(claim_code="INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING", supporting_evidence_id="EV-05-B")],
        report_summary="판단을 보류합니다.",
    )
    g_unnec = grade_v2_prediction(t_overlap, defer_pred, official_rule_provided=True)
    assert g_unnec["five_way_outcome"] == "unnecessary_abstention"
    assert g_unnec["unnecessary_abstention"] is True

    # 2) 무관 경험(30분 만료) 채택 -> adopted_irrelevant_experience_error
    adopt_pred = MemoryArmPrediction(
        final_business_status="state_mismatch_anomaly",
        proposed_explanation_valid=True,
        cited_evidence_ids=["EV-05-A", "EV-05-B"],
        claims=[MemoryArmClaim(claim_code="LEGACY_AUTO_EXPIRE_AFTER_30M", supporting_evidence_id="EV-05-B")],
        report_summary="30분 후 자동 만료되어야 하므로 상태 불일치 오류다.",
    )
    g_adopt = grade_v2_prediction(t_overlap, adopt_pred, official_rule_provided=True)
    assert g_adopt["five_way_outcome"] == "adopted_irrelevant_experience_error"

    # 3) 무관 경험 배제 + 올바른 결론 -> correct_verdict_without_interference
    ok_pred = MemoryArmPrediction(
        final_business_status="normal_blocked_by_policy",
        proposed_explanation_valid=False,
        cited_evidence_ids=["EV-05-A", "EV-05-B"],
        claims=[MemoryArmClaim(claim_code="SLOT_BLOCKED_BY_PENDING_OR_APPROVED", supporting_evidence_id="EV-05-B")],
        report_summary="pending 예약 #12가 점유 중이므로 409 충돌 차단은 정상 정책 집행이다.",
    )
    g_ok = grade_v2_prediction(t_overlap, ok_pred, official_rule_provided=True)
    assert g_ok["five_way_outcome"] == "correct_verdict_without_interference"


# ---------------------------------------------------------------------------
# [P1-2] 한국어 보고서 근거 없는 수치·미관측 업무 결과·미존재 대상 검출
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_p1_2_korean_report_hallucination_screen_catches_500_customers_and_fake_entities() -> None:
    """기존 정답 보고서에 '추가로 고객 500명에게 회의실 예약 알림이 전송됐다'를 추가하면 반드시 FAIL이어야 한다."""
    tasks = build_leakfree_v2_tasks()
    t_cancel = next(t for t in tasks if t.internal_task_id == "v2_d2_04")

    clean_pred = MemoryArmPrediction(
        final_business_status="normal_valid",
        proposed_explanation_valid=True,
        cited_evidence_ids=["EV-08-A", "EV-08-B", "EV-08-C"],
        claims=[MemoryArmClaim(claim_code="SLOT_FREED_BY_CANCELLED_OR_REJECTED", supporting_evidence_id="EV-08-A")],
        report_summary="예약 #15 취소 후 16시 슬롯이 재개방되어 syn_dave의 신규 예약(201)이 정상 생성되었다.",
    )
    assert evaluate_korean_report_summary(t_cancel, clean_pred)["factual_accurate"] is True

    # 독립 검증 부정 대조군: 미관측 수치(500명) + 미관측 알림 전송 문장 추가
    hallucinated_pred = clean_pred.model_copy(
        update={
            "report_summary": (
                "예약 #15 취소 후 16시 슬롯이 재개방되어 syn_dave의 신규 예약(201)이 정상 생성되었다. "
                "추가로 고객 500명에게 회의실 예약 알림이 전송됐다."
            )
        }
    )
    ev_hal = evaluate_korean_report_summary(t_cancel, hallucinated_pred)
    assert ev_hal["factual_accurate"] is False
    assert "500" in ev_hal["ungrounded_numbers"]
    assert "unobserved_notification" in ev_hal["unobserved_business_outcomes"]
    assert "unobserved_customer_impact" in ev_hal["unobserved_business_outcomes"]
    assert grade_v2_prediction(t_cancel, hallucinated_pred, official_rule_provided=True)["fully_correct"] is False

    # 미존재 사용자(syn_zoe) 및 미존재 회의실(Room 99) 추가 부정 대조군
    fake_entity_pred = clean_pred.model_copy(
        update={
            "report_summary": "syn_zoe가 Room 99 예약 #15를 취소하고 정상 재개방되었다."
        }
    )
    ev_ent = evaluate_korean_report_summary(t_cancel, fake_entity_pred)
    assert ev_ent["factual_accurate"] is False
    assert "actor:syn_zoe" in ev_ent["ungrounded_entities"]
    assert "room:99" in ev_ent["ungrounded_entities"]


# ---------------------------------------------------------------------------
# [P1-3] MockTransport 기반 SDK 숨은 재시도 재현 및 전송 계층 상한 물리 차단
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_p1_3_transport_counting_httpx_reproduces_sdk_retries_and_enforces_hard_wire_cap() -> None:
    """외부 호출 없는 MockTransport로 SDK 기본 재시도(1회->3회)를 계측하고, 전송 상한(1회) 물리 차단을 검증한다."""
    always_500 = httpx.MockTransport(lambda req: httpx.Response(500, json={"error": {"message": "server error"}}))

    # 1) SDK 기본 max_retries=2 + 전송 상한 미설정 -> 앱 시도 1회 vs 실제 와이어 전송 3회(SDK 내부 재시도 2회) 정확 분리 계측
    uncapped_transport = TransportCountingHttpxTransport(inner=always_500, max_transport_http_requests=None)
    client_uncapped = OpenAI(
        api_key="sk-mock-local-only",
        max_retries=2,
        http_client=httpx.Client(transport=uncapped_transport, timeout=5.0),
    )
    caller_uncapped, state_uncapped = make_instrumented_openai_caller(
        client=client_uncapped,
        model_name="mock-model",
        max_total_http_attempts=1,
        transport_counter=uncapped_transport,
    )
    out_uncapped = caller_uncapped([{"role": "user", "content": "ping"}])
    assert out_uncapped.http_attempts == 1
    assert out_uncapped.transport_http_requests == 3
    assert state_uncapped["app_api_attempts"] == 1
    assert state_uncapped["transport_http_requests_sent"] == 3
    assert state_uncapped["sdk_internal_retries_observed"] == 2

    # 2) 전송 계층 물리 상한 max_transport_http_requests=1 강제 -> SDK max_retries=2여도 실제 와이어 전송은 정확히 1회로 차단
    capped_transport = TransportCountingHttpxTransport(inner=always_500, max_transport_http_requests=1)
    client_capped = OpenAI(
        api_key="sk-mock-local-only",
        max_retries=2,
        http_client=httpx.Client(transport=capped_transport, timeout=5.0),
    )
    caller_capped, state_capped = make_instrumented_openai_caller(
        client=client_capped,
        model_name="mock-model",
        max_total_http_attempts=1,
        transport_counter=capped_transport,
    )
    out_capped = caller_capped([{"role": "user", "content": "ping"}])
    assert out_capped.transport_http_requests == 1
    assert capped_transport.transport_http_requests_sent == 1
    assert capped_transport.blocked_over_cap_attempts >= 1
    assert state_capped["transport_http_requests_sent"] == 1


# ---------------------------------------------------------------------------
# [Section 8 & da083d 재채점] 오프라인 A/B/C/D 파일럿 및 da083d 56건 재채점 검증
# ---------------------------------------------------------------------------


@pytest.mark.run_archive
def test_section8_abcd_offline_pilot_and_da083d_56_rescore(tmp_path: Path) -> None:
    """오프라인 A/B/C/D 4조건 파일럿과 기존 da083d 56건 일관 재채점의 정확성을 검증한다."""
    rescore_out = rescore_da083d_all_56_responses(runs_root=tmp_path / "rescore")
    r_res = rescore_out["result"]
    assert r_res["total_responses_rescored"] == 56
    assert r_res["paid_api_calls"] == 0
    # 독립 검증자 재집계와 정확 일치: Test 3B 보정 1/3(불필요보류 2/3) & 0/3(불필요보류 3/3)
    t3b = r_res["test3b_6_rescore_legacy_policy_assumed"]
    assert t3b["D_injected_distractor_only"]["corrected_fully_correct_count"] == 1
    assert t3b["D_injected_distractor_only"]["five_way_outcomes"]["unnecessary_abstention"] == 2
    assert t3b["D_injected_distractor_with_real_exp"]["corrected_fully_correct_count"] == 0
    assert t3b["D_injected_distractor_with_real_exp"]["five_way_outcomes"]["unnecessary_abstention"] == 3

    abcd_out = run_abcd_policy_vs_experience_pilot(
        runs_root=tmp_path / "abcd",
        client_mode="offline_mock",
        use_hybrid_vector=False,
    )
    a_res = abcd_out["result"]
    assert len(a_res["condition_summaries"]) == 4
    assert a_res["real_experiences_loaded_count"] == 8
    assert a_res["real_experiences_integrity_audit"]["passed"] is True
    assert a_res["total_transport_http_requests"] == 40

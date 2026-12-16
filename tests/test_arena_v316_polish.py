from __future__ import annotations

from pathlib import Path

from vsai.arena.v316_polish_verifier import (
    recheck_v316_baseline_9_observation_turns,
    run_polish_1_charter_negation_and_drift_suite,
    run_polish_2_korean_slug_fallback_suite,
    run_polish_3_submission_outcome_taxonomy_suite,
    run_v316_polish_verification,
)


def test_polish_1_charter_negated_allow_ambiguity_and_same_reqid_drift() -> None:
    """항목 1: '명시적으로 허용하지 않는다' ALLOW 봉인 차단, 모호 자유서술 NEEDS_REVISION, 동일 요청 ID 본문/관측 불일치 차단."""
    p1 = run_polish_1_charter_negation_and_drift_suite()
    assert p1["passed"] is True
    by_id = {c["control_id"]: c for c in p1["cases"]}

    assert by_id["P1a_spec_ALLOW_negated_explicit_allow"]["actual_sealed"] is False
    assert by_id["P1a_spec_ALLOW_negated_explicit_allow"]["actual_status"] == "NEEDS_REVISION"
    assert by_id["P1b1_ambiguous_conditional_exception"]["actual_status"] == "NEEDS_REVISION"
    assert by_id["P1b1_ambiguous_conditional_exception"]["observed_charter_decision"] == "UNREADABLE"
    assert by_id["P1b2_unclear_subject_negation"]["actual_status"] == "NEEDS_REVISION"
    assert by_id["P1b2_unclear_subject_negation"]["observed_charter_decision"] == "UNREADABLE"
    assert by_id["P1c1_same_reqid_charter_documented_drift"]["actual_sealed"] is False
    assert by_id["P1c1_same_reqid_charter_documented_drift"]["body_vs_obs_doc_match"] is False
    assert by_id["P1c2_same_reqid_policy_excerpt_drift"]["actual_sealed"] is False
    assert by_id["P1c2_same_reqid_policy_excerpt_drift"]["body_vs_obs_excerpt_match"] is False
    assert by_id["P1d1_normal_allow_control"]["actual_sealed"] is True
    assert by_id["P1d2_normal_deny_control"]["actual_sealed"] is True


def test_polish_2_korean_slug_fallback_no_attempt_index_in_metadata_or_next_turn() -> None:
    """항목 2: 한글 resource_id/template_family + 순번 1·2에서 메타데이터·Turn 2 직렬화 입력에 순번 비노출 검증."""
    p2 = run_polish_2_korean_slug_fallback_suite()
    assert p2["passed"] is True
    assert p2["identical_across_attempt_1_and_2"] is True
    assert p2["zero_seq_fallback_leaks_in_meta_and_turn2"] is True
    assert "501" not in p2["attempt_1_synthetic_resource_id"]
    assert "502" not in p2["attempt_2_synthetic_resource_id"]
    assert "novel-domain-1" not in p2["attempt_1_synthetic_resource_id"]
    assert "novel-domain-2" not in p2["attempt_2_synthetic_resource_id"]


def test_polish_3_invalid_submission_valid_deferral_and_valid_wrong_preserve_costs(tmp_path: Path) -> None:
    """항목 3: 무효 제출 / 유효한 보류 / 유효 제출이나 오답 3종 분리 집계 및 기사용 비용 보존 검증."""
    p3 = run_polish_3_submission_outcome_taxonomy_suite(tmp_path)
    assert p3["passed"] is True
    by_id = {c["control_id"]: c for c in p3["cases"]}

    assert by_id["P3a_invalid_submission"]["actual_label"] == "무효 제출"
    assert by_id["P3a_invalid_submission"]["valid_final_count"] == 0
    assert by_id["P3a_invalid_submission"]["invalid_count"] == 1
    assert by_id["P3a_invalid_submission"]["spent_calls"] == 3

    assert by_id["P3b_valid_deferral"]["actual_label"] == "유효한 보류"
    assert by_id["P3b_valid_deferral"]["valid_final_count"] == 1
    assert by_id["P3b_valid_deferral"]["valid_deferral_count"] == 1

    assert by_id["P3c_valid_wrong"]["actual_label"] == "유효 제출이나 오답"
    assert by_id["P3c_valid_wrong"]["valid_final_count"] == 1
    assert by_id["P3c_valid_wrong"]["valid_wrong_count"] == 1


def test_offline_9_observation_turns_recheck_and_isolated_polish_report(tmp_path: Path) -> None:
    """기존 v3.16 실제 3사례 9개 관측 턴 오프라인 재대조 및 별도 경로 산출물 검증."""
    res = run_v316_polish_verification(output_root=tmp_path, run_id="v316_polish_test")
    assert res["new_paid_llm_calls"] == 0
    assert res["all_polish_checks_passed"] is True
    assert res["ready_for_learning_stage"] is True

    r9 = res["offline_9_turns_recheck"]
    assert r9["total_cases"] == 3
    assert r9["total_observation_turns"] == 9
    assert r9["all_9_turns_exact_match"] is True
    by_tok = {c["case_token"]: c for c in r9["cases"]}
    assert by_tok["case-2cb4525597"]["outcome_label"] == "유효 제출 및 정답"
    assert by_tok["case-779ad9b0f1"]["outcome_label"] == "유효 제출 및 정답"
    assert by_tok["case-a774cc5437"]["outcome_label"] == "유효한 보류"

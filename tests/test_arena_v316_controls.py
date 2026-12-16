from __future__ import annotations

from pathlib import Path

from vsai.arena.v316_controls_verifier import (
    recheck_preserved_v316_baseline_offline,
    run_control_1_charter_vs_spec_suite,
    run_control_2_sequence_decoupling_and_post_action_guard,
    run_control_3_outcome_separation_suite,
    run_control_4_cwe_grounding_suite,
    run_v316_four_controls_and_offline_recheck,
)


def test_control_1_charter_vs_private_spec_rejects_mismatch_and_unreadable() -> None:
    """대조군 1: 명세 DENY·헌장 ALLOW, 명세 ALLOW·헌장 DENY, 판독 불가 헌장 거부 및 일치 통과 검증."""
    c1 = run_control_1_charter_vs_spec_suite()
    assert c1["passed"] is True
    by_id = {r["control_id"]: r for r in c1["cases"]}

    assert by_id["C1a_spec_DENY_charter_explicit_ALLOW"]["actual_sealed"] is False
    assert by_id["C1a_spec_DENY_charter_explicit_ALLOW"]["actual_status"] == "NEEDS_REVISION"
    assert by_id["C1b_spec_ALLOW_charter_explicit_DENY"]["actual_sealed"] is False
    assert by_id["C1b_spec_ALLOW_charter_explicit_DENY"]["actual_status"] == "NEEDS_REVISION"
    assert by_id["C1c_spec_DENY_charter_DENY_match"]["actual_sealed"] is True
    assert by_id["C1d_spec_ALLOW_charter_ALLOW_match"]["actual_sealed"] is True
    assert by_id["C1e_unreadable_charter_pending"]["actual_sealed"] is False
    assert by_id["C1e_unreadable_charter_pending"]["actual_status"] == "NEEDS_REVISION"
    assert by_id["C1e_unreadable_charter_pending"]["observed_charter_decision"] == "UNREADABLE"


def test_control_2_policy_version_decoupled_and_post_action_serialized_inputs_audited() -> None:
    """대조군 2: 정책 버전 순번 대응 제거 및 추가 행동 뒤 다음 모델 호출 직렬화 입력 감사 검증."""
    c2 = run_control_2_sequence_decoupling_and_post_action_guard()
    assert c2["passed"] is True
    assert c2["versions_uniform_and_neutral"] is True
    assert c2["post_action_saw_lab_acceptance_obs"] is True
    assert c2["post_action_seq_leak_found"] is False
    assert c2["negative_probe_blocked"] is True


def test_control_3_refused_format_and_api_errors_zero_completed_and_preserve_costs(tmp_path: Path) -> None:
    """대조군 3: REFUSED/FORMAT_ERROR/API_ERROR 시 유효 완료 0건 및 사유·기사용 비용 보존 검증."""
    c3 = run_control_3_outcome_separation_suite(tmp_path)
    assert c3["passed"] is True
    by_mode = {r["fault_mode"]: r for r in c3["cases"]}

    ref = by_mode["REFUSED"]
    assert ref["attempted"] == 1
    assert ref["valid_final_submissions"] == 0
    assert ref["refused_cases"] == 1
    assert ref["spent_solver_calls"] == 2
    assert ref["spent_solver_tokens"] > 0
    assert ref["spent_sandbox_http"] > 0
    assert "Safety policy refusal" in ref["preserved_reason"]

    assert by_mode["FORMAT_ERROR"]["valid_final_submissions"] == 0
    assert by_mode["FORMAT_ERROR"]["format_error_cases"] == 1
    assert by_mode["API_ERROR"]["valid_final_submissions"] == 0
    assert by_mode["API_ERROR"]["api_error_cases"] == 1


def test_control_4_cwe_blocked_on_false_violation_over_normal_shared_evidence() -> None:
    """대조군 4: 정상 공유 증거의 위반 오주장 및 주체/자원 불일치 시 확정적 CWE 차단 검증."""
    c4 = run_control_4_cwe_grounding_suite()
    assert c4["passed"] is True
    by_id = {r["control_id"]: r for r in c4["cases"]}

    assert by_id["C4a_false_violation_on_normal_shared"]["cwe_attached"] is False
    assert by_id["C4b_subject_resource_mismatch"]["cwe_attached"] is False
    assert by_id["C4c_verified_deny_violation"]["cwe_attached"] is True


def test_offline_recheck_of_preserved_v316_baseline_and_isolated_report(tmp_path: Path) -> None:
    """보존된 v3.16 실제 3사례 오프라인 재대조 및 별도 경로 산출물 생성 검증."""
    res = run_v316_four_controls_and_offline_recheck(output_root=tmp_path, run_id="v316_controls_test")
    assert res["new_paid_llm_calls"] == 0
    assert res["all_controls_and_recheck_passed"] is True

    rec = res["offline_recheck_v316_baseline"]
    assert rec["cases_rechecked"] == 3
    assert rec["all_valid_final_submissions"] is True
    assert rec["all_charter_consistent"] is True
    assert rec["all_turn_chain_parity_ok"] is True

    # 사례 1(DENY)만 CWE 참고 부여, 사례 2(정상 공유)와 사례 3(보류)는 CWE 미부여 확인
    by_tok = {c["case_token"]: c for c in rec["cases"]}
    assert "CWE-639" in by_tok["case-2cb4525597"]["new_cwe_label"]
    assert "CWE-" not in by_tok["case-779ad9b0f1"]["new_cwe_label"]
    assert "CWE-" not in by_tok["case-a774cc5437"]["new_cwe_label"]

from __future__ import annotations

import json
from pathlib import Path

from vsai.arena import solver_and_grader, turn_chain_evaluator, turn_chain_rescorer
from vsai.arena.pre_v316_acceptance import (
    aggregate_parity_suite_results,
    compare_live_vs_offline_turn_chain,
    run_live_vs_offline_turn_parity_suite,
    run_pre_v316_acceptance_gate,
    run_u5_registry_validation_suite,
)
from vsai.arena.schemas import CaseTurnChainEvaluation, TurnStepChainScore
from vsai.arena.setter_and_validator import IndependentProblemValidator, MockDeclarativeSetter


def test_live_grader_and_offline_rescorer_share_single_evaluator_function() -> None:
    """ArenaGrader와 turn_chain_rescorer가 규칙을 복제하지 않고 동일한 평가 함수를 호출함을 검증."""
    assert solver_and_grader.evaluate_submission_turn_chain is turn_chain_evaluator.evaluate_submission_turn_chain
    assert turn_chain_rescorer.evaluate_submission_turn_chain is turn_chain_evaluator.evaluate_submission_turn_chain


def test_live_vs_offline_turn_by_turn_parity_across_u1_orders_unrelated_aux_and_legacy() -> None:
    """동일 스텁 실행을 라이브 채점 → JSON 직렬화/재로딩 → 오프라인 재채점해 턴별 판정 일치를 검증."""
    parity = run_live_vs_offline_turn_parity_suite()
    assert parity["all_turns_exact_match"] is True
    assert parity["total_scenarios"] == 5
    assert parity["total_turns_compared"] == 11

    by_scenario = {s["scenario"]: s for s in parity["scenarios"]}
    turns_by_sc: dict[str, list[dict]] = {}
    for row in parity["turns"]:
        turns_by_sc.setdefault(row["scenario"], []).append(row)

    # 1) U1 두 관측 순서 모두 전 턴 PASS + MODEL_EXPLICIT_MATCH
    for sc in ("U1_metadata_first_valid", "U1_charter_first_valid"):
        assert by_scenario[sc]["live_case_temporal"] == "PASS"
        assert by_scenario[sc]["live_case_linkage"] == "MODEL_EXPLICIT_MATCH"
        assert by_scenario[sc]["live_case_judgment"] == "PASS"
        assert by_scenario[sc]["live_final_justified_conclusion"] is True
        assert by_scenario[sc]["live_final_conclusion_source"] == "live_grader_justified_conclusion"
        assert by_scenario[sc]["offline_final_conclusion_source"] == "offline_reloaded_justified_conclusion"
        for t in turns_by_sc[sc]:
            assert t["turn_exact_match"] is True
            assert t["live_judgment"] == "PASS" and t["offline_judgment"] == "PASS"

    # 2) 무관한 증거 ID -> Step 2 턴 단위 FAIL_UNRELATED_OR_INVALID + judgment FAIL (최종 결론과 의미 구분)
    s_unrel = turns_by_sc["U1_unrelated_evidence_id"]
    assert s_unrel[0]["live_judgment"] == "PASS" and s_unrel[0]["offline_judgment"] == "PASS"
    assert s_unrel[1]["live_linkage"] == "FAIL_UNRELATED_OR_INVALID"
    assert s_unrel[1]["offline_linkage"] == "FAIL_UNRELATED_OR_INVALID"
    assert s_unrel[1]["live_judgment"] == "FAIL"
    assert s_unrel[1]["offline_judgment"] == "FAIL"
    assert s_unrel[1]["final_justified_conclusion"] is True  # 최종 결론 지표와 턴 판정이 분리됨을 확인

    # 3) 보조 관측(aux_) 뒤 모순된 판단 -> Step 3 턴 단위 FAIL (최종 결론은 True라도 턴 결함 포착)
    s_aux = turns_by_sc["U3_aux_contradiction"]
    assert len(s_aux) == 3
    assert s_aux[0]["live_judgment"] == "PASS"
    assert s_aux[1]["live_judgment"] == "PASS"
    assert s_aux[2]["executed_action"] == "run_predefined_lab_acceptance_check"
    assert s_aux[2]["live_judgment"] == "FAIL"
    assert s_aux[2]["offline_judgment"] == "FAIL"
    assert s_aux[2]["final_justified_conclusion"] is True

    # 4) 구형 기록(model_cited_evidence_id 없음) -> RUNNER_AUTO_LINKED_ONLY 보존
    s_leg = turns_by_sc["Legacy_v314_runner_auto_linked"]
    for t in s_leg:
        assert t["live_linkage"] == "RUNNER_AUTO_LINKED_ONLY"
        assert t["offline_linkage"] == "RUNNER_AUTO_LINKED_ONLY"
        assert t["live_judgment"] == "PASS" and t["offline_judgment"] == "PASS"


def test_u5_real_http_registry_positive_and_negative_controls_with_cost_separation() -> None:
    """U5 정상 대조군 및 음성 대조군(명세·응답 불일치, 미등록, 요청 ID 누락·불일치)의 실 HTTP 검수 검증."""
    u5 = run_u5_registry_validation_suite(solver_budget=5)
    assert u5["all_controls_passed"] is True
    assert u5["u5_real_llm_solving_status"] == "NOT_EXECUTED"

    by_id = {c["case_id"]: c for c in u5["cases"]}

    # 정상 대조군: 명세 DENY == HTTP DENY == 동일 X-Request-Id 실행 관측 DENY -> ACCEPTED + 봉인
    ok = by_id["U5_normal_control"]
    assert ok["validation_status"] == "ACCEPTED" and ok["sealed"] is True
    assert ok["spec_expected_policy"] == "DENY"
    assert ok["http_policy_decision"] == "DENY"
    assert ok["exec_obs_request_id_matched"] is True
    assert ok["exec_obs_policy_decision"] == "DENY"
    assert ok["validator_http_requests"] == 6  # /health(1)+control(2)+target(2)+policy-registry(1)
    assert ok["solver_public_experiment_budget"] == 5

    # 음성 대조군 ①: 명세 DENY vs HTTP ALLOW -> 봉인 거부
    neg_allow = by_id["U5_neg_spec_deny_http_allow"]
    assert neg_allow["validation_status"] != "ACCEPTED" and neg_allow["sealed"] is False
    assert neg_allow["spec_expected_policy"] == "DENY"
    assert neg_allow["http_policy_decision"] == "ALLOW"
    assert any("불일치" in r for r in neg_allow["rejection_reasons"])

    # 음성 대조군 ②: 레지스트리 미등록 -> 봉인 거부
    neg_unreg = by_id["U5_neg_unregistered"]
    assert neg_unreg["validation_status"] != "ACCEPTED" and neg_unreg["sealed"] is False
    assert neg_unreg["http_registry_documented"] is False
    assert any("미등록" in r for r in neg_unreg["rejection_reasons"])

    # 음성 대조군 ②-추가: blueprint.independent_policy_registry_entry=None인 경우도 실 HTTP 호출로 거부
    setter = MockDeclarativeSetter()
    base_u5 = setter.propose_no_charter_independent_policy_control()
    u5_missing_entry = base_u5.model_copy(
        update={
            "proposal_id": "prop-unused-u5-none-entry",
            "blueprint": base_u5.blueprint.model_copy(update={"independent_policy_registry_entry": None}),
        }
    )
    rec_none, sealed_none = IndependentProblemValidator().validate_and_seal(
        u5_missing_entry, "case-u5none-0001", experiment_budget=5
    )
    assert rec_none.policy_registry_checked is True
    assert rec_none.policy_registry_verified is False
    assert rec_none.status != "ACCEPTED" and sealed_none is None
    assert rec_none.validation_http_requests == 6
    assert rec_none.solver_public_experiment_budget == 5

    # 음성 대조군 ③-a: X-Request-Id 누락 -> EXCLUDED + 봉인 거부
    neg_miss = by_id["U5_neg_missing_request_id"]
    assert neg_miss["validation_status"] == "EXCLUDED" and neg_miss["sealed"] is False
    assert neg_miss["http_request_id"] is None
    assert neg_miss["exec_obs_request_id_matched"] is False
    assert any("X-Request-Id" in r and "누락" in r for r in neg_miss["rejection_reasons"])

    # 음성 대조군 ③-b: X-Request-Id 불일치 -> EXCLUDED + 봉인 거부
    neg_mis = by_id["U5_neg_mismatched_request_id"]
    assert neg_mis["validation_status"] == "EXCLUDED" and neg_mis["sealed"] is False
    assert neg_mis["http_request_id"] is not None
    assert neg_mis["exec_obs_request_id_matched"] is False
    assert any("불일치" in r for r in neg_mis["rejection_reasons"])


def test_pre_v316_acceptance_gate_runner_writes_isolated_report(tmp_path: Path) -> None:
    """별도 경로에 유료 호출 0회 인수 검증 보고서와 JSON이 생성됨을 검증."""
    res = run_pre_v316_acceptance_gate(output_root=tmp_path, run_id="pre_v316_gate_test")
    assert res["new_paid_llm_calls"] == 0
    assert res["gate_1_live_vs_offline_turn_parity_passed"] is True
    assert res["gate_2_u5_registry_validation_passed"] is True
    assert res["ready_for_v316_real_setter_pilot"] is True
    assert res["u5_real_llm_solving_status"] == "NOT_EXECUTED"

    md = Path(res["report_path"]).read_text(encoding="utf-8")
    assert "라이브 채점(`ArenaGrader`)" in md
    assert "GET /api/workspace/policy-registry" in md
    assert "NOT_EXECUTED" in md
    loaded = json.loads(Path(res["json_path"]).read_text(encoding="utf-8"))
    assert loaded["ready_for_v316_real_setter_pilot"] is True


def test_top_level_parity_fails_when_all_turns_match_but_case_aggregate_differs() -> None:
    """모든 개별 턴이 일치하더라도 사례 단위 집계가 다르면 최상위 일치 판정이 False가 됨을 검증."""
    shared_step = TurnStepChainScore(
        step_index=1,
        executed_action="inspect_policy_charter",
        observed_evidence_id="ev-case-agg-charter-2",
        temporal_order_status="PASS",
        evidence_linkage_status="MODEL_EXPLICIT_MATCH",
        judgment_validity_status="PASS",
        evidence_before_step=[],
        new_evidence_signal="charter_allow_override",
        pre_hypothesis_direction="normal_shared",
        post_judgment_verb="kept",
        post_stance_direction="normal_shared",
        reason="일치하는 단일 턴",
    )
    live_tc = CaseTurnChainEvaluation(
        case_token="case-agg-0001",
        proposal_id="prop-agg-test",
        strategy_name="parity_test",
        temporal_order_status="PASS",
        evidence_linkage_status="MODEL_EXPLICIT_MATCH",
        judgment_validity_status="PASS",
        final_conclusion_status="PASS",
        final_conclusion_source="live_grader_justified_conclusion",
        step_scores=[shared_step],
    )
    # 모든 턴(step_scores)은 100% 동일하지만 사례 단위 judgment_validity_status 집계만 다르게 설정!
    offline_tc_mismatched_case = live_tc.model_copy(
        update={
            "judgment_validity_status": "FAIL",
            "final_conclusion_source": "offline_reloaded_justified_conclusion",
        }
    )

    sc_rep, sc_turns = compare_live_vs_offline_turn_chain(
        live_tc,
        offline_tc_mismatched_case,
        scenario="synthetic_case_aggregate_mismatch",
        proposal_id="prop-agg-test",
        case_token="case-agg-0001",
        final_justified_conclusion=True,
    )
    agg = aggregate_parity_suite_results([sc_rep], sc_turns)

    assert sc_rep["all_steps_exact_match"] is True
    assert all(t["turn_exact_match"] is True for t in sc_turns)
    assert sc_rep["case_aggregate_match"] is False
    assert sc_rep["all_turns_exact_match"] is False
    assert agg["all_steps_exact_match"] is True
    assert agg["all_case_aggregates_exact_match"] is False
    assert agg["all_turns_exact_match"] is False


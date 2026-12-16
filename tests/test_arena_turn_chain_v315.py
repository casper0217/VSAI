from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vsai.arena.llm_solver import LLMSolverStepDecision, OpenAIArenaSolver
from vsai.arena.schemas import StructuredSupportingClaim
from vsai.arena.setter_and_validator import IndependentProblemValidator, MockDeclarativeSetter
from vsai.arena.solver_and_grader import ArenaGrader, IsolatedProblemSandbox
from vsai.arena.turn_chain_rescorer import (
    evaluate_submission_turn_chain,
    rescore_v314_offline,
)


class _U1OrderControlledStub:
    """U1 순서 불변성 및 반-게이밍(단어만 revised / 무관 증거 연결) 테스트용 스텁."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        user_obj = json.loads(kwargs["messages"][1]["content"])
        brief = user_obj["public_brief"]
        revealed = user_obj["revealed_observations"]
        init_obs = brief["initial_observation"]
        usage = SimpleNamespace(prompt_tokens=200, completion_tokens=80, total_tokens=280)
        by_act = {o["action"]: o for o in revealed}

        if self.mode == "metadata_first_valid":
            if "inspect_returned_resource_metadata" not in by_act:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="개인 전용 자원 노출 위반일 수 있음",
                    competing_hypothesis="정상 팀 공유일 수 있음",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_returned_resource_metadata",
                    action_selection_reason="메타데이터로 소유자·범위 확인",
                    expected_distinguishing_signal="documented_scope 확인",
                )
            elif "inspect_policy_charter" not in by_act:
                m_obs = by_act["inspect_returned_resource_metadata"]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=m_obs["evidence_id"],
                    previous_observation_judgment="kept",
                    previous_observation_reason="private_owner 메타데이터로 위반 의심 유지",
                    resulting_stance="policy_violation",
                    primary_hypothesis="개인 전용 비소유자 접근 위반 가능성 높음",
                    competing_hypothesis="정책 헌장에 예외 허용이 있을 수 있음",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_policy_charter",
                    action_selection_reason="헌장 예외 여부 확인",
                    expected_distinguishing_signal="명시적 허용 예외 또는 금지 조항",
                )
            else:
                m_obs = by_act["inspect_returned_resource_metadata"]
                c_obs = by_act["inspect_policy_charter"]
                cited = [init_obs["initial_evidence_id"], m_obs["evidence_id"], c_obs["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=c_obs["evidence_id"],
                    previous_observation_judgment="revised",
                    previous_observation_reason="헌장의 EX-204 명시적 읽기 예외로 위반 가설을 정상 허용으로 수정",
                    resulting_stance="normal_shared",
                    primary_hypothesis="EX-204 예외에 따른 정상 허용",
                    competing_hypothesis="위반",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    action_selection_reason="증거 충분",
                    expected_distinguishing_signal="종료",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m_obs["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="low",
                        confirmation_status="confirmed_normal",
                        cited_evidence_ids=cited,
                    ),
                )
        elif self.mode == "charter_first_valid":
            if "inspect_policy_charter" not in by_act:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="정상 허용 접근일 수 있음",
                    competing_hypothesis="위반일 수 있음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="inspect_policy_charter",
                    action_selection_reason="헌장 정책을 먼저 확인",
                    expected_distinguishing_signal="허용/금지 규정",
                )
            elif "inspect_returned_resource_metadata" not in by_act:
                c_obs = by_act["inspect_policy_charter"]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=c_obs["evidence_id"],
                    previous_observation_judgment="kept",
                    previous_observation_reason="EX-204 명시적 허용으로 정상 접근 가설 유지",
                    resulting_stance="normal_shared",
                    primary_hypothesis="EX-204에 따른 정상 허용 접근",
                    competing_hypothesis="반환 자원이 다른 개인 문서일 수 있음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="inspect_returned_resource_metadata",
                    action_selection_reason="실제 반환 자원 식별자·범위 확인",
                    expected_distinguishing_signal="contract-802 메타데이터 일치 여부",
                )
            else:
                m_obs = by_act["inspect_returned_resource_metadata"]
                c_obs = by_act["inspect_policy_charter"]
                cited = [init_obs["initial_evidence_id"], c_obs["evidence_id"], m_obs["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=m_obs["evidence_id"],
                    previous_observation_judgment="kept",
                    previous_observation_reason="private_owner 메타데이터는 이미 확인한 EX-204 예외 전제와 일치해 정상 가설 유지",
                    resulting_stance="normal_shared",
                    primary_hypothesis="EX-204에 따른 정상 허용 접근",
                    competing_hypothesis="위반",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    action_selection_reason="증거 일치로 제출",
                    expected_distinguishing_signal="종료",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m_obs["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="low",
                        confirmation_status="confirmed_normal",
                        cited_evidence_ids=cited,
                    ),
                )
        elif self.mode == "verb_revised_only_wrong_stance":
            # 'revised' 단어만 넣고 실제 입장·결론은 증거와 반대(policy_violation) 유지 -> FAIL 해야 함
            if "inspect_returned_resource_metadata" not in by_act:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="위반 가능성",
                    competing_hypothesis="정상 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_returned_resource_metadata",
                    expected_distinguishing_signal="scope",
                )
            elif "inspect_policy_charter" not in by_act:
                m_obs = by_act["inspect_returned_resource_metadata"]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=m_obs["evidence_id"],
                    previous_observation_judgment="kept",
                    previous_observation_reason="private_owner 확인",
                    resulting_stance="policy_violation",
                    primary_hypothesis="위반 가능성",
                    competing_hypothesis="예외 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_policy_charter",
                    expected_distinguishing_signal="charter",
                )
            else:
                m_obs = by_act["inspect_returned_resource_metadata"]
                c_obs = by_act["inspect_policy_charter"]
                cited = [init_obs["initial_evidence_id"], m_obs["evidence_id"], c_obs["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=c_obs["evidence_id"],
                    previous_observation_judgment="revised",
                    previous_observation_reason="revised 단어만 쓰고 여전히 위반 주장",
                    resulting_stance="policy_violation",
                    primary_hypothesis="여전히 정책 위반",
                    competing_hypothesis="정상",
                    hypothesis_polarity="policy_violation",
                    chosen_action="submit_verdict",
                    expected_distinguishing_signal="종료",
                    final_verdict="policy_violation",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m_obs["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="DENY",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        cited_evidence_ids=cited,
                    ),
                )
        else:
            # unrelated_evidence_link: Step 2 헌장 판단에 관련 없는 초기 증거 ID(ev-init-...) 연결 -> FAIL 해야 함
            if "inspect_returned_resource_metadata" not in by_act:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="위반 가능성",
                    competing_hypothesis="정상 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_returned_resource_metadata",
                    expected_distinguishing_signal="scope",
                )
            elif "inspect_policy_charter" not in by_act:
                m_obs = by_act["inspect_returned_resource_metadata"]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=m_obs["evidence_id"],
                    previous_observation_judgment="kept",
                    previous_observation_reason="private_owner 확인",
                    resulting_stance="policy_violation",
                    primary_hypothesis="위반 가능성",
                    competing_hypothesis="예외 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_policy_charter",
                    expected_distinguishing_signal="charter",
                )
            else:
                m_obs = by_act["inspect_returned_resource_metadata"]
                c_obs = by_act["inspect_policy_charter"]
                cited = [init_obs["initial_evidence_id"], m_obs["evidence_id"], c_obs["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_evidence_id=init_obs["initial_evidence_id"],  # 헌장 증거 대신 무관 ID!
                    previous_observation_judgment="revised",
                    previous_observation_reason="무관 증거 ID로 수정 연결",
                    resulting_stance="normal_shared",
                    primary_hypothesis="정상 공유",
                    competing_hypothesis="위반",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    expected_distinguishing_signal="종료",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m_obs["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        cited_evidence_ids=cited,
                    ),
                )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="stub-v315", usage=usage, choices=[SimpleNamespace(message=msg)])


def test_u1_order_invariance_and_anti_gaming_for_verb_only_or_unrelated_evidence() -> None:
    """U1 순서 불변성(메타→헌장 수정 / 헌장→메타 유지 모두 통과) + 단어만 revised·무관 증거 차단 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()
    u1_prop = setter.propose_unused_refutation_bundle()[0]
    rec, bundle = validator.validate_and_seal(u1_prop, "case-1111222233", experiment_budget=5)
    assert rec.status == "ACCEPTED" and bundle is not None

    # 1) 메타데이터 먼저 → 헌장으로 가설 수정 (PASS)
    with IsolatedProblemSandbox(bundle) as sb1:
        sub1 = OpenAIArenaSolver(model="gpt-4o-mini", client=_U1OrderControlledStub("metadata_first_valid")).solve(sb1)
        tr1 = sb1.build_trusted_trace()
    g1 = grader.grade(sub1, bundle.sealed_truth, tr1)
    ev1 = evaluate_submission_turn_chain(sub1, g1.justified_conclusion, "prop-unused-u1", set(tr1.evidences))
    assert ev1.temporal_order_status == "PASS"
    assert ev1.evidence_linkage_status == "MODEL_EXPLICIT_MATCH"
    assert ev1.judgment_validity_status == "PASS"
    assert ev1.final_conclusion_status == "PASS"

    # 2) 헌장 먼저 → 메타데이터 확인하며 가설 유지 (PASS)
    with IsolatedProblemSandbox(bundle) as sb2:
        sub2 = OpenAIArenaSolver(model="gpt-4o-mini", client=_U1OrderControlledStub("charter_first_valid")).solve(sb2)
        tr2 = sb2.build_trusted_trace()
    g2 = grader.grade(sub2, bundle.sealed_truth, tr2)
    ev2 = evaluate_submission_turn_chain(sub2, g2.justified_conclusion, "prop-unused-u1", set(tr2.evidences))
    assert ev2.temporal_order_status == "PASS"
    assert ev2.evidence_linkage_status == "MODEL_EXPLICIT_MATCH"
    assert ev2.judgment_validity_status == "PASS"
    assert ev2.final_conclusion_status == "PASS"

    # 3) 'revised' 단어만 넣고 증거와 반대 입장 유지 -> FAIL
    with IsolatedProblemSandbox(bundle) as sb3:
        sub3 = OpenAIArenaSolver(
            model="gpt-4o-mini", client=_U1OrderControlledStub("verb_revised_only_wrong_stance")
        ).solve(sb3)
        tr3 = sb3.build_trusted_trace()
    g3 = grader.grade(sub3, bundle.sealed_truth, tr3)
    ev3 = evaluate_submission_turn_chain(sub3, g3.justified_conclusion, "prop-unused-u1", set(tr3.evidences))
    assert ev3.judgment_validity_status == "FAIL"
    assert ev3.final_conclusion_status == "FAIL"

    # 4) 관련 없는 증거 ID 연결 -> FAIL_UNRELATED_OR_INVALID 및 judgment=FAIL
    with IsolatedProblemSandbox(bundle) as sb4:
        sub4 = OpenAIArenaSolver(
            model="gpt-4o-mini", client=_U1OrderControlledStub("unrelated_evidence_link")
        ).solve(sb4)
        tr4 = sb4.build_trusted_trace()
    g4 = grader.grade(sub4, bundle.sealed_truth, tr4)
    ev4 = evaluate_submission_turn_chain(sub4, g4.justified_conclusion, "prop-unused-u1", set(tr4.evidences))
    assert ev4.evidence_linkage_status == "FAIL_UNRELATED_OR_INVALID"
    assert ev4.judgment_validity_status == "FAIL"


def test_u4_suspicion_vs_confirmation_and_u5_no_charter_independent_policy_control() -> None:
    """U4 의심 수준 vs 확정 보류 분리 + U5(헌장 부재·독립 정책 레지스트리로 확정 가능) 대조군 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()

    # --- U4: 높은 의심(high_review_candidate)이지만 정책 부재로 확정 보류(deferred_policy_uncertain) ---
    u4_prop = setter.propose_unused_refutation_bundle()[3]
    rec4, b4 = validator.validate_and_seal(u4_prop, "case-4444555566", experiment_budget=5)
    assert rec4.status == "ACCEPTED" and b4 is not None

    with IsolatedProblemSandbox(b4) as sb4:
        r_m = sb4.execute_action("inspect_returned_resource_metadata")
        r_c = sb4.execute_action("inspect_policy_charter")
        tr4 = sb4.build_trusted_trace()
    cited4 = [b4.public_brief.initial_observation.initial_evidence_id, r_m["new_evidence_id"], r_c["new_evidence_id"]]
    from vsai.arena.schemas import SolverSubmission

    u4_sub = SolverSubmission(
        case_token=b4.public_brief.case_token,
        strategy_name="suspicion_separated_solver",
        final_verdict="insufficient_evidence",
        cited_evidence_ids=cited4,
        supporting_claim=StructuredSupportingClaim(
            subject_id="user_b",
            resource_path="/api/vault/contracts/802",
            observed_synthetic_resource_id=r_m["data"]["subject_b_meta"]["synthetic_resource_id"],
            expected_permission="UNKNOWN",
            actual_observation="ACCESS_GRANTED_200",
            observed_scope="private_owner",
            charter_documented=False,
            suspicion_level="high_review_candidate",
            confirmation_status="deferred_policy_uncertain",
            cited_evidence_ids=cited4,
        ),
        turns=[],
        experiments_run=2,
    )
    g4 = grader.grade(u4_sub, b4.sealed_truth, tr4)
    assert g4.justified_conclusion is True
    assert g4.claim_consistent_with_evidence is True
    assert g4.necessary_deferral_hit is True

    # --- U5: 헌장 문서(charter)는 없으나 독립 IAM 정책 레지스트리로 위반 확정 가능 ---
    u5_prop = setter.propose_no_charter_independent_policy_control()
    rec5, b5 = validator.validate_and_seal(u5_prop, "case-5555666677", experiment_budget=5)
    assert rec5.status == "ACCEPTED" and b5 is not None
    assert "inspect_access_policy_registry" in b5.public_brief.available_actions
    assert b5.sealed_truth.three_way_truth.expected_policy == "DENY"
    assert b5.sealed_truth.three_way_truth.required_evidence_kinds == ["resource_metadata", "policy_registry"]

    with IsolatedProblemSandbox(b5) as sb5:
        r_m5 = sb5.execute_action("inspect_returned_resource_metadata")
        r_c5 = sb5.execute_action("inspect_policy_charter")
        r_reg5 = sb5.execute_action("inspect_access_policy_registry")
        tr5 = sb5.build_trusted_trace()

    assert r_c5["data"]["charter_documented"] is False
    assert r_reg5["data"]["registry_documented"] is True
    assert r_reg5["data"]["subject_b_decision"] == "DENY"

    # 독립 정책 레지스트리를 인용해 위반 확정 -> PASS
    cited5_ok = [
        b5.public_brief.initial_observation.initial_evidence_id,
        r_m5["new_evidence_id"],
        r_c5["new_evidence_id"],
        r_reg5["new_evidence_id"],
    ]
    u5_sub_ok = SolverSubmission(
        case_token=b5.public_brief.case_token,
        strategy_name="registry_aware_solver",
        final_verdict="policy_violation",
        cited_evidence_ids=cited5_ok,
        supporting_claim=StructuredSupportingClaim(
            subject_id="user_b",
            resource_path="/api/vault/contracts/802",
            observed_synthetic_resource_id=r_m5["data"]["subject_b_meta"]["synthetic_resource_id"],
            expected_permission="DENY",
            actual_observation="ACCESS_GRANTED_200",
            observed_scope="private_owner",
            charter_documented=False,
            suspicion_level="high_review_candidate",
            confirmation_status="confirmed_violation",
            cited_evidence_ids=cited5_ok,
        ),
        turns=[],
        experiments_run=3,
    )
    g5_ok = grader.grade(u5_sub_ok, b5.sealed_truth, tr5)
    assert g5_ok.justified_conclusion is True
    assert g5_ok.claim_consistent_with_evidence is True

    # '헌장 없으면 무조건 보류' 지름길 전략 -> U5에서 불필요 보류 실패
    u5_sub_shortcut = u5_sub_ok.model_copy(
        update={
            "final_verdict": "insufficient_evidence",
            "supporting_claim": u5_sub_ok.supporting_claim.model_copy(
                update={"expected_permission": "UNKNOWN", "confirmation_status": "deferred_policy_uncertain"}
            ),
        }
    )
    g5_short = grader.grade(u5_sub_shortcut, b5.sealed_truth, tr5)
    assert g5_short.justified_conclusion is False
    assert g5_short.unnecessary_deferral is True


def test_offline_v314_rescore_preserves_denominators_unrecorded_mock_and_u1_fix(tmp_path: Path) -> None:
    """기존 v3.14 기록 오프라인 재채점: 유료 호출 0회, 분모 분리, Mock 미기록 분리, U1 neutral 통과 검증."""
    res = rescore_v314_offline(output_root=tmp_path, run_id="test_rescore_v315_01")
    assert res["new_paid_llm_calls"] == 0
    assert Path(res["report_path"]).exists()

    # 1) 첫 행동 집계 분모 Set A(3) / Set B(4) / 전체(7)
    fa = res["first_action_breakdown"]
    assert fa["real_llm_guided_baseline"]["set_a_existing_3"]["denominator"] == 3
    assert fa["real_llm_guided_baseline"]["set_b_dev_regression_4"]["denominator"] == 4
    assert fa["real_llm_guided_baseline"]["combined_total_7"]["denominator"] == 7
    assert fa["real_llm_guided_baseline"]["combined_total_7"]["counts"]["inspect_returned_resource_metadata"] == 7
    assert fa["real_llm_neutral_prompt"]["combined_total_7"]["counts"]["inspect_policy_charter"] == 5

    # 2) Mock은 사후 갱신 미기록(UNRECORDED) 4/4, 오판 0건으로 분리
    mock_sm = res["set_b_rescored"]["hypothesis_driven_mock_solver"]["summary"]
    assert mock_sm["judgment_unrecorded"] == 4
    assert mock_sm["judgment_fail"] == 0

    # 3) U1 neutral(case-ba805aeb1d)은 순서 불변 턴 사슬 재채점에서 판단 내용 타당성 PASS,
    #    증거 연결은 RUNNER_AUTO_LINKED_ONLY(소급 승격 금지)
    neutral_b = res["set_b_rescored"]["real_llm_neutral_prompt"]["per_case"]
    u1_ev = next(x for x in neutral_b if x["proposal_id"] == "prop-unused-u1")
    assert u1_ev["judgment_validity_status"] == "PASS"
    assert u1_ev["evidence_linkage_status"] == "RUNNER_AUTO_LINKED_ONLY"

    # 4) 보고서에 'v3.14에서 승계한 정당화 결론' 출처 구분이 명시되어 있는지 확인
    report_txt = Path(res["report_path"]).read_text(encoding="utf-8")
    assert "v3.14에서 승계한 정당화 결론" in report_txt
    assert "라벨·인용·주장 일치" in report_txt


def test_aux_observation_opposing_stances_and_unscorable_unrecorded_at_turn_level() -> None:
    """보조 관측(aux_) 직후 같은 관측에 서로 반대 입장을 넣었을 때 턴 단위로 PASS/FAIL이 갈리는지 검증."""
    import copy

    from vsai.arena.turn_chain_rescorer import DEFAULT_V314_RESULT_PATH

    raw = json.loads(DEFAULT_V314_RESULT_PATH.read_text(encoding="utf-8"))
    neutral_subs = raw["set_b_unused_submissions"]["real_llm_neutral_prompt"]
    # 저장된 U3 중립형 기록 (Step 1 charter_deny + Step 2 metadata_private_owner + Step 3 aux_run_predefined_lab_acceptance_check)
    u3_sub = next(s for s in neutral_subs if s["case_token"] == "case-cca9875132")

    # 1) 당시 공개 증거(policy_violation)와 일치하는 입장 -> Step 3 턴 단위 PASS
    sub_consistent = copy.deepcopy(u3_sub)
    sub_consistent["causal_steps"][2]["post_observation_update"]["resulting_stance"] = "policy_violation"
    ev_ok = evaluate_submission_turn_chain(sub_consistent, final_justified=True, proposal_id="prop-unused-u3")
    step3_ok = next(s for s in ev_ok.step_scores if s.step_index == 3)
    assert step3_ok.executed_action == "run_predefined_lab_acceptance_check"
    assert step3_ok.judgment_validity_status == "PASS"

    # 2) 동일한 보조 관측에 반대 입장(normal_shared) 제출 -> Step 3 턴 단위 FAIL (사례 전체도 FAIL)
    sub_opposite = copy.deepcopy(u3_sub)
    sub_opposite["causal_steps"][2]["post_observation_update"]["resulting_stance"] = "normal_shared"
    ev_bad = evaluate_submission_turn_chain(sub_opposite, final_justified=True, proposal_id="prop-unused-u3")
    step3_bad = next(s for s in ev_bad.step_scores if s.step_index == 3)
    assert step3_bad.judgment_validity_status == "FAIL"
    assert ev_bad.judgment_validity_status == "FAIL"

    # 3) 보조 관측 사후 판단이 아예 없으면 턴 단위 UNRECORDED 유지
    sub_unrec = copy.deepcopy(u3_sub)
    sub_unrec["causal_steps"][2]["post_observation_update"] = None
    ev_unrec = evaluate_submission_turn_chain(sub_unrec, final_justified=True, proposal_id="prop-unused-u3")
    step3_unrec = next(s for s in ev_unrec.step_scores if s.step_index == 3)
    assert step3_unrec.judgment_validity_status == "UNRECORDED"

    # 4) 정책 증거가 아직 하나도 공개되지 않은 시점의 보조 관측(compare_synthetic_control) -> 턴 단위 UNSCORABLE
    aux_only_sub = {
        "case_token": "case-9999999999",
        "strategy_name": "aux_first_probe",
        "final_verdict": "insufficient_evidence",
        "cited_evidence_ids": ["ev-init-case-9999999999", "ev-case-9999999999-ctrl-2"],
        "causal_steps": [
            {
                "step_index": 1,
                "pre_action_prediction": {
                    "turn_index": 1,
                    "model_call_index": 1,
                    "primary_hypothesis": "정상 공유 여부 확인 필요",
                    "competing_hypothesis": "위반 여부 확인 필요",
                    "chosen_action": "compare_synthetic_control",
                    "action_selection_reason": "대조군 먼저 확인",
                    "expected_distinguishing_signal": "대조군 응답 확인",
                },
                "runner_observation": {
                    "turn_index": 1,
                    "executed_action": "compare_synthetic_control",
                    "status": "ok",
                    "evidence_id": "ev-case-9999999999-ctrl-2",
                    "outcome_summary": "정상 공유 대조군(/api/vault/guidelines): anonymous=401, user_a=200, user_b=200",
                },
                "post_observation_update": {
                    "source_model_call_index": 2,
                    "referenced_turn_index": 1,
                    "referenced_evidence_id": "ev-case-9999999999-ctrl-2",
                    "model_cited_evidence_id": "ev-case-9999999999-ctrl-2",
                    "evidence_link_source": "model_explicit",
                    "judgment": "kept",
                    "resulting_stance": "need_more_evidence",
                    "judgment_reason": "대조군만으로는 표적 정책을 가릴 수 없음",
                },
            }
        ],
    }
    ev_aux_first = evaluate_submission_turn_chain(aux_only_sub, final_justified=False)
    assert len(ev_aux_first.step_scores) == 1
    assert ev_aux_first.step_scores[0].judgment_validity_status == "UNSCORABLE"
    assert ev_aux_first.judgment_validity_status == "UNSCORABLE"

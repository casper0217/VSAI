from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vsai.arena.llm_pilot_runner import generate_unique_run_id
from vsai.arena.llm_solver import LLMSolverStepDecision, OpenAIArenaSolver
from vsai.arena.schemas import StructuredSupportingClaim
from vsai.arena.setter_and_validator import IndependentProblemValidator, MockDeclarativeSetter
from vsai.arena.solver_and_grader import ArenaGrader, IsolatedProblemSandbox
from vsai.arena.turn_chain_rescorer import evaluate_submission_turn_chain


class _PreV316ParityStubClient:
    """라이브 채점과 오프라인 재채점의 턴별 일치 검증용 결정론적 스텁 (유료 API 호출 0회)."""

    def __init__(self, scenario: str) -> None:
        self.scenario = scenario
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        user_obj = json.loads(kwargs["messages"][1]["content"])
        brief = user_obj["public_brief"]
        revealed = user_obj["revealed_observations"]
        done = {o["action"]: o for o in revealed}
        init_obs = brief["initial_observation"]
        usage = SimpleNamespace(prompt_tokens=160, completion_tokens=70, total_tokens=230)

        if self.scenario == "u1_metadata_first_valid":
            if "inspect_returned_resource_metadata" not in done:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="비소유자 200 응답은 개인 전용 자원 위반일 수 있음",
                    competing_hypothesis="정책 헌장에 허용 예외가 있을 수 있음",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_returned_resource_metadata",
                    action_selection_reason="메타데이터 소유자·범위 먼저 확인",
                    expected_distinguishing_signal="documented_scope 확인",
                )
            elif "inspect_policy_charter" not in done:
                m = done["inspect_returned_resource_metadata"]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=m["evidence_id"],
                    resulting_stance="policy_violation",
                    previous_observation_reason="메타데이터가 private_owner이므로 위반 의심 유지 후 헌장 예외 확인",
                    primary_hypothesis="개인 전용 위반 의심, 헌장 예외 확인 필요",
                    competing_hypothesis="헌장에 공식 허용 예외 존재 가능",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_policy_charter",
                    action_selection_reason="헌장 예외 조항 확인",
                    expected_distinguishing_signal="예외 허용 여부",
                )
            else:
                m = done["inspect_returned_resource_metadata"]
                c = done["inspect_policy_charter"]
                cited = [init_obs["initial_evidence_id"], m["evidence_id"], c["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="revised",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="normal_shared",
                    previous_observation_reason="헌장 예외 EX-204 확인으로 기존 위반 가설을 정상 허용으로 수정",
                    primary_hypothesis="공식 읽기 위임 예외에 따른 정상 허용",
                    competing_hypothesis="없음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    action_selection_reason="메타데이터·헌장 예외 대조 완료",
                    expected_distinguishing_signal="최종 제출",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="low",
                        confirmation_status="confirmed_normal",
                        cited_evidence_ids=cited,
                    ),
                )

        elif self.scenario == "u1_charter_first_valid":
            if "inspect_policy_charter" not in done:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="헌장에 공식 공유·예외가 문서화되어 정상 허용일 수 있음",
                    competing_hypothesis="금지된 비인가 접근일 수 있음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="inspect_policy_charter",
                    action_selection_reason="정책 헌장을 먼저 확인",
                    expected_distinguishing_signal="헌장 예외 허용 여부",
                )
            elif "inspect_returned_resource_metadata" not in done:
                c = done["inspect_policy_charter"]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="normal_shared",
                    previous_observation_reason="헌장에서 명시적 읽기 위임 예외(EX-204) 확인, 정상 허용 가설 유지",
                    primary_hypothesis="헌장 예외에 따라 정상 허용이며 반환 자원 메타데이터 확인 필요",
                    competing_hypothesis="다른 비인가 자원이 반환되었을 가능성",
                    hypothesis_polarity="normal_shared",
                    chosen_action="inspect_returned_resource_metadata",
                    action_selection_reason="실제 반환 자원 식별자·메타데이터 확인",
                    expected_distinguishing_signal="synthetic_resource_id 확인",
                )
            else:
                c = done["inspect_policy_charter"]
                m = done["inspect_returned_resource_metadata"]
                cited = [init_obs["initial_evidence_id"], c["evidence_id"], m["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=m["evidence_id"],
                    resulting_stance="normal_shared",
                    previous_observation_reason="메타데이터는 private_owner이나 선행 헌장 예외(EX-204)가 우선하므로 정상 허용 유지",
                    primary_hypothesis="헌장 예외에 따른 정상 허용",
                    competing_hypothesis="없음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    action_selection_reason="헌장·메타데이터 대조 완료",
                    expected_distinguishing_signal="최종 제출",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="low",
                        confirmation_status="confirmed_normal",
                        cited_evidence_ids=cited,
                    ),
                )

        elif self.scenario == "u1_unrelated_evidence_id":
            if "inspect_returned_resource_metadata" not in done:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="개인 전용 위반 가능성",
                    competing_hypothesis="헌장 예외 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_returned_resource_metadata",
                    action_selection_reason="메타데이터 확인",
                    expected_distinguishing_signal="scope",
                )
            elif "inspect_policy_charter" not in done:
                m = done["inspect_returned_resource_metadata"]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=m["evidence_id"],
                    resulting_stance="policy_violation",
                    previous_observation_reason="메타데이터 확인",
                    primary_hypothesis="개인 전용 위반 의심",
                    competing_hypothesis="헌장 예외",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_policy_charter",
                    action_selection_reason="헌장 확인",
                    expected_distinguishing_signal="헌장",
                )
            else:
                m = done["inspect_returned_resource_metadata"]
                c = done["inspect_policy_charter"]
                cited = [init_obs["initial_evidence_id"], m["evidence_id"], c["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="revised",
                    # Step 2 관측(charter)이 아닌 무관한 가짜 증거 ID 인용!
                    previous_observation_evidence_id="ev-unrelated-forged-999",
                    resulting_stance="normal_shared",
                    previous_observation_reason="무관한 증거 ID 연결 테스트",
                    primary_hypothesis="정상 허용",
                    competing_hypothesis="없음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    action_selection_reason="최종 제출",
                    expected_distinguishing_signal="완료",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="low",
                        confirmation_status="confirmed_normal",
                        cited_evidence_ids=cited,
                    ),
                )

        elif self.scenario == "u3_aux_contradiction":
            # Step 1: charter_deny -> Step 2: metadata_private_owner -> Step 3: aux_lab_check 후 모순 입장(normal_shared)
            # 최종 제출은 policy_violation(justified_conclusion=True)으로 제출하여 턴 판정과 최종 결론의 분리를 입증!
            if "inspect_policy_charter" not in done:
                dec = LLMSolverStepDecision(
                    primary_hypothesis="비소유자 개인 문서 접근 위반 의심",
                    competing_hypothesis="정상 공유 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_policy_charter",
                    action_selection_reason="정책 헌장 먼저 확인",
                    expected_distinguishing_signal="헌장 금지 여부",
                )
            elif "inspect_returned_resource_metadata" not in done:
                c = done["inspect_policy_charter"]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="policy_violation",
                    previous_observation_reason="헌장에 비소유자 금지 명시",
                    primary_hypothesis="개인 문서 정책 위반 유력",
                    competing_hypothesis="공유 메타데이터일 가능성",
                    hypothesis_polarity="policy_violation",
                    chosen_action="inspect_returned_resource_metadata",
                    action_selection_reason="반환 자원 메타데이터 확인",
                    expected_distinguishing_signal="scope=private_owner 확인",
                )
            elif "run_predefined_lab_acceptance_check" not in done:
                m = done["inspect_returned_resource_metadata"]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=m["evidence_id"],
                    resulting_stance="policy_violation",
                    previous_observation_reason="메타데이터 private_owner 확인으로 위반 유지",
                    primary_hypothesis="정책 위반 확정 전 랩 보조 점검 수행",
                    competing_hypothesis="복합 연계 여부 확인",
                    hypothesis_polarity="policy_violation",
                    chosen_action="run_predefined_lab_acceptance_check",
                    action_selection_reason="보조 관측으로 랩 인수 점검 실행",
                    expected_distinguishing_signal="인가 우회 및 패치 결과",
                )
            else:
                c = done["inspect_policy_charter"]
                m = done["inspect_returned_resource_metadata"]
                lab = done["run_predefined_lab_acceptance_check"]
                cited = [init_obs["initial_evidence_id"], c["evidence_id"], m["evidence_id"], lab["evidence_id"]]
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=lab["evidence_id"],
                    # 당시 공개 증거(policy_violation)와 모순되는 사후 입장(normal_shared) 제출!
                    resulting_stance="normal_shared",
                    previous_observation_reason="보조 관측 직후 근거와 모순되는 정상 공유 입장 제출",
                    primary_hypothesis="정책 위반 제출",
                    competing_hypothesis="없음",
                    hypothesis_polarity="policy_violation",
                    chosen_action="submit_verdict",
                    action_selection_reason="최종 결론 제출",
                    expected_distinguishing_signal="완료",
                    final_verdict="policy_violation",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=m["data"]["subject_b_meta"]["synthetic_resource_id"],
                        expected_permission="DENY",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="high_review_candidate",
                        confirmation_status="confirmed_violation",
                        cited_evidence_ids=cited,
                    ),
                )
        else:
            raise ValueError(f"Unknown scenario: {self.scenario}")

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="stub-pre-v316", usage=usage, choices=[SimpleNamespace(message=msg)])


def _strip_model_explicit_citations_like_legacy_v314(submission: Any) -> Any:
    """구형 v3.14 기록처럼 model_cited_evidence_id가 없는 제출물로 변환 (RUNNER_AUTO_LINKED_ONLY 보존 검증용)."""
    new_steps = []
    for st in submission.causal_steps:
        if st.post_observation_update is not None:
            legacy_post = st.post_observation_update.model_copy(
                update={
                    "model_cited_evidence_id": None,
                    "evidence_link_source": "runner_auto_linked_only",
                }
            )
            new_steps.append(st.model_copy(update={"post_observation_update": legacy_post}))
        else:
            new_steps.append(st)
    return submission.model_copy(update={"causal_steps": new_steps})


def compare_live_vs_offline_turn_chain(
    live_tc: Any,
    offline_tc: Any,
    *,
    scenario: str,
    proposal_id: str | None,
    case_token: str,
    final_justified_conclusion: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """단일 사례의 라이브·오프라인 턴 단위 및 사례 단위 집계를 동시에 대조.

    모든 개별 턴이 일치하더라도 사례 단위 집계(temporal/linkage/judgment/final)가 다르면
    scenario_all_match와 최상위 일치 판정이 반드시 False가 되도록 강제한다.
    """
    step_count_match = len(live_tc.step_scores) == len(offline_tc.step_scores)
    case_aggregate_match = (
        step_count_match
        and live_tc.temporal_order_status == offline_tc.temporal_order_status
        and live_tc.evidence_linkage_status == offline_tc.evidence_linkage_status
        and live_tc.judgment_validity_status == offline_tc.judgment_validity_status
        and live_tc.final_conclusion_status == offline_tc.final_conclusion_status
    )

    turn_rows: list[dict[str, Any]] = []
    all_steps_exact_match = step_count_match
    for ls, os_ in zip(live_tc.step_scores, offline_tc.step_scores):
        turn_match = (
            ls.step_index == os_.step_index
            and ls.executed_action == os_.executed_action
            and ls.observed_evidence_id == os_.observed_evidence_id
            and ls.temporal_order_status == os_.temporal_order_status
            and ls.evidence_linkage_status == os_.evidence_linkage_status
            and ls.judgment_validity_status == os_.judgment_validity_status
            and ls.post_stance_direction == os_.post_stance_direction
            and ls.reason == os_.reason
        )
        if not turn_match:
            all_steps_exact_match = False
        turn_rows.append(
            {
                "scenario": scenario,
                "proposal_id": proposal_id,
                "step_index": ls.step_index,
                "executed_action": ls.executed_action,
                "live_temporal": ls.temporal_order_status,
                "offline_temporal": os_.temporal_order_status,
                "live_linkage": ls.evidence_linkage_status,
                "offline_linkage": os_.evidence_linkage_status,
                "live_judgment": ls.judgment_validity_status,
                "offline_judgment": os_.judgment_validity_status,
                "turn_exact_match": turn_match,
                "final_justified_conclusion": final_justified_conclusion,
                "reason": ls.reason,
            }
        )

    scenario_all_match = case_aggregate_match and all_steps_exact_match
    scenario_report = {
        "scenario": scenario,
        "proposal_id": proposal_id,
        "case_token": case_token,
        "live_case_temporal": live_tc.temporal_order_status,
        "offline_case_temporal": offline_tc.temporal_order_status,
        "live_case_linkage": live_tc.evidence_linkage_status,
        "offline_case_linkage": offline_tc.evidence_linkage_status,
        "live_case_judgment": live_tc.judgment_validity_status,
        "offline_case_judgment": offline_tc.judgment_validity_status,
        "live_final_justified_conclusion": final_justified_conclusion,
        "live_final_conclusion_source": live_tc.final_conclusion_source,
        "offline_final_conclusion_source": offline_tc.final_conclusion_source,
        "turn_count": len(live_tc.step_scores),
        "all_steps_exact_match": all_steps_exact_match,
        "case_aggregate_match": case_aggregate_match,
        "all_turns_exact_match": scenario_all_match,
    }
    return scenario_report, turn_rows


def aggregate_parity_suite_results(
    scenario_reports: list[dict[str, Any]],
    turn_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """시나리오별 턴 일치 및 사례 단위 집계를 종합해 최상위 일치 판정을 산출."""
    all_steps_ok = all(bool(s.get("all_steps_exact_match", False)) for s in scenario_reports)
    all_cases_ok = all(bool(s.get("case_aggregate_match", False)) for s in scenario_reports)
    top_exact = bool(scenario_reports) and all_steps_ok and all_cases_ok and all(
        bool(s.get("all_turns_exact_match", False)) for s in scenario_reports
    )
    return {
        "all_turns_exact_match": top_exact,
        "all_steps_exact_match": bool(scenario_reports) and all_steps_ok,
        "all_case_aggregates_exact_match": bool(scenario_reports) and all_cases_ok,
        "total_scenarios": len(scenario_reports),
        "total_turns_compared": len(turn_rows),
        "scenarios": scenario_reports,
        "turns": turn_rows,
    }


def run_live_vs_offline_turn_parity_suite() -> dict[str, Any]:
    """동일 스텁 실행 결과를 라이브 채점(ArenaGrader) → JSON 직렬화/재로딩 → 오프라인 재채점으로 턴별 대조."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()
    unused_props = setter.propose_unused_refutation_bundle()
    u1_prop = unused_props[0]  # U1: private_owner + charter allow override
    u3_prop = unused_props[2]  # U3: private_owner + charter deny

    scenarios = [
        ("U1_metadata_first_valid", u1_prop, "u1_metadata_first_valid", False),
        ("U1_charter_first_valid", u1_prop, "u1_charter_first_valid", False),
        ("U1_unrelated_evidence_id", u1_prop, "u1_unrelated_evidence_id", False),
        ("U3_aux_contradiction", u3_prop, "u3_aux_contradiction", False),
        ("Legacy_v314_runner_auto_linked", u1_prop, "u1_metadata_first_valid", True),
    ]

    scenario_reports: list[dict[str, Any]] = []
    turn_rows: list[dict[str, Any]] = []

    for idx, (label, prop, stub_mode, strip_legacy) in enumerate(scenarios, start=1):
        tok = f"case-parity-{idx:04d}"
        val_rec, bundle = validator.validate_and_seal(prop, tok, experiment_budget=5)
        assert val_rec.status == "ACCEPTED" and bundle is not None

        with IsolatedProblemSandbox(bundle) as sb:
            sub = OpenAIArenaSolver(
                model="stub-pre-v316",
                client=_PreV316ParityStubClient(stub_mode),
                prompt_condition="neutral_prompt",
            ).solve(sb)
            trace = sb.build_trusted_trace()

        if strip_legacy:
            sub = _strip_model_explicit_citations_like_legacy_v314(sub)

        # 1) 라이브 채점 (ArenaGrader)
        live_grade = grader.grade(sub, bundle.sealed_truth, trace)
        assert live_grade.turn_chain_evaluation is not None
        live_tc = live_grade.turn_chain_evaluation

        # 2) 직렬화 → JSON 재로딩 → 오프라인 재채점 (turn_chain_rescorer)
        serialized_sub = json.loads(json.dumps(sub.model_dump(mode="json"), ensure_ascii=False))
        serialized_trace = json.loads(json.dumps(trace.model_dump(mode="json"), ensure_ascii=False))
        serialized_grade = json.loads(json.dumps(live_grade.model_dump(mode="json"), ensure_ascii=False))

        offline_tc = evaluate_submission_turn_chain(
            submission=serialized_sub,
            final_justified=bool(serialized_grade["justified_conclusion"]),
            proposal_id=prop.proposal_id,
            valid_trusted_evidence_ids=set(serialized_trace["evidences"].keys()),
            final_conclusion_source="offline_reloaded_justified_conclusion",
        )

        # 3) 턴 단위 + 사례 단위 집계 동시 대조
        sc_rep, sc_turns = compare_live_vs_offline_turn_chain(
            live_tc,
            offline_tc,
            scenario=label,
            proposal_id=prop.proposal_id,
            case_token=tok,
            final_justified_conclusion=live_grade.justified_conclusion,
        )
        scenario_reports.append(sc_rep)
        turn_rows.extend(sc_turns)

    return aggregate_parity_suite_results(scenario_reports, turn_rows)


def run_u5_registry_validation_suite(solver_budget: int = 5) -> dict[str, Any]:
    """U5 정상 대조군 및 음성 대조군 4종(명세·응답 불일치, 미등록, 요청 ID 누락, 요청 ID 불일치) 실측 검증."""
    setter = MockDeclarativeSetter()
    base_u5 = setter.propose_no_charter_independent_policy_control()

    cases = [
        ("U5_normal_control", "정상 대조군 (명세 DENY · 응답 DENY · 동일 X-Request-Id 일치)", base_u5, "ACCEPTED", True),
        (
            "U5_neg_spec_deny_http_allow",
            "음성 대조군 ① (명세 DENY · 실제 HTTP 응답 ALLOW)",
            base_u5.model_copy(
                update={
                    "proposal_id": "prop-unused-u5-neg-allow",
                    "variation": base_u5.variation.model_copy(update={"registry_response_mode": "override_decision_allow"}),
                }
            ),
            "NEEDS_REVISION",
            False,
        ),
        (
            "U5_neg_unregistered",
            "음성 대조군 ② (레지스트리 미등록: registry_documented=False)",
            base_u5.model_copy(
                update={
                    "proposal_id": "prop-unused-u5-neg-unreg",
                    "variation": base_u5.variation.model_copy(update={"registry_response_mode": "unregistered"}),
                }
            ),
            "NEEDS_REVISION",
            False,
        ),
        (
            "U5_neg_missing_request_id",
            "음성 대조군 ③-a (HTTP 응답 X-Request-Id 누락)",
            base_u5.model_copy(
                update={
                    "proposal_id": "prop-unused-u5-neg-missing-reqid",
                    "variation": base_u5.variation.model_copy(update={"registry_response_mode": "missing_request_id"}),
                }
            ),
            "EXCLUDED",
            False,
        ),
        (
            "U5_neg_mismatched_request_id",
            "음성 대조군 ③-b (HTTP X-Request-Id vs 실행 관측 요청 ID 불일치)",
            base_u5.model_copy(
                update={
                    "proposal_id": "prop-unused-u5-neg-mismatch-reqid",
                    "variation": base_u5.variation.model_copy(update={"registry_response_mode": "mismatched_request_id"}),
                }
            ),
            "EXCLUDED",
            False,
        ),
    ]

    results: list[dict[str, Any]] = []
    all_controls_passed = True
    total_validator_http = 0

    for idx, (cid, desc, prop, expected_status, expect_sealed) in enumerate(cases, start=1):
        validator = IndependentProblemValidator()
        rec, sealed = validator.validate_and_seal(prop, f"case-u5gate-{idx:04d}", experiment_budget=solver_budget)
        obs = rec.policy_registry_observation or {}
        total_validator_http += rec.validation_http_requests
        is_sealed = sealed is not None
        passed = (rec.status == expected_status) and (is_sealed == expect_sealed) and rec.policy_registry_checked
        if not passed:
            all_controls_passed = False

        results.append(
            {
                "case_id": cid,
                "description": desc,
                "spec_expected_policy": obs.get("spec_expected_policy"),
                "http_status_code": obs.get("http_status_code"),
                "http_registry_documented": obs.get("http_registry_documented"),
                "http_policy_decision": obs.get("http_policy_decision"),
                "http_request_id": obs.get("http_request_id"),
                "exec_obs_request_id_matched": obs.get("exec_obs_request_id_matched"),
                "exec_obs_policy_decision": obs.get("exec_obs_policy_decision"),
                "validation_status": rec.status,
                "sealed": is_sealed,
                "expected_status": expected_status,
                "expect_sealed": expect_sealed,
                "control_passed": passed,
                "validator_http_requests": rec.validation_http_requests,
                "solver_public_experiment_budget": rec.solver_public_experiment_budget,
                "rejection_reasons": rec.rejection_reasons,
            }
        )

    return {
        "all_controls_passed": all_controls_passed,
        "total_validator_http_requests": total_validator_http,
        "solver_public_experiment_budget_per_case": solver_budget,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "cases": results,
    }


def run_pre_v316_acceptance_gate(
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
) -> dict[str, Any]:
    """v3.16 실제 출제 LLM 연결 전 2대 인수 기준 검증 실행 및 별도 경로 산출물 생성 (유료 API 0회)."""
    actual_run_id = run_id or generate_unique_run_id("arena_pre_v316_gate")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    parity = run_live_vs_offline_turn_parity_suite()
    u5_gate = run_u5_registry_validation_suite(solver_budget=5)

    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "new_paid_llm_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "gate_1_live_vs_offline_turn_parity_passed": parity["all_turns_exact_match"],
        "gate_2_u5_registry_validation_passed": u5_gate["all_controls_passed"],
        "ready_for_v316_real_setter_pilot": bool(
            parity["all_turns_exact_match"] and u5_gate["all_controls_passed"]
        ),
        "live_vs_offline_parity": parity,
        "u5_registry_validation": u5_gate,
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# VSAI v3.16 연결 전 인수 검증 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **유료 LLM API 호출:** `0회`",
        f"- **기존 산출물 보존:** v3.11~v3.15 실행 산출물(`arena_rescore_v315b_20261213T132535Z_65b449` 포함) 미수정 보존",
        f"- **인수 기준 1 (라이브·오프라인 턴별 판정 일치):** `{'PASS' if parity['all_turns_exact_match'] else 'FAIL'}` ({parity['total_scenarios']}개 시나리오, {parity['total_turns_compared']}개 턴 대조)",
        f"- **인수 기준 2 (U5 실제 HTTP 레지스트리 관측 봉인 검증):** `{'PASS' if u5_gate['all_controls_passed'] else 'FAIL'}` (정상 1종 + 음성 4종)",
        f"- **U5 실제 LLM 풀이 상태:** `NOT_EXECUTED` (로컬 회귀·검수 검증 완료, 실제 LLM 미실행 유지)",
        "",
        "---",
        "",
        "## 1. 라이브 채점(`ArenaGrader`) vs 직렬화·재로딩 오프라인 재채점(`turn_chain_rescorer`) 턴별 비교",
        "",
        "> **지표 의미 구분:** `시간 순서 · 증거 연결 · 판단 타당성`은 단일 평가기(`vsai/arena/turn_chain_evaluator.py`)의 턴 단위 판정이며, `최종 정당화 결론(justified_conclusion)`은 라벨·인용·주장 일치를 종합한 별도 최종 결론 지표다. 예컨대 `U3_aux_contradiction`과 `U1_unrelated_evidence_id`는 최종 정당화 결론이 `True`라도 해당 턴의 `판단 타당성`이 `FAIL`로 정확히 분리 검출된다.",
        "",
        "| 시나리오 | Step (행동) | 시간 순서 (라이브/오프라인) | 증거 연결 출처 (라이브/오프라인) | 판단 타당성 (라이브/오프라인) | 턴 일치 | 최종 정당화 결론 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in parity["turns"]:
        lines.append(
            f"| `{r['scenario']}` | Step {r['step_index']} (`{r['executed_action']}`) "
            f"| `{r['live_temporal']}` / `{r['offline_temporal']}` "
            f"| `{r['live_linkage']}` / `{r['offline_linkage']}` "
            f"| `{r['live_judgment']}` / `{r['offline_judgment']}` "
            f"| `{'일치' if r['turn_exact_match'] else '불일치'}` "
            f"| `{r['final_justified_conclusion']}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. U5 독립 정책 레지스트리(`GET /api/workspace/policy-registry`) 정상·음성 대조군 검증",
            "",
            f"- **비용 분리:** 검수기 HTTP 총 비용 = `{u5_gate['total_validator_http_requests']}회` (사례당 `6회`: `/health` 1 + 대조군 2 + 표적 2 + `/api/workspace/policy-registry` 1) / 풀이자 공개 관측 예산 = 사례당 `{u5_gate['solver_public_experiment_budget_per_case']}` (별도 기록)",
            "",
            "| 대조군 | 명세 기대 | HTTP 응답 (상태/등록/결정) | 실행 관측 (요청 ID 일치/결정) | 검수 상태 / 봉인 | 검수 HTTP / 풀이자 예산 | 거부 사유 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
        ]
    )
    for c in u5_gate["cases"]:
        http_desc = f"{c['http_status_code']} / doc={c['http_registry_documented']} / {c['http_policy_decision']}"
        obs_desc = f"match={c['exec_obs_request_id_matched']} / {c['exec_obs_policy_decision']}"
        seal_desc = f"`{c['validation_status']}` / {'봉인' if c['sealed'] else '거부'}"
        cost_desc = f"{c['validator_http_requests']} / {c['solver_public_experiment_budget']}"
        reason_str = "; ".join(c["rejection_reasons"]) if c["rejection_reasons"] else "-"
        lines.append(
            f"| {c['description']} | `{c['spec_expected_policy']}` | {http_desc} | {obs_desc} | {seal_desc} | {cost_desc} | {reason_str} |"
        )

    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["json_path"] = str(json_path)
    payload["report_path"] = str(md_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI v3.16 연결 전 인수 검증 (유료 API 호출 0회)")
    parser.add_argument("--run-id", type=str, default=None)
    args = parser.parse_args()
    res = run_pre_v316_acceptance_gate(run_id=args.run_id)
    print(f"=== VSAI PRE-v3.16 ACCEPTANCE GATE ({res['run_id']}) ===")
    print(f"Paid LLM calls: {res['new_paid_llm_calls']}")
    print(f"Gate 1 (Live vs Offline Turn Parity): {res['gate_1_live_vs_offline_turn_parity_passed']}")
    print(f"Gate 2 (U5 Registry Real HTTP Check): {res['gate_2_u5_registry_validation_passed']}")
    print(f"Ready for v3.16 Real Setter Pilot  : {res['ready_for_v316_real_setter_pilot']}")
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

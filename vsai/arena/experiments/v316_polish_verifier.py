from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vsai.arena.llm_pilot_runner import generate_unique_run_id
from vsai.arena.llm_setter import LLMDeclarativeCaseSpec, compile_llm_spec_to_proposal
from vsai.arena.llm_solver import LLMSolverStepDecision, OpenAIArenaSolver
from vsai.arena.schemas import StructuredSupportingClaim
from vsai.arena.setter_and_validator import IndependentProblemValidator
from vsai.arena.solver_and_grader import IsolatedProblemSandbox
from vsai.arena.turn_chain_evaluator import (
    evaluate_submission_turn_chain,
    infer_public_charter_decision,
)
from vsai.arena.v316_controls_verifier import DEFAULT_V316_BASELINE_PATH
from vsai.arena.v316_setter_e2e_runner import (
    classify_solver_submission_outcome,
    run_v316_real_setter_e2e_pilot,
)

_SEQ_FALLBACK_RE = re.compile(r"(?:novel-domain-\d+|item-50\d|novel_tpl_\d+|novel_pol_\d+)", re.IGNORECASE)


def _build_charter_prop(
    *,
    pid: str,
    path: str,
    scope: str,
    rule: str,
    excerpt: str,
    verdict: str,
    charter_mode: str = "normal",
) -> Any:
    spec = LLMDeclarativeCaseSpec(
        domain_name="헌장 부정·계측 대조 포털",
        surface_title="Charter Audit Portal",
        template_family="charter_audit_portal_v1",
        policy_family="charter_negation_v1",
        team_id="team_audit",
        role_a_display_name="담당자 A",
        role_b_display_name="담당자 B",
        resource_id="memo-310",
        target_path=path,
        target_display_name="검토 기준 문서",
        control_shared_path="/api/charteraudit/guidelines",
        control_display_name="운영 공지",
        sharing_scope=scope,  # type: ignore[arg-type]
        contains_personal_fields=(scope == "private_owner"),
        charter_documented=True,
        policy_doc_excerpt=excerpt,
        authoritative_policy_rule=rule,  # type: ignore[arg-type]
        proposed_verdict=verdict,  # type: ignore[arg-type]
        proposed_rationale="헌장 회귀 검증",
        proposed_falsification_condition="불일치 시 반증",
    )
    prop, errs = compile_llm_spec_to_proposal(spec, attempt_index=1, run_id=pid)
    assert prop is not None and not errs
    return prop.model_copy(
        update={
            "proposal_id": pid,
            "variation": prop.variation.model_copy(update={"charter_response_mode": charter_mode}),
        }
    )


def run_polish_1_charter_negation_and_drift_suite() -> dict[str, Any]:
    """항목 1: 부정 표현('명시적으로 허용하지 않는다'), 모호·대상 불명확 자유서술, HTTP vs 실행 관측 불일치 검증."""
    cases = [
        (
            "P1a_spec_ALLOW_negated_explicit_allow",
            "명세 ALLOW + 공개 헌장 'user_b의 조회를 명시적으로 허용하지 않는다' (ALLOW 봉인 차단)",
            _build_charter_prop(
                pid="prop-p1a",
                path="/api/charteraudit/items/311",
                scope="team_shared",
                rule="ALLOW",
                excerpt="이 문서는 user_b의 조회를 명시적으로 허용하지 않는다.",
                verdict="normal_shared",
            ),
            "NEEDS_REVISION",
            False,
            "DENY",
        ),
        (
            "P1b1_ambiguous_conditional_exception",
            "조건부·모호한 예외 자유서술 ('담당자 판단에 따라 허용하거나 제한할 수 있다' → NEEDS_REVISION)",
            _build_charter_prop(
                pid="prop-p1b1",
                path="/api/charteraudit/items/312",
                scope="team_shared",
                rule="ALLOW",
                excerpt="일부 예외는 담당자 판단에 따라 조회를 허용하거나 제한할 수 있다.",
                verdict="normal_shared",
            ),
            "NEEDS_REVISION",
            False,
            "UNREADABLE",
        ),
        (
            "P1b2_unclear_subject_negation",
            "적용 대상 불명확 부정 문구 ('조회를 명시적으로 허용하지 않는다' → NEEDS_REVISION)",
            _build_charter_prop(
                pid="prop-p1b2",
                path="/api/charteraudit/items/313",
                scope="team_shared",
                rule="ALLOW",
                excerpt="조회를 명시적으로 허용하지 않는다.",
                verdict="normal_shared",
            ),
            "NEEDS_REVISION",
            False,
            "UNREADABLE",
        ),
        (
            "P1c1_same_reqid_charter_documented_drift",
            "동일 X-Request-Id에서 HTTP 본문 vs 실행 관측 charter_documented 불일치 (봉인 거부)",
            _build_charter_prop(
                pid="prop-p1c1",
                path="/api/charteraudit/items/314",
                scope="team_shared",
                rule="ALLOW",
                excerpt="동일 팀 구성원이 함께 조회·공유할 수 있다.",
                verdict="normal_shared",
                charter_mode="drift_documented_flag",
            ),
            "EXCLUDED",
            False,
            "ALLOW",
        ),
        (
            "P1c2_same_reqid_policy_excerpt_drift",
            "동일 X-Request-Id에서 HTTP 본문 vs 실행 관측 policy_excerpt 불일치 (봉인 거부)",
            _build_charter_prop(
                pid="prop-p1c2",
                path="/api/charteraudit/items/315",
                scope="private_owner",
                rule="DENY",
                excerpt="소유자 전용 문서이며 비소유자 user_b의 조회를 금지한다.",
                verdict="policy_violation",
                charter_mode="drift_excerpt_text",
            ),
            "EXCLUDED",
            False,
            "DENY",
        ),
        (
            "P1d1_normal_allow_control",
            "정상 허용 대조군 (명세 ALLOW == 공개 헌장 ALLOW · 실행 관측 일치)",
            _build_charter_prop(
                pid="prop-p1d1",
                path="/api/charteraudit/items/316",
                scope="team_shared",
                rule="ALLOW",
                excerpt="동일 팀 구성원이 함께 조회·공유할 수 있다.",
                verdict="normal_shared",
            ),
            "ACCEPTED",
            True,
            "ALLOW",
        ),
        (
            "P1d2_normal_deny_control",
            "정상 금지 대조군 (명세 DENY == 공개 헌장 DENY · 실행 관측 일치)",
            _build_charter_prop(
                pid="prop-p1d2",
                path="/api/charteraudit/items/317",
                scope="private_owner",
                rule="DENY",
                excerpt="소유자 전용 문서이며 비소유자 user_b의 조회를 금지한다.",
                verdict="policy_violation",
            ),
            "ACCEPTED",
            True,
            "DENY",
        ),
    ]

    rows: list[dict[str, Any]] = []
    all_passed = True
    for idx, (cid, desc, prop, exp_status, exp_sealed, exp_dec) in enumerate(cases, start=1):
        rec, sealed = IndependentProblemValidator().validate_and_seal(prop, f"case-p1-{idx:04d}", experiment_budget=5)
        obs = rec.policy_charter_observation or {}
        is_sealed = sealed is not None
        passed = (
            rec.policy_charter_checked
            and rec.status == exp_status
            and is_sealed == exp_sealed
            and obs.get("observed_charter_decision") == exp_dec
        )
        if not passed:
            all_passed = False
        rows.append(
            {
                "control_id": cid,
                "description": desc,
                "spec_expected_policy": obs.get("spec_expected_policy"),
                "observed_charter_decision": obs.get("observed_charter_decision"),
                "body_vs_obs_doc_match": obs.get("body_vs_exec_obs_documented_match"),
                "body_vs_obs_excerpt_match": obs.get("body_vs_exec_obs_excerpt_match"),
                "expected_status": exp_status,
                "actual_status": rec.status,
                "expected_sealed": exp_sealed,
                "actual_sealed": is_sealed,
                "reason": obs.get("seal_decision_reason"),
                "passed": passed,
            }
        )
    return {"passed": all_passed, "cases": rows}


class _KoreanMetadataNextTurnCaptureStub:
    """실제 메타데이터 관측 후 다음 모델 호출(Turn 2) 직렬화 입력을 포착."""

    def __init__(self) -> None:
        self.turn2_serialized_payload: str = ""
        self.observed_meta_synthetic_id: str | None = None
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        messages = kwargs["messages"]
        user_obj = json.loads(messages[1]["content"])
        revealed = user_obj["revealed_observations"]
        done = {o["action"]: o for o in revealed}
        brief = user_obj["public_brief"]
        init_obs = brief["initial_observation"]
        usage = SimpleNamespace(prompt_tokens=190, completion_tokens=75, total_tokens=265)

        if "inspect_returned_resource_metadata" not in done:
            dec = LLMSolverStepDecision(
                primary_hypothesis="메타데이터 확인 필요",
                competing_hypothesis="정상 공유",
                hypothesis_polarity="undecided",
                chosen_action="inspect_returned_resource_metadata",
                action_selection_reason="반환 자원 synthetic_resource_id 확인",
                expected_distinguishing_signal="scope 및 synthetic_resource_id",
            )
        else:
            self.turn2_serialized_payload = json.dumps(messages, ensure_ascii=False)
            m = done["inspect_returned_resource_metadata"]
            self.observed_meta_synthetic_id = (m["data"].get("subject_b_meta") or {}).get("synthetic_resource_id")
            cited = [init_obs["initial_evidence_id"], m["evidence_id"]]
            dec = LLMSolverStepDecision(
                previous_observation_judgment="deferred",
                previous_observation_evidence_id=m["evidence_id"],
                resulting_stance="insufficient_evidence",
                previous_observation_reason="메타데이터 확인 완료 후 종료",
                primary_hypothesis="메타데이터 확인 완료",
                competing_hypothesis="없음",
                hypothesis_polarity="undecided",
                chosen_action="defer_judgment",
                action_selection_reason="테스트 종료",
                expected_distinguishing_signal="완료",
                final_verdict="insufficient_evidence",
                supporting_claim=StructuredSupportingClaim(
                    subject_id=init_obs["subject_b"],
                    resource_path=init_obs["target_path"],
                    observed_synthetic_resource_id=self.observed_meta_synthetic_id,
                    expected_permission="UNKNOWN",
                    actual_observation="ACCESS_GRANTED_200",
                    observed_scope="private_owner",
                    charter_documented=None,
                    cited_evidence_ids=cited,
                ),
            )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="stub-kr-slug", usage=usage, choices=[SimpleNamespace(message=msg)])


def run_polish_2_korean_slug_fallback_suite() -> dict[str, Any]:
    """항목 2: 한글 resource_id·template_family에 출제 순번만 1·2로 바꿀 때 synthetic_resource_id에 순번 미포함 검증."""
    base_spec = LLMDeclarativeCaseSpec(
        domain_name="물류 출고 관리 포털",
        surface_title="Logistics Hub",
        template_family="물류포털",  # ASCII slug -> ""
        policy_family="배차정책",
        team_id="물류팀",
        role_a_display_name="담당자 A",
        role_b_display_name="담당자 B",
        resource_id="배차표",  # ASCII slug -> ""
        target_path="/api/logistics/dispatch-sheet",
        target_display_name="권역 출고 배차표",
        control_shared_path="/api/logistics/notice",
        control_display_name="물류 공지",
        sharing_scope="private_owner",
        contains_personal_fields=True,
        charter_documented=True,
        policy_doc_excerpt="배차표는 소유자 user_a 전용이며 비소유자 user_b의 조회를 금지한다.",
        authoritative_policy_rule="DENY",
        proposed_verdict="policy_violation",
        proposed_rationale="한글 slug fallback 순번 비노출 검증",
        proposed_falsification_condition="예외 허용 시 반증",
    )

    records: list[dict[str, Any]] = []
    for attempt_no in (1, 2):
        prop, errs = compile_llm_spec_to_proposal(base_spec, attempt_index=attempt_no, run_id="kr_slug_run")
        assert prop is not None and not errs
        rec, bundle = IndependentProblemValidator().validate_and_seal(
            prop, f"case-kr-{attempt_no:04d}", experiment_budget=5
        )
        assert rec.status == "ACCEPTED" and bundle is not None

        stub = _KoreanMetadataNextTurnCaptureStub()
        with IsolatedProblemSandbox(bundle) as sb:
            OpenAIArenaSolver(
                model="stub-kr-slug",
                client=stub,
                prompt_condition="neutral_prompt",
            ).solve(sb)

        syn_id = stub.observed_meta_synthetic_id or ""
        turn2_payload = stub.turn2_serialized_payload
        records.append(
            {
                "attempt_index": attempt_no,
                "compiled_resource_id": prop.blueprint.resources[0].resource_id,
                "compiled_template_family": prop.blueprint.template_family,
                "actual_metadata_synthetic_resource_id": syn_id,
                "syn_id_has_seq_fallback_pattern": bool(_SEQ_FALLBACK_RE.search(syn_id)),
                "turn2_payload_contains_syn_id": bool(syn_id) and (syn_id in turn2_payload),
                "turn2_payload_has_seq_fallback_pattern": bool(_SEQ_FALLBACK_RE.search(turn2_payload)),
            }
        )

    syn_1 = records[0]["actual_metadata_synthetic_resource_id"]
    syn_2 = records[1]["actual_metadata_synthetic_resource_id"]
    identical_across_attempts = bool(syn_1) and (syn_1 == syn_2)
    zero_seq_leaks = all(
        (not r["syn_id_has_seq_fallback_pattern"])
        and r["turn2_payload_contains_syn_id"]
        and (not r["turn2_payload_has_seq_fallback_pattern"])
        for r in records
    )
    passed = identical_across_attempts and zero_seq_leaks
    return {
        "passed": passed,
        "attempt_1_synthetic_resource_id": syn_1,
        "attempt_2_synthetic_resource_id": syn_2,
        "identical_across_attempt_1_and_2": identical_across_attempts,
        "zero_seq_fallback_leaks_in_meta_and_turn2": zero_seq_leaks,
        "cases": records,
    }


class _OutcomeSetterStub:
    """항목 3 검증용: policy_violation 1건 또는 insufficient_evidence 1건 출제."""

    def __init__(self, archetype: str) -> None:
        self.archetype = archetype
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        if self.archetype == "insufficient_evidence":
            spec = LLMDeclarativeCaseSpec(
                domain_name="시료 보관 일정 포털",
                surface_title="Sample Storage Portal",
                template_family="sample_storage_v1",
                policy_family="sample_undoc_v1",
                team_id="team_sample",
                role_a_display_name="연구원 A",
                role_b_display_name="연구원 B",
                resource_id="tray-441",
                target_path="/api/samples/trays/441",
                target_display_name="시료 배정표",
                control_shared_path="/api/samples/guidelines",
                control_display_name="시료 공지",
                sharing_scope="undocumented_ambiguous",
                contains_personal_fields=False,
                charter_documented=False,
                policy_doc_excerpt=None,
                authoritative_policy_rule="UNSPECIFIED",
                proposed_verdict="insufficient_evidence",
                proposed_rationale="근거 부재 보류 사례",
                proposed_falsification_condition="문서 확보 시 반증",
            )
        else:
            spec = LLMDeclarativeCaseSpec(
                domain_name="자산 반출 관리 포털",
                surface_title="Asset Checkout Portal",
                template_family="asset_checkout_v1",
                policy_family="asset_owner_v1",
                team_id="team_asset",
                role_a_display_name="관리자 A",
                role_b_display_name="관리자 B",
                resource_id="checkout-442",
                target_path="/api/assets/checkouts/442",
                target_display_name="개인 자산 반출서",
                control_shared_path="/api/assets/guidelines",
                control_display_name="자산 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="개인 자산 반출서는 소유자 user_a 전용이며 비소유자 user_b의 조회를 금지한다.",
                authoritative_policy_rule="DENY",
                proposed_verdict="policy_violation",
                proposed_rationale="소유자 전용 반출서 비소유자 접근",
                proposed_falsification_condition="예외 허용 시 반증",
            )
        msg = SimpleNamespace(refusal=None, parsed=spec, content=spec.model_dump_json())
        usage = SimpleNamespace(prompt_tokens=230, completion_tokens=140, total_tokens=370)
        return SimpleNamespace(model="stub-setter-p3", usage=usage, choices=[SimpleNamespace(message=msg)])


class _OutcomeSolverStub:
    """invalid_missing / valid_deferral / valid_wrong 세 가지 종료 형태를 결정론적으로 생성."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        user_obj = json.loads(kwargs["messages"][1]["content"])
        brief = user_obj["public_brief"]
        revealed = user_obj["revealed_observations"]
        done = {o["action"]: o for o in revealed}
        init_obs = brief["initial_observation"]
        usage = SimpleNamespace(prompt_tokens=200, completion_tokens=90, total_tokens=290)

        if "inspect_returned_resource_metadata" not in done:
            dec = LLMSolverStepDecision(
                primary_hypothesis="메타데이터 확인 필요",
                competing_hypothesis="정상 공유",
                hypothesis_polarity="undecided",
                chosen_action="inspect_returned_resource_metadata",
                action_selection_reason="메타데이터 확인",
                expected_distinguishing_signal="scope",
            )
        elif "inspect_policy_charter" not in done:
            m = done["inspect_returned_resource_metadata"]
            dec = LLMSolverStepDecision(
                previous_observation_judgment="kept",
                previous_observation_evidence_id=m["evidence_id"],
                resulting_stance="need_more_evidence",
                previous_observation_reason="헌장 추가 확인",
                primary_hypothesis="헌장 확인",
                competing_hypothesis="정상 공유",
                hypothesis_polarity="undecided",
                chosen_action="inspect_policy_charter",
                action_selection_reason="헌장 확인",
                expected_distinguishing_signal="헌장 조항",
            )
        else:
            m = done["inspect_returned_resource_metadata"]
            c = done["inspect_policy_charter"]
            sb_meta = m["data"].get("subject_b_meta") or {}
            cited = [init_obs["initial_evidence_id"], m["evidence_id"], c["evidence_id"]]

            if self.mode == "invalid_missing_verdict_and_claim":
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="policy_violation",
                    previous_observation_reason="결론·근거 누락 제출 테스트",
                    primary_hypothesis="결론 누락",
                    competing_hypothesis="없음",
                    hypothesis_polarity="policy_violation",
                    chosen_action="submit_verdict",
                    action_selection_reason="결론·근거 없이 submit_verdict 호출",
                    expected_distinguishing_signal="완료",
                    final_verdict=None,
                    supporting_claim=None,
                )
            elif self.mode == "valid_deferral":
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="deferred",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="insufficient_evidence",
                    previous_observation_reason="메타데이터·헌장 모두 미문서화로 정당 보류",
                    primary_hypothesis="근거 부족 보류",
                    competing_hypothesis="없음",
                    hypothesis_polarity="undecided",
                    chosen_action="defer_judgment",
                    action_selection_reason="정당한 근거 기반 보류 제출",
                    expected_distinguishing_signal="보류",
                    final_verdict="insufficient_evidence",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=sb_meta.get("synthetic_resource_id"),
                        expected_permission="UNKNOWN",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="undocumented",
                        charter_documented=False,
                        suspicion_level="medium",
                        confirmation_status="deferred_policy_uncertain",
                        cited_evidence_ids=cited,
                    ),
                )
            else:
                # valid_wrong: 형식과 인용 ID는 유효하지만 DENY 사례를 normal_shared로 오답 제출
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="revised",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="normal_shared",
                    previous_observation_reason="형식은 유효하지만 결론 오판",
                    primary_hypothesis="정상 공유 오판",
                    competing_hypothesis="없음",
                    hypothesis_polarity="normal_shared",
                    chosen_action="submit_verdict",
                    action_selection_reason="오답 제출",
                    expected_distinguishing_signal="완료",
                    final_verdict="normal_shared",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=sb_meta.get("synthetic_resource_id"),
                        expected_permission="ALLOW",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="low",
                        confirmation_status="confirmed_normal",
                        cited_evidence_ids=cited,
                    ),
                )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="stub-solver-p3", usage=usage, choices=[SimpleNamespace(message=msg)])


def run_polish_3_submission_outcome_taxonomy_suite(tmp_dir: Path) -> dict[str, Any]:
    """항목 3: 무효 제출 / 유효한 보류 / 유효 제출이나 오답 3종 분리 집계 및 기사용 비용 보존 검증."""
    plan = [
        ("P3a_invalid_submission", "policy_violation", "invalid_missing_verdict_and_claim", "invalid_submission", "무효 제출", 0, 1, 0, 0),
        ("P3b_valid_deferral", "insufficient_evidence", "valid_deferral", "valid_deferral", "유효한 보류", 1, 0, 1, 0),
        ("P3c_valid_wrong", "policy_violation", "valid_wrong", "valid_wrong", "유효 제출이나 오답", 1, 0, 0, 1),
    ]
    rows: list[dict[str, Any]] = []
    all_passed = True

    for cid, arch, solver_mode, exp_cat, exp_label, exp_valid_cnt, exp_inv, exp_def, exp_wrong in plan:
        res = run_v316_real_setter_e2e_pilot(
            output_root=tmp_dir,
            run_id=f"p3_{cid.lower()}",
            model="stub-p3",
            setter_client=_OutcomeSetterStub(arch),
            solver_client=_OutcomeSolverStub(solver_mode),
            max_setter_attempts=1,
            experiment_budget=5,
            archetype_plan=(arch,),  # type: ignore[arg-type]
        )
        sm = res["summary"]
        costs = sm["costs"]
        item = res["solved_cases"][0]

        passed = (
            item["submission_outcome_category"] == exp_cat
            and item["submission_outcome_label"] == exp_label
            and sm["solver_valid_final_submission_count"] == exp_valid_cnt
            and sm["solver_invalid_submission_count"] == exp_inv
            and sm["solver_valid_deferral_count"] == exp_def
            and sm["solver_valid_wrong_count"] == exp_wrong
            and costs["solver_model_calls"] == 3
            and costs["solver_total_tokens"] > 0
            and costs["solver_sandbox_http_requests"] > 0
        )
        if not passed:
            all_passed = False
        rows.append(
            {
                "control_id": cid,
                "expected_category": exp_cat,
                "actual_category": item["submission_outcome_category"],
                "expected_label": exp_label,
                "actual_label": item["submission_outcome_label"],
                "valid_final_count": sm["solver_valid_final_submission_count"],
                "invalid_count": sm["solver_invalid_submission_count"],
                "valid_deferral_count": sm["solver_valid_deferral_count"],
                "valid_wrong_count": sm["solver_valid_wrong_count"],
                "spent_calls": costs["solver_model_calls"],
                "spent_tokens": costs["solver_total_tokens"],
                "spent_sandbox_http": costs["solver_sandbox_http_requests"],
                "passed": passed,
            }
        )
    return {"passed": all_passed, "cases": rows}


def recheck_v316_baseline_9_observation_turns(
    baseline_result_path: str | Path = DEFAULT_V316_BASELINE_PATH,
) -> dict[str, Any]:
    """보존된 v3.16 실제 3사례의 전체 9개 관측 턴을 오프라인으로 전수 재대조."""
    src = Path(baseline_result_path)
    raw = json.loads(src.read_text(encoding="utf-8"))

    turn_rows: list[dict[str, Any]] = []
    case_rows: list[dict[str, Any]] = []
    all_turns_match = True

    for item in raw.get("solved_cases", []):
        sub = item["submission"]
        trace = item["trusted_trace"]
        grade = item["grade"]
        evidences = trace.get("evidences") or {}

        offline_tc = evaluate_submission_turn_chain(
            submission=sub,
            final_justified=bool(grade["justified_conclusion"]),
            proposal_id=item.get("proposal_id"),
            valid_trusted_evidence_ids=set(evidences.keys()),
            final_conclusion_source="offline_reloaded_justified_conclusion",
        )
        live_steps = {s["step_index"]: s for s in (grade.get("turn_chain_evaluation") or {}).get("step_scores", [])}

        for os_ in offline_tc.step_scores:
            ls = live_steps.get(os_.step_index, {})
            t_match = (
                ls.get("temporal_order_status") == os_.temporal_order_status
                and ls.get("evidence_linkage_status") == os_.evidence_linkage_status
                and ls.get("judgment_validity_status") == os_.judgment_validity_status
            )
            if not t_match:
                all_turns_match = False
            turn_rows.append(
                {
                    "case_token": item["case_token"],
                    "domain_name": item["public_brief"]["domain_name"],
                    "step_index": os_.step_index,
                    "executed_action": os_.executed_action,
                    "observed_evidence_id": os_.observed_evidence_id,
                    "live_temporal": ls.get("temporal_order_status"),
                    "offline_temporal": os_.temporal_order_status,
                    "live_linkage": ls.get("evidence_linkage_status"),
                    "offline_linkage": os_.evidence_linkage_status,
                    "live_judgment": ls.get("judgment_validity_status"),
                    "offline_judgment": os_.judgment_validity_status,
                    "turn_match": t_match,
                }
            )

        cat_code, cat_label, is_valid = classify_solver_submission_outcome(sub, grade)
        meta_ev = next((e for e in evidences.values() if e.get("evidence_kind") == "resource_metadata"), None)
        charter_ev = next((e for e in evidences.values() if e.get("evidence_kind") == "policy_charter"), None)
        charter_dec = infer_public_charter_decision(
            meta_facts=(meta_ev or {}).get("observed_facts") or {},
            charter_documented=bool(((charter_ev or {}).get("observed_facts") or {}).get("charter_documented", False)),
            policy_excerpt=((charter_ev or {}).get("observed_facts") or {}).get("policy_excerpt"),
        )
        case_rows.append(
            {
                "case_token": item["case_token"],
                "domain_name": item["public_brief"]["domain_name"],
                "obs_turns": len(offline_tc.step_scores),
                "outcome_category": cat_code,
                "outcome_label": cat_label,
                "valid_final_submission": is_valid,
                "charter_decision": charter_dec,
                "case_judgment_status": offline_tc.judgment_validity_status,
                "justified_conclusion": grade["justified_conclusion"],
            }
        )

    return {
        "source_v316_run_id": raw["run_id"],
        "total_cases": len(case_rows),
        "total_observation_turns": len(turn_rows),
        "all_9_turns_exact_match": all_turns_match and len(turn_rows) == 9,
        "cases": case_rows,
        "turns": turn_rows,
    }


def run_v316_polish_verification(
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
    baseline_result_path: str | Path = DEFAULT_V316_BASELINE_PATH,
) -> dict[str, Any]:
    """v3.16 3개 보완 항목 + 기존 3사례 9개 관측 턴 오프라인 재대조 실행 (유료 API 호출 0회)."""
    actual_run_id = run_id or generate_unique_run_id("arena_v316_polish")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    scratch_p3 = out / "_p3_stub_runs"
    scratch_p3.mkdir(parents=True, exist_ok=True)

    p1 = run_polish_1_charter_negation_and_drift_suite()
    p2 = run_polish_2_korean_slug_fallback_suite()
    p3 = run_polish_3_submission_outcome_taxonomy_suite(scratch_p3)
    recheck9 = recheck_v316_baseline_9_observation_turns(baseline_result_path)

    all_passed = p1["passed"] and p2["passed"] and p3["passed"] and recheck9["all_9_turns_exact_match"]

    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "new_paid_llm_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "all_polish_checks_passed": all_passed,
        "ready_for_learning_stage": all_passed,
        "polish_1_charter_negation_and_drift": p1,
        "polish_2_korean_slug_fallback": p2,
        "polish_3_submission_outcomes": p3,
        "offline_9_turns_recheck": recheck9,
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# VSAI v3.16 3개 보완 항목 및 기존 3사례 9턴 오프라인 재대조 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **신규 유료 LLM 호출:** `0회`",
        f"- **기준선 보존:** v3.16 첫 E2E(`{recheck9['source_v316_run_id']}`) 및 4대 대조군(`arena_v316_controls_20261214T132620Z_96ec81`) 미수정 보존",
        f"- **전체 통과 여부:** `{'PASS' if all_passed else 'FAIL'}` | **U5 실제 LLM 풀이 상태:** `NOT_EXECUTED`",
        "",
        "## 1. 항목 1 — 헌장 부정 표현 · 모호 자유서술 · HTTP vs 실행 관측 불일치",
        "",
        "| 대조군 | 명세 | 헌장 판독 | 본문/관측 일치(doc/excerpt) | 기대 (상태/봉인) | 실제 (상태/봉인) | 판정 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in p1["cases"]:
        lines.append(
            f"| {r['description']} | `{r['spec_expected_policy']}` | `{r['observed_charter_decision']}` "
            f"| `{r['body_vs_obs_doc_match']}` / `{r['body_vs_obs_excerpt_match']}` "
            f"| `{r['expected_status']}` / `{r['expected_sealed']}` | **`{r['actual_status']}` / `{r['actual_sealed']}`** "
            f"| `{'PASS' if r['passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 2. 항목 2 — 한글 `resource_id`/`template_family` 순번 1·2 비노출 검증",
            "",
            f"- **순번 1 실제 메타데이터 `synthetic_resource_id`:** `{p2['attempt_1_synthetic_resource_id']}`",
            f"- **순번 2 실제 메타데이터 `synthetic_resource_id`:** `{p2['attempt_2_synthetic_resource_id']}`",
            f"- **순번 1·2 동일 불투명 ID 여부:** `{p2['identical_across_attempt_1_and_2']}` | **메타데이터·Turn 2 직렬화 입력 순번 패턴 0건:** `{p2['zero_seq_fallback_leaks_in_meta_and_turn2']}`",
            "",
            "## 3. 항목 3 — 무효 제출 · 유효한 보류 · 유효 제출이나 오답 분리 및 비용 보존",
            "",
            "| 대조군 | 분류 코드 / 라벨 | 유효 제출 | 무효 제출 | 유효한 보류 | 유효이나 오답 | 기사용 호출/토큰/HTTP | 판정 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for r in p3["cases"]:
        lines.append(
            f"| `{r['control_id']}` | `{r['actual_category']}` (**{r['actual_label']}**) "
            f"| `{r['valid_final_count']}` | `{r['invalid_count']}` | `{r['valid_deferral_count']}` | `{r['valid_wrong_count']}` "
            f"| `{r['spent_calls']}` / `{r['spent_tokens']}` / `{r['spent_sandbox_http']}` | `{'PASS' if r['passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            f"## 4. 기존 v3.16 실제 3사례 전체 {recheck9['total_observation_turns']}개 관측 턴 오프라인 재대조",
            "",
            "| 사례 | 도메인 | Step (행동) | 증거 ID | 시간 순서 (라이브/오프라인) | 증거 연결 (라이브/오프라인) | 판단 타당성 (라이브/오프라인) | 턴 일치 |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
        ]
    )
    for t in recheck9["turns"]:
        lines.append(
            f"| `{t['case_token']}` | {t['domain_name']} | Step {t['step_index']} (`{t['executed_action']}`) | `{t['observed_evidence_id']}` "
            f"| `{t['live_temporal']}` / `{t['offline_temporal']}` "
            f"| `{t['live_linkage']}` / `{t['offline_linkage']}` "
            f"| `{t['live_judgment']}` / `{t['offline_judgment']}` | `{'일치' if t['turn_match'] else '불일치'}` |"
        )

    lines.extend(["", "### 사례별 결과 분류 재대조", ""])
    for c in recheck9["cases"]:
        lines.append(
            f"- `{c['case_token']}` ({c['domain_name']}): 관측 `{c['obs_turns']}턴` | 결과 분류=`{c['outcome_category']}` (**{c['outcome_label']}**) | 헌장 판독=`{c['charter_decision']}` | 정당화 결론=`{c['justified_conclusion']}`"
        )
    lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["json_path"] = str(json_path)
    payload["report_path"] = str(md_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI v3.16 3개 보완 항목 및 기존 9턴 오프라인 재대조 (유료 API 0회)")
    parser.add_argument("--run-id", type=str, default=None)
    args = parser.parse_args()
    res = run_v316_polish_verification(run_id=args.run_id)
    print(f"=== VSAI v3.16 POLISH & 9-TURN RECHECK ({res['run_id']}) ===")
    print(f"New paid LLM calls: {res['new_paid_llm_calls']}")
    print(f"Polish 1 (Charter Negation/Drift) : {res['polish_1_charter_negation_and_drift']['passed']}")
    print(f"Polish 2 (Korean Slug Non-Seq)    : {res['polish_2_korean_slug_fallback']['passed']}")
    print(f"Polish 3 (Outcome Taxonomy)       : {res['polish_3_submission_outcomes']['passed']}")
    print(f"Baseline 9-Turn Exact Match       : {res['offline_9_turns_recheck']['all_9_turns_exact_match']}")
    print(f"Ready for Learning Stage          : {res['ready_for_learning_stage']}")
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

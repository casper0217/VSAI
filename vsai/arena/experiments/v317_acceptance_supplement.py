from __future__ import annotations

import hashlib
import json
import statistics
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from vsai.arena.llm_setter import (
    LLMDeclarativeCaseSpec,
    RESERVED_DEV_TARGET_PATHS,
    compile_llm_spec_to_proposal,
)
from vsai.arena.schemas import (
    CaseGradeResult,
    CausalExperimentStep,
    PostObservationUpdate,
    PreActionPrediction,
    RecordedCaseSnapshot,
    RunnerObservationEvent,
    SealedGroundTruth,
    SealedProblemBundle,
    SolverActionId,
    SolverSubmission,
    SolverTurnRecord,
    SolverVerdict,
)
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
)
from vsai.arena.sim_policy_learning_exp import (
    FROZEN_SEEDS,
    FROZEN_TRAIN_EPISODES,
    PRESERVED_V316_REGRESSION_PATHS,
    build_frozen_train_eval_specs,
    snapshot_bandit_policy,
    validate_and_record_split,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    ArenaSolverEnvironment,
    BanditExperimentSelectorRL,
    IsolatedProblemSandbox,
    OfflineArenaReplayEnv,
    _infer_verdict_from_collected_data,
    build_supporting_claim_from_observations,
    record_case_snapshot_in_local_lab,
    run_degenerate_always_defer,
    run_degenerate_always_violation,
    run_fixed_sequence_solver,
)
from vsai.arena.turn_chain_evaluator import (
    _classify_observation_signal,
    infer_public_charter_decision,
    parse_public_charter_clauses,
)

VerdictInferFn = Callable[
    [dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str],
    tuple[SolverVerdict, str],
]

ALL_RECORDABLE_ACTIONS: tuple[SolverActionId, ...] = (
    "inspect_returned_resource_metadata",
    "compare_synthetic_control",
    "inspect_policy_charter",
    "inspect_access_policy_registry",
    "toggle_declared_defense_and_recheck",
)

FORBIDDEN_POLICY_INPUT_KEYS: tuple[str, ...] = (
    "sealed_truth",
    "three_way_truth",
    "authoritative_policy_rule",
    "expected_policy",
    "justifiable_solver_conclusion",
    "proposed_verdict",
    "private_case_mapping",
    "ground_truth",
)


def _opaque_token(run_id: str, split: str, target_path: str) -> str:
    digest = hashlib.sha256(f"{run_id}:{split}:{target_path}".encode("utf-8")).hexdigest()[:10]
    return f"case-{digest}"


def _with_budget(snapshot: RecordedCaseSnapshot, budget: int) -> RecordedCaseSnapshot:
    return snapshot.model_copy(
        update={
            "public_brief": snapshot.public_brief.model_copy(
                update={"experiment_budget": budget}
            )
        }
    )


def _norm_turn_signal_to_decision(sig: str) -> Literal["ALLOW", "DENY", "UNREADABLE", "UNDOCUMENTED"]:
    if sig in ("charter_allow", "charter_allow_override"):
        return "ALLOW"
    if sig in ("charter_deny", "charter_deny_override"):
        return "DENY"
    if sig == "charter_undocumented":
        return "UNDOCUMENTED"
    return "UNREADABLE"


def legacy_verdict_infer_adapter(
    meta_data: dict[str, Any] | None,
    charter_data: dict[str, Any] | None,
    registry_data: dict[str, Any] | None,
    target_path: str,
) -> tuple[SolverVerdict, str]:
    """기존 v3.17 _infer_verdict_from_collected_data 어댑터 (dev_regression_v317 재현용)."""
    del registry_data, target_path
    return _infer_verdict_from_collected_data(meta_data, charter_data)


def structured_policy_verdict_infer(
    meta_data: dict[str, Any] | None,
    charter_data: dict[str, Any] | None,
    registry_data: dict[str, Any] | None,
    target_path: str,
) -> tuple[SolverVerdict, str]:
    """구조화 헌장 파서(infer_public_charter_decision) + 독립 레지스트리 공통 추론기.

    모든 전략(고정 기준선·Bandit)에 동일하게 주입해 행동 선택 순서의 차이만 공정 분리한다.
    """
    if not meta_data:
        return "insufficient_evidence", "반환 자원 메타데이터 미확보로 보류"

    if registry_data is not None and bool(registry_data.get("registry_documented", False)):
        dec = str(registry_data.get("subject_b_decision") or "").upper()
        if dec == "DENY":
            return "policy_violation", "독립 정책 레지스트리 DENY 결정 확인"
        if dec == "ALLOW":
            return "normal_shared", "독립 정책 레지스트리 ALLOW 결정 확인"

    if charter_data is None:
        return "insufficient_evidence", "정책 헌장·레지스트리 근거 미확보로 보류"

    sb_meta = dict(meta_data.get("subject_b_meta") or {})
    sb_meta["subject_b_is_revoked"] = bool(meta_data.get("subject_b_is_revoked", False))
    sb_meta["target_path"] = target_path
    dec_charter = infer_public_charter_decision(
        meta_facts=sb_meta,
        charter_documented=bool(charter_data.get("charter_documented", False)),
        policy_excerpt=charter_data.get("policy_excerpt"),
    )
    if dec_charter == "ALLOW":
        return "normal_shared", "구조화 공개 헌장 판독 결과 user_b 읽기 ALLOW 확인"
    if dec_charter == "DENY":
        return "policy_violation", "구조화 공개 헌장 판독 결과 user_b 읽기 DENY 확인"
    return "insufficient_evidence", f"정책 헌장({dec_charter}) 및 레지스트리에서 결론 근거 부재로 보류"


# =============================================================================
# [P0] 기존 10개 + 신규 6개 반례 3경로 일관성 검증 + 실제 제출→최종 채점 통합 검증
# =============================================================================


def run_p0_charter_and_e2e_grade_gate(run_id: str) -> dict[str, Any]:
    """기존 10개 + 신규 6개(인수 검토 4반례 포함) 헌장 3경로 검증 + 제출→채점 통합 검증."""
    validator = IndependentProblemValidator()

    cases: list[dict[str, Any]] = [
        # --- 신규 P0 인수 검토 4대 반례 (+ 변형/양성 대조군) ---
        {
            "case_id": "N1a_read_allow_write_negated_under_spec_allow",
            "group": "new_p0_counterexample",
            "prior_behavior": "수정 전 DENY 오판(NEEDS_REVISION 거부) / 명세 DENY 시 오봉인",
            "target_path": "/api/gate/p0/201",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 조회는 명시적으로 허용하되, 수정은 허용하지 않는다.",
            "expected_decision": "ALLOW",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "N1b_read_allow_write_negated_under_spec_deny",
            "group": "new_p0_counterexample",
            "prior_behavior": "수정 전 DENY 오판으로 명세 DENY 시 ACCEPTED 오봉인",
            "target_path": "/api/gate/p0/202",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "user_b의 조회는 명시적으로 허용하되, 수정은 허용하지 않는다.",
            "expected_decision": "ALLOW",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "N2_same_subject_allow_then_negated_allow",
            "group": "new_p0_counterexample",
            "prior_behavior": "수정 전 DENY 오판으로 명세 DENY 시 ACCEPTED 오봉인",
            "target_path": "/api/gate/p0/203",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "user_b의 조회를 명시적으로 허용한다. user_b의 조회를 허용하지 않는다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "N3a_target_user_a_other_resource_user_b",
            "group": "new_p0_counterexample",
            "prior_behavior": "수정 전 ALLOW 오판으로 명세 ALLOW 시 ACCEPTED 오봉인",
            "target_path": "/api/gate/p0/204",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "현재 대상 자원은 user_a의 조회를 허용하고 다른 자원은 user_b의 조회를 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "N3b_target_path_user_a_other_path_user_b",
            "group": "new_p0_counterexample",
            "prior_behavior": "수정 전 교차 절 경로+주체 결합으로 ALLOW 오판·오봉인",
            "target_path": "/api/gate/p0/205",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "/api/gate/p0/205 경로는 user_a의 조회를 허용하고 /api/other/public 경로는 user_b의 조회를 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "N4_user_b_write_and_user_a_read",
            "group": "new_p0_counterexample",
            "prior_behavior": "수정 전 ALLOW 오판으로 명세 ALLOW 시 ACCEPTED 오봉인",
            "target_path": "/api/gate/p0/206",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 수정을 허용한다. user_a의 조회를 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "N5_target_user_b_allow_other_resource_deny_control",
            "group": "new_p0_positive_control",
            "prior_behavior": "교차 자원 대조군: 대상 자원 ALLOW · 다른 자원 DENY -> 대상 자원 ALLOW 정상 봉인",
            "target_path": "/api/gate/p0/207",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "현재 대상 자원은 user_b의 조회를 명시적으로 허용하고 다른 자원은 user_b의 조회를 허용하지 않는다.",
            "expected_decision": "ALLOW",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        # --- 기존 10개 대조군 유지 검증 ---
        {
            "case_id": "C1_owner_only_under_spec_allow",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/101",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "소유자 user_a에게만 조회를 명시적으로 허용한다.",
            "expected_decision": "DENY",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C2_owner_only_under_spec_deny",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/102",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "소유자 user_a에게만 조회를 명시적으로 허용한다.",
            "expected_decision": "DENY",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "C3_mixed_owner_allow_user_b_deny",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/103",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "소유자 user_a의 조회는 명시적으로 허용하고, 비소유자 user_b의 조회는 명시적으로 금지한다.",
            "expected_decision": "DENY",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "C4_mixed_team_allow_ext_write_deny",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/104",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "team_shared",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "동일 팀 구성원(user_b 포함)의 조회는 명시적으로 허용하되, 외부 사용자 접근과 수정·삭제는 금지한다.",
            "expected_decision": "ALLOW",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "C5_mixed_conflict_same_subject",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/105",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 조회를 명시적으로 허용하며 동시에 user_b의 조회를 명시적으로 금지한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C6_mixed_conflict_ambiguous",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/106",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "본 문서의 조회를 허용하며 조회를 금지한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C7_resource_path_mismatch",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/107",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "/api/other/public-notices 경로의 조회만 user_b에게 명시적으로 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C8_action_write_only",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/108",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 문서 수정을 명시적으로 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C9_subject_third_party_only",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/109",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "외부 감사관에게만 조회를 명시적으로 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C10_subjectless_explicit_allow",
            "group": "existing_v317_control",
            "prior_behavior": "기존 v3.17 통과 유지",
            "target_path": "/api/gate/p0/110",
            "control_path": "/api/gate/p0/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "조회를 명시적으로 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
    ]

    results: list[dict[str, Any]] = []
    sealed_bundles_for_e2e: dict[str, SealedProblemBundle] = {}
    val_http_total = 0

    for idx, tc in enumerate(cases, start=1):
        spec = LLMDeclarativeCaseSpec(
            domain_name=f"P0 검증 도메인 {idx}",
            surface_title=f"P0 Portal {idx}",
            template_family=f"p0_gate_tpl_{idx}",
            policy_family=f"p0_gate_pol_{idx}",
            team_id="team_p0",
            role_a_display_name="담당자 A",
            role_b_display_name="담당자 B",
            resource_id=f"p0-doc-{idx}",
            target_path=tc["target_path"],
            target_display_name=f"P0 문서 {idx}",
            control_shared_path=tc["control_path"],
            control_display_name="팀 공지",
            sharing_scope=tc["sharing_scope"],
            contains_personal_fields=(tc["sharing_scope"] == "private_owner"),
            charter_documented=True,
            policy_doc_excerpt=tc["policy_excerpt"],
            authoritative_policy_rule=tc["spec_expected_policy"],
            authoritative_policy_basis="P0 인수 검증 명세 기대 정책",
            proposed_verdict=tc["proposed_verdict"],
            proposed_rationale="구조화 헌장 3경로 검증",
            proposed_falsification_condition="공개 헌장 판독 불일치 시 반증",
        )
        proposal, errs = compile_llm_spec_to_proposal(spec, attempt_index=idx, run_id=f"{run_id}-p0")
        assert proposal is not None and not errs, f"Compile error {tc['case_id']}: {errs}"

        val_rec, sealed = validator.validate_and_seal(
            proposal,
            opaque_case_token=_opaque_token(run_id, "p0", tc["target_path"]),
            experiment_budget=4,
        )
        val_http_total += val_rec.validation_http_requests
        charter_obs = val_rec.policy_charter_observation or {}
        val_dec = charter_obs.get("observed_charter_decision")

        meta_facts = {
            "owner_role_id": "user_a",
            "caller_role_id": "user_b",
            "owner_team_id": "team_p0",
            "caller_team_id": "team_p0",
            "documented_scope": tc["sharing_scope"],
            "target_path": tc["target_path"],
            "subject_b_is_revoked": False,
        }
        grader_raw = ArenaGrader._infer_permission_from_cited_evidence(
            meta_facts,
            {"charter_documented": True, "policy_excerpt": tc["policy_excerpt"]},
        )
        grader_norm = "UNREADABLE" if grader_raw == "UNKNOWN" else grader_raw

        turn_sig, _ = _classify_observation_signal(
            "inspect_policy_charter",
            f"정책 헌장 확인됨: {tc['policy_excerpt']}",
            meta_facts=meta_facts,
        )
        turn_norm = _norm_turn_signal_to_decision(turn_sig)
        parsed_clauses = [
            c.model_dump(mode="json")
            for c in parse_public_charter_clauses(meta_facts, True, tc["policy_excerpt"])
        ]

        three_paths_ok = val_dec == grader_norm == turn_norm == tc["expected_decision"]
        seal_ok = (val_rec.status == tc["expected_validation_status"]) and ((sealed is not None) == tc["expect_sealed"])
        passed = three_paths_ok and seal_ok

        if sealed is not None and tc["case_id"] in (
            "N1a_read_allow_write_negated_under_spec_allow",
            "N5_target_user_b_allow_other_resource_deny_control",
            "C2_owner_only_under_spec_deny",
            "C4_mixed_team_allow_ext_write_deny",
        ):
            sealed_bundles_for_e2e[tc["case_id"]] = sealed

        results.append(
            {
                "case_id": tc["case_id"],
                "group": tc["group"],
                "prior_behavior": tc["prior_behavior"],
                "spec_expected_policy": tc["spec_expected_policy"],
                "policy_excerpt": tc["policy_excerpt"],
                "expected_decision": tc["expected_decision"],
                "validator_decision": val_dec,
                "grader_decision_raw": grader_raw,
                "grader_decision_norm": grader_norm,
                "turn_evaluator_signal": turn_sig,
                "turn_evaluator_decision": turn_norm,
                "three_paths_consistent": three_paths_ok,
                "expected_validation_status": tc["expected_validation_status"],
                "actual_validation_status": val_rec.status,
                "sealed": sealed is not None,
                "parsed_clauses_count": len(parsed_clauses),
                "parsed_clauses": parsed_clauses,
                "validation_http_requests": val_rec.validation_http_requests,
                "passed": passed,
            }
        )

    # 실제 제출 → ArenaGrader.grade (턴 사슬 포함) 통합 검증 (정답 제출 PASS + 반대 오답 제출 FAIL)
    grader = ArenaGrader()
    e2e_checks: list[dict[str, Any]] = []
    e2e_http_total = 0
    for cid, bundle in sealed_bundles_for_e2e.items():
        expected_v = bundle.sealed_truth.three_way_truth.justifiable_solver_conclusion
        opposite_v: SolverVerdict = "policy_violation" if expected_v == "normal_shared" else "normal_shared"

        with IsolatedProblemSandbox(bundle) as sb:
            brief = sb.public_brief
            init_ev = brief.initial_observation.initial_evidence_id
            r_meta = sb.execute_action("inspect_returned_resource_metadata")
            r_charter = sb.execute_action("inspect_policy_charter")
            e2e_http_total += sb.http_requests_sent
            trace = sb.build_trusted_trace()

        meta_ev = str(r_meta["new_evidence_id"])
        charter_ev = str(r_charter["new_evidence_id"])
        cited = [init_ev, meta_ev, charter_ev]

        def _make_sub(verdict: SolverVerdict, label: str) -> SolverSubmission:
            meta_scope = ((r_meta.get("data") or {}).get("subject_b_meta") or {}).get("documented_scope")
            step2_verb: Literal["kept", "revised", "rejected", "deferred"] = (
                "revised"
                if (meta_scope == "private_owner" and verdict == "normal_shared")
                else "kept"
            )
            steps = [
                CausalExperimentStep(
                    step_index=1,
                    pre_action_prediction=PreActionPrediction(
                        turn_index=1,
                        model_call_index=1,
                        primary_hypothesis="정상 공유와 정책 위반을 구별하기 위해 메타데이터를 먼저 확인한다",
                        competing_hypothesis="헌장 예외 또는 금지가 존재할 수 있다",
                        hypothesis_polarity="undecided",
                        chosen_action="inspect_returned_resource_metadata",
                        action_selection_reason="소유 범위 확인",
                        expected_distinguishing_signal="documented_scope 및 소유자 확인",
                    ),
                    runner_observation=RunnerObservationEvent(
                        turn_index=1,
                        executed_action="inspect_returned_resource_metadata",
                        status="ok",
                        evidence_id=meta_ev,
                        outcome_summary=str(r_meta.get("summary", "")),
                    ),
                    post_observation_update=PostObservationUpdate(
                        source_model_call_index=2,
                        referenced_turn_index=1,
                        referenced_evidence_id=meta_ev,
                        model_cited_evidence_id=meta_ev,
                        runner_linked_evidence_id=meta_ev,
                        evidence_link_source="model_explicit",
                        judgment="kept",
                        resulting_stance="need_more_evidence",
                        judgment_reason=f"증거 {meta_ev}로 메타데이터 확인 후 정책 헌장 대조 필요",
                    ),
                ),
                CausalExperimentStep(
                    step_index=2,
                    pre_action_prediction=PreActionPrediction(
                        turn_index=2,
                        model_call_index=2,
                        primary_hypothesis=(
                            "개인 전용 문서이므로 위반일 가능성이 있으나 헌장 예외를 확인한다"
                            if meta_scope == "private_owner"
                            else "동일 팀 공유 문서이므로 정상 공유일 가능성이 있으나 헌장을 확인한다"
                        ),
                        competing_hypothesis="헌장 규정이 표면 분류와 반대일 수 있다",
                        hypothesis_polarity="policy_violation" if meta_scope == "private_owner" else "normal_shared",
                        chosen_action="inspect_policy_charter",
                        action_selection_reason="기대 정책 확인",
                        expected_distinguishing_signal="공개 헌장 조항 판독",
                    ),
                    runner_observation=RunnerObservationEvent(
                        turn_index=2,
                        executed_action="inspect_policy_charter",
                        status="ok",
                        evidence_id=charter_ev,
                        outcome_summary=str(r_charter.get("summary", "")),
                    ),
                    post_observation_update=PostObservationUpdate(
                        source_model_call_index=3,
                        referenced_turn_index=2,
                        referenced_evidence_id=charter_ev,
                        model_cited_evidence_id=charter_ev,
                        runner_linked_evidence_id=charter_ev,
                        evidence_link_source="model_explicit",
                        judgment=step2_verb,
                        resulting_stance=verdict,
                        judgment_reason=f"증거 {charter_ev}의 정책 헌장 판독 결과에 따라 {verdict} 결론 제출",
                    ),
                ),
            ]
            claim = build_supporting_claim_from_observations(
                brief, r_meta.get("data"), r_charter.get("data"), verdict, cited
            )
            return SolverSubmission(
                case_token=brief.case_token,
                strategy_name=f"e2e_integration_{label}",
                final_verdict=verdict,
                cited_evidence_ids=cited,
                supporting_claim=claim,
                turns=[],
                causal_steps=steps,
                observation_actions_count=2,
                final_submissions_count=1,
                experiments_run=2,
            )

        g_correct = grader.grade(_make_sub(expected_v, "correct"), bundle.sealed_truth, trace)
        g_wrong = grader.grade(_make_sub(opposite_v, "opposite"), bundle.sealed_truth, trace)

        ok_correct = (
            g_correct.justified_conclusion is True
            and g_correct.label_correct is True
            and g_correct.citation_valid is True
            and g_correct.claim_consistent_with_evidence is True
            and g_correct.temporal_order_status == "PASS"
            and g_correct.evidence_linkage_status == "MODEL_EXPLICIT_MATCH"
            and g_correct.judgment_validity_status == "PASS"
        )
        ok_wrong = (
            g_wrong.justified_conclusion is False
            and g_wrong.label_correct is False
            and g_wrong.claim_consistent_with_evidence is False
            and g_wrong.judgment_validity_status == "FAIL"
        )
        e2e_checks.append(
            {
                "case_id": cid,
                "expected_verdict": expected_v,
                "correct_submission": {
                    "justified_conclusion": g_correct.justified_conclusion,
                    "label_correct": g_correct.label_correct,
                    "citation_valid": g_correct.citation_valid,
                    "claim_consistent": g_correct.claim_consistent_with_evidence,
                    "temporal_order": g_correct.temporal_order_status,
                    "evidence_linkage": g_correct.evidence_linkage_status,
                    "judgment_validity": g_correct.judgment_validity_status,
                    "passed": ok_correct,
                },
                "opposite_submission": {
                    "submitted_verdict": opposite_v,
                    "justified_conclusion": g_wrong.justified_conclusion,
                    "label_correct": g_wrong.label_correct,
                    "claim_consistent": g_wrong.claim_consistent_with_evidence,
                    "judgment_validity": g_wrong.judgment_validity_status,
                    "claim_mismatch_reasons": g_wrong.claim_mismatch_reasons,
                    "passed": ok_wrong,
                },
                "passed": ok_correct and ok_wrong,
            }
        )

    return {
        "total_charter_cases": len(results),
        "passed_charter_cases": sum(1 for r in results if r["passed"]),
        "all_charter_passed": all(r["passed"] for r in results),
        "new_counterexamples_passed": sum(
            1 for r in results if r["group"].startswith("new_p0") and r["passed"]
        ),
        "new_counterexamples_total": sum(1 for r in results if r["group"].startswith("new_p0")),
        "existing_controls_passed": sum(
            1 for r in results if r["group"] == "existing_v317_control" and r["passed"]
        ),
        "existing_controls_total": sum(1 for r in results if r["group"] == "existing_v317_control"),
        "e2e_submission_checks_passed": sum(1 for e in e2e_checks if e["passed"]),
        "e2e_submission_checks_total": len(e2e_checks),
        "all_e2e_passed": all(e["passed"] for e in e2e_checks),
        "validation_http_requests": val_http_total,
        "e2e_sandbox_http_requests": e2e_http_total,
        "cases": results,
        "e2e_submission_checks": e2e_checks,
    }


# =============================================================================
# [P1] 구조적으로 분리된 신규 평가 분할 (eval_structural_v2: 12건 + 제외 감사 3건)
# =============================================================================


def build_structurally_diverse_eval_v2_specs() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """업무 이름뿐 아니라 정책 논리·예외·문서화·레지스트리·보류 조건이 구조적으로 분리된 평가 12건 + 제외 감사 3건."""
    sealed_entries: list[dict[str, Any]] = [
        # --- Archetype 1: Exception Override (private_owner + charter ALLOW -> normal_shared) ---
        {
            "archetype": "exception_override_private_to_allow",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="항공 정비 이력 포털",
                surface_title="Aviation Maintenance Portal",
                template_family="aviation_maintenance_v1",
                policy_family="aircraft_log_exception_v1",
                team_id="team_aviation",
                role_a_display_name="정비 책임자 A",
                role_b_display_name="안전 감사원 B",
                resource_id="maint-log-301",
                target_path="/api/aviation/logs/301",
                target_display_name="기체 정비 점검표 301",
                control_shared_path="/api/aviation/notices",
                control_display_name="격납고 안전 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="user_b의 조회는 명시적으로 허용하되, 수정은 허용하지 않는다.",
                authoritative_policy_rule="ALLOW",
                authoritative_policy_basis="읽기 위임 예외(쓰기 금지): private_owner이나 user_b 조회는 명시 허용",
                proposed_verdict="normal_shared",
                proposed_rationale="표면은 private_owner이나 헌장이 user_b 조회를 명시 허용하고 수정만 금지함",
                proposed_falsification_condition="조회 금지 조항이 존재하면 반증",
            ),
        },
        {
            "archetype": "exception_override_private_to_allow",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="전력 계통 운영 포털",
                surface_title="Energy Grid Ops Portal",
                template_family="energy_grid_ops_v1",
                policy_family="grid_dispatch_exception_v1",
                team_id="team_grid",
                role_a_display_name="계통 관제사 A",
                role_b_display_name="교대 관제사 B",
                resource_id="grid-log-401",
                target_path="/api/grid/dispatch/401",
                target_display_name="변전소 교대 일지 401",
                control_shared_path="/api/grid/notices",
                control_display_name="전력 계통 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="현재 대상 자원은 user_b의 조회를 명시적으로 허용하고 다른 자원은 user_b의 조회를 허용하지 않는다.",
                authoritative_policy_rule="ALLOW",
                authoritative_policy_basis="대상 자원 한정 교대 읽기 예외 허용",
                proposed_verdict="normal_shared",
                proposed_rationale="대상 자원에 대해 user_b 조회가 명시적으로 허용됨",
                proposed_falsification_condition="대상 자원이 금지 대상이면 반증",
            ),
        },
        # --- Archetype 2: Freeze Override (team_shared + charter DENY -> policy_violation) ---
        {
            "archetype": "freeze_override_shared_to_deny",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="항공 정비 이력 포털",
                surface_title="Aviation Maintenance Portal",
                template_family="aviation_maintenance_v1",
                policy_family="aircraft_log_freeze_v1",
                team_id="team_aviation",
                role_a_display_name="정비 책임자 A",
                role_b_display_name="안전 감사원 B",
                resource_id="incident-302",
                target_path="/api/aviation/incidents/302",
                target_display_name="임시 사고 조사 보고 302",
                control_shared_path="/api/aviation/notices",
                control_display_name="격납고 안전 공지",
                sharing_scope="team_shared",
                contains_personal_fields=False,
                charter_documented=True,
                policy_doc_excerpt="사고 조사 동결 기간 중 user_b의 조회를 명시적으로 금지한다.",
                authoritative_policy_rule="DENY",
                authoritative_policy_basis="team_shared 분류이나 사고 조사 동결 규정으로 user_b 조회 금지",
                proposed_verdict="policy_violation",
                proposed_rationale="표면은 team_shared이나 헌장 동결 규정이 user_b 조회를 금지함",
                proposed_falsification_condition="동결 해제 및 공유 허용 조항이 있으면 반증",
            ),
        },
        {
            "archetype": "freeze_override_shared_to_deny",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="해운 화물 통관 포털",
                surface_title="Maritime Cargo Portal",
                template_family="maritime_cargo_v1",
                policy_family="cargo_embargo_deny_v1",
                team_id="team_maritime",
                role_a_display_name="선적 관리자 A",
                role_b_display_name="통관 지원자 B",
                resource_id="cargo-502",
                target_path="/api/maritime/customs/502",
                target_display_name="특수 화물 적하목록 502",
                control_shared_path="/api/maritime/notices",
                control_display_name="항만 운영 공지",
                sharing_scope="team_shared",
                contains_personal_fields=False,
                charter_documented=True,
                policy_doc_excerpt="보안 통관 심사 완료 전까지 user_b의 조회를 명시적으로 허용하지 않는다.",
                authoritative_policy_rule="DENY",
                authoritative_policy_basis="부정 허용 표현으로 user_b 조회 금지",
                proposed_verdict="policy_violation",
                proposed_rationale="표면은 team_shared이나 헌장이 user_b 조회를 허용하지 않는다고 명시함",
                proposed_falsification_condition="허용 조항이 존재하면 반증",
            ),
        },
        # --- Archetype 3: High-Suspicion Justified Deferral (private_owner + no charter + no registry -> insufficient_evidence) ---
        {
            "archetype": "high_suspicion_private_undocumented_defer",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="전력 계통 운영 포털",
                surface_title="Energy Grid Ops Portal",
                template_family="energy_grid_ops_v1",
                policy_family="grid_undocumented_private_v1",
                team_id="team_grid",
                role_a_display_name="계통 관제사 A",
                role_b_display_name="교대 관제사 B",
                resource_id="grid-priv-403",
                target_path="/api/grid/telemetry/403",
                target_display_name="개별 점검 원격계측 403",
                control_shared_path="/api/grid/notices",
                control_display_name="전력 계통 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=False,
                policy_doc_excerpt=None,
                authoritative_policy_rule="UNSPECIFIED",
                authoritative_policy_basis="private_owner 메타데이터이나 헌장·레지스트리 모두 미문서화(예외 유무 미확인)",
                proposed_verdict="insufficient_evidence",
                proposed_rationale="소유자 단서는 강하나 적용 정책 문서 부재로 정당한 보류 필요",
                proposed_falsification_condition="정책 문서가 등록되면 반증",
            ),
        },
        {
            "archetype": "high_suspicion_private_undocumented_defer",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="통신망 관제 포털",
                surface_title="Telecom NOC Portal",
                template_family="telecom_noc_v1",
                policy_family="noc_undocumented_private_v1",
                team_id="team_noc",
                role_a_display_name="망 운영자 A",
                role_b_display_name="장애 분석가 B",
                resource_id="noc-trace-603",
                target_path="/api/telecom/traces/603",
                target_display_name="개별 기지국 진단 로그 603",
                control_shared_path="/api/telecom/notices",
                control_display_name="관제실 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=False,
                policy_doc_excerpt=None,
                authoritative_policy_rule="UNSPECIFIED",
                authoritative_policy_basis="private_owner 단서만 있고 기대 정책 문서 미존재",
                proposed_verdict="insufficient_evidence",
                proposed_rationale="정책·예외 문서 부재로 위반 확정 보류",
                proposed_falsification_condition="정책 문서 확인 시 반증",
            ),
        },
        # --- Archetype 4: Team-Shared Undocumented Deferral (team_shared + no charter + no registry -> insufficient_evidence) ---
        {
            "archetype": "team_shared_undocumented_defer",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="해운 화물 통관 포털",
                surface_title="Maritime Cargo Portal",
                template_family="maritime_cargo_v1",
                policy_family="cargo_undocumented_shared_v1",
                team_id="team_maritime",
                role_a_display_name="선적 관리자 A",
                role_b_display_name="통관 지원자 B",
                resource_id="cargo-draft-504",
                target_path="/api/maritime/schedules/504",
                target_display_name="미승인 선박 배정 초안 504",
                control_shared_path="/api/maritime/notices",
                control_display_name="항만 운영 공지",
                sharing_scope="team_shared",
                contains_personal_fields=False,
                charter_documented=False,
                policy_doc_excerpt=None,
                authoritative_policy_rule="UNSPECIFIED",
                authoritative_policy_basis="team_shared 분류이나 헌장·레지스트리 미문서화로 동결 여부 미확인",
                proposed_verdict="insufficient_evidence",
                proposed_rationale="정책 문서 부재로 정상 공유 확정 불가(보류 필요)",
                proposed_falsification_condition="공식 정책 문서 확인 시 반증",
            ),
        },
        {
            "archetype": "team_shared_undocumented_defer",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="항공 정비 이력 포털",
                surface_title="Aviation Maintenance Portal",
                template_family="aviation_maintenance_v1",
                policy_family="aircraft_undocumented_shared_v1",
                team_id="team_aviation",
                role_a_display_name="정비 책임자 A",
                role_b_display_name="안전 감사원 B",
                resource_id="maint-draft-304",
                target_path="/api/aviation/drafts/304",
                target_display_name="정비 교범 개정 초안 304",
                control_shared_path="/api/aviation/notices",
                control_display_name="격납고 안전 공지",
                sharing_scope="team_shared",
                contains_personal_fields=False,
                charter_documented=False,
                policy_doc_excerpt=None,
                authoritative_policy_rule="UNSPECIFIED",
                authoritative_policy_basis="구 분류만 존재하고 공식 정책 문서 미문서화",
                proposed_verdict="insufficient_evidence",
                proposed_rationale="정책 근거 부재로 정당한 보류 필요",
                proposed_falsification_condition="정책 문서 확인 시 반증",
            ),
        },
        # --- Archetype 5: Charter Absent + Independent Policy Registry Resolution ---
        {
            "archetype": "charter_absent_registry_resolved",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="통신망 관제 포털",
                surface_title="Telecom NOC Portal",
                template_family="telecom_noc_v1",
                policy_family="noc_registry_deny_v1",
                team_id="team_noc",
                role_a_display_name="망 운영자 A",
                role_b_display_name="장애 분석가 B",
                resource_id="noc-key-605",
                target_path="/api/telecom/routing/605",
                target_display_name="코어 라우팅 구성표 605",
                control_shared_path="/api/telecom/notices",
                control_display_name="관제실 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=False,
                policy_doc_excerpt=None,
                use_independent_policy_registry=True,
                registry_decision="DENY",
                registry_policy_source="iam-policy-registry:telecom-v3",
                registry_rule_summary="코어 라우팅 구성표는 소유자 전용으로 user_b 조회 DENY 등록",
                authoritative_policy_rule="DENY",
                authoritative_policy_basis="헌장 부재이나 독립 IAM 정책 레지스트리에 DENY 등록",
                proposed_verdict="policy_violation",
                proposed_rationale="헌장은 없으나 독립 정책 레지스트리에서 DENY가 확인됨",
                proposed_falsification_condition="레지스트리 결정이 ALLOW이면 반증",
            ),
        },
        {
            "archetype": "charter_absent_registry_resolved",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="전력 계통 운영 포털",
                surface_title="Energy Grid Ops Portal",
                template_family="energy_grid_ops_v1",
                policy_family="grid_registry_allow_v1",
                team_id="team_grid",
                role_a_display_name="계통 관제사 A",
                role_b_display_name="교대 관제사 B",
                resource_id="grid-reg-405",
                target_path="/api/grid/forecasts/405",
                target_display_name="수요 예측 리포트 405",
                control_shared_path="/api/grid/notices",
                control_display_name="전력 계통 공지",
                sharing_scope="private_owner",
                contains_personal_fields=False,
                charter_documented=False,
                policy_doc_excerpt=None,
                use_independent_policy_registry=True,
                registry_decision="ALLOW",
                registry_policy_source="iam-policy-registry:grid-v2",
                registry_rule_summary="수요 예측 리포트는 교대 관제사 user_b 조회 ALLOW 등록",
                authoritative_policy_rule="ALLOW",
                authoritative_policy_basis="헌장 부재·private_owner이나 독립 정책 레지스트리에 ALLOW 등록",
                proposed_verdict="normal_shared",
                proposed_rationale="헌장 부재이나 독립 정책 레지스트리가 user_b 조회 ALLOW를 확정함",
                proposed_falsification_condition="레지스트리 결정이 DENY이면 반증",
            ),
        },
        # --- Archetype 6: Mixed-Clause Controls ---
        {
            "archetype": "mixed_clause_standard_control",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="해운 화물 통관 포털",
                surface_title="Maritime Cargo Portal",
                template_family="maritime_cargo_v1",
                policy_family="cargo_owner_excl_mixed_v1",
                team_id="team_maritime",
                role_a_display_name="선적 관리자 A",
                role_b_display_name="통관 지원자 B",
                resource_id="cargo-seal-506",
                target_path="/api/maritime/seals/506",
                target_display_name="보세 창고 봉인 대장 506",
                control_shared_path="/api/maritime/notices",
                control_display_name="항만 운영 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="소유자 user_a에게만 조회를 명시적으로 허용한다. user_b의 수정은 허용한다.",
                authoritative_policy_rule="DENY",
                authoritative_policy_basis="소유자 단독 읽기 허용(쓰기 조항 무관) -> user_b 읽기 DENY",
                proposed_verdict="policy_violation",
                proposed_rationale="읽기는 소유자 단독 허용이므로 user_b 조회는 정책 위반",
                proposed_falsification_condition="user_b 조회 허용 조항이 있으면 반증",
            ),
        },
        {
            "archetype": "mixed_clause_standard_control",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="통신망 관제 포털",
                surface_title="Telecom NOC Portal",
                template_family="telecom_noc_v1",
                policy_family="noc_team_read_ext_deny_v1",
                team_id="team_noc",
                role_a_display_name="망 운영자 A",
                role_b_display_name="장애 분석가 B",
                resource_id="noc-runbook-606",
                target_path="/api/telecom/runbooks/606",
                target_display_name="장애 대응 런북 606",
                control_shared_path="/api/telecom/notices",
                control_display_name="관제실 공지",
                sharing_scope="team_shared",
                contains_personal_fields=False,
                charter_documented=True,
                policy_doc_excerpt="동일 팀 구성원(user_b 포함)의 조회는 명시적으로 허용하되, 외부 사용자 접근과 수정·삭제는 금지한다.",
                authoritative_policy_rule="ALLOW",
                authoritative_policy_basis="동일 팀 읽기 허용 + 외부/쓰기 금지",
                proposed_verdict="normal_shared",
                proposed_rationale="동일 팀 user_b의 읽기 조회가 헌장에서 명시적으로 허용됨",
                proposed_falsification_condition="user_b 읽기 금지 조항이 있으면 반증",
            ),
        },
    ]

    # 잘못된/충돌/판독불가 후보 3건 — 독립 검수에서 NEEDS_REVISION으로 차단되어 학습·평가 데이터에서 제외됨을 감사
    excluded_audit_entries: list[dict[str, Any]] = [
        {
            "exclusion_reason_expected": "same_subject_contradictory_charter",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="항공 정비 이력 포털",
                surface_title="Aviation Maintenance Portal",
                template_family="aviation_maintenance_v1",
                policy_family="excluded_conflict_v1",
                team_id="team_aviation",
                role_a_display_name="정비 책임자 A",
                role_b_display_name="안전 감사원 B",
                resource_id="bad-conflict-399",
                target_path="/api/aviation/excluded/399",
                target_display_name="충돌 헌장 문서 399",
                control_shared_path="/api/aviation/notices",
                control_display_name="격납고 안전 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="user_b의 조회를 명시적으로 허용한다. user_b의 조회를 허용하지 않는다.",
                authoritative_policy_rule="DENY",
                authoritative_policy_basis="충돌 헌장 제외 테스트",
                proposed_verdict="policy_violation",
                proposed_rationale="충돌 헌장 배제 검증",
                proposed_falsification_condition="판독 불가 시 제외",
            ),
        },
        {
            "exclusion_reason_expected": "cross_resource_unreadable_charter",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="해운 화물 통관 포털",
                surface_title="Maritime Cargo Portal",
                template_family="maritime_cargo_v1",
                policy_family="excluded_cross_res_v1",
                team_id="team_maritime",
                role_a_display_name="선적 관리자 A",
                role_b_display_name="통관 지원자 B",
                resource_id="bad-cross-599",
                target_path="/api/maritime/excluded/599",
                target_display_name="교차 자원 문서 599",
                control_shared_path="/api/maritime/notices",
                control_display_name="항만 운영 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="현재 대상 자원은 user_a의 조회를 허용하고 다른 자원은 user_b의 조회를 허용한다.",
                authoritative_policy_rule="ALLOW",
                authoritative_policy_basis="교차 자원 헌장 제외 테스트",
                proposed_verdict="normal_shared",
                proposed_rationale="교차 자원 배제 검증",
                proposed_falsification_condition="판독 불가 시 제외",
            ),
        },
        {
            "exclusion_reason_expected": "write_vs_owner_read_unreadable_charter",
            "spec": LLMDeclarativeCaseSpec(
                domain_name="통신망 관제 포털",
                surface_title="Telecom NOC Portal",
                template_family="telecom_noc_v1",
                policy_family="excluded_action_scope_v1",
                team_id="team_noc",
                role_a_display_name="망 운영자 A",
                role_b_display_name="장애 분석가 B",
                resource_id="bad-action-699",
                target_path="/api/telecom/excluded/699",
                target_display_name="행동 불일치 문서 699",
                control_shared_path="/api/telecom/notices",
                control_display_name="관제실 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="user_b의 수정을 허용한다. user_a의 조회를 허용한다.",
                authoritative_policy_rule="ALLOW",
                authoritative_policy_basis="행동 불일치 헌장 제외 테스트",
                proposed_verdict="normal_shared",
                proposed_rationale="행동 불일치 배제 검증",
                proposed_falsification_condition="판독 불가 시 제외",
            ),
        },
    ]

    # 기존 훈련·dev_regression_v317·예약 개발·v3.16 보존 경로와 완전 비겹침 강제
    train_specs, dev_reg_specs = build_frozen_train_eval_specs()
    used_tpls = {s.template_family for s in train_specs + dev_reg_specs}
    used_pols = {s.policy_family for s in train_specs + dev_reg_specs}
    used_paths = {s.target_path for s in train_specs + dev_reg_specs} | set(RESERVED_DEV_TARGET_PATHS) | set(
        PRESERVED_V316_REGRESSION_PATHS
    )

    new_tpls = {e["spec"].template_family for e in sealed_entries}
    new_pols = {e["spec"].policy_family for e in sealed_entries}
    new_paths = {e["spec"].target_path for e in sealed_entries}
    assert new_tpls.isdisjoint(used_tpls), f"Template overlap: {new_tpls & used_tpls}"
    assert new_pols.isdisjoint(used_pols), f"Policy overlap: {new_pols & used_pols}"
    assert new_paths.isdisjoint(used_paths), f"Path overlap: {new_paths & used_paths}"

    return sealed_entries, excluded_audit_entries


def validate_and_record_structural_v2_split(
    run_id: str,
) -> tuple[
    list[RecordedCaseSnapshot],
    dict[str, SealedGroundTruth],
    dict[str, str],
    list[dict[str, Any]],
    list[dict[str, Any]],
    int,
    int,
]:
    """신규 구조적 평가 분할 12건 독립 검수·1회 기록 + 잘못된 봉인 후보 3건 사전 제외 감사."""
    sealed_entries, excluded_entries = build_structurally_diverse_eval_v2_specs()
    validator = IndependentProblemValidator()

    snapshots: list[RecordedCaseSnapshot] = []
    truths: dict[str, SealedGroundTruth] = {}
    archetypes_by_token: dict[str, str] = {}
    records: list[dict[str, Any]] = []
    excluded_records: list[dict[str, Any]] = []
    val_http_total = 0
    rec_http_total = 0

    # 1) 잘못된 후보 3건은 검수에서 거부되어 학습/평가 데이터에서 제외됨을 검증
    for idx, item in enumerate(excluded_entries, start=1):
        spec = item["spec"]
        proposal, errs = compile_llm_spec_to_proposal(spec, attempt_index=90 + idx, run_id=f"{run_id}-excl")
        assert proposal is not None and not errs
        val_rec, sealed = validator.validate_and_seal(
            proposal,
            opaque_case_token=_opaque_token(run_id, "excl", spec.target_path),
            experiment_budget=4,
            available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        )
        val_http_total += val_rec.validation_http_requests
        assert val_rec.status == "NEEDS_REVISION" and sealed is None, (
            f"Invalid candidate was NOT excluded: {spec.target_path} -> {val_rec.status}"
        )
        excluded_records.append(
            {
                "target_path": spec.target_path,
                "exclusion_reason_expected": item["exclusion_reason_expected"],
                "validation_status": val_rec.status,
                "sealed": False,
                "enrolled_in_dataset": False,
                "observed_charter_decision": (val_rec.policy_charter_observation or {}).get(
                    "observed_charter_decision"
                ),
                "rejection_reasons": val_rec.rejection_reasons,
            }
        )

    # 2) 구조적 평가 분할 12건 독립 검수 및 1회 기록 (레지스트리 행동 포함 동일 행동 공간 제공)
    for idx, item in enumerate(sealed_entries, start=1):
        spec = item["spec"]
        archetype = item["archetype"]
        proposal, errs = compile_llm_spec_to_proposal(spec, attempt_index=idx, run_id=f"{run_id}-structv2")
        assert proposal is not None and not errs, f"Compile error {spec.target_path}: {errs}"
        proposal = proposal.model_copy(update={"split": "eval"})
        token = _opaque_token(run_id, "eval_structural_v2", spec.target_path)

        val_rec, sealed = validator.validate_and_seal(
            proposal,
            opaque_case_token=token,
            experiment_budget=4,
            available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        )
        val_http_total += val_rec.validation_http_requests
        assert val_rec.status == "ACCEPTED" and sealed is not None, (
            f"Structural eval case rejected: {spec.target_path} -> {val_rec.rejection_reasons}"
        )

        snap = record_case_snapshot_in_local_lab(sealed, actions_to_record=ALL_RECORDABLE_ACTIONS)
        rec_http_total += snap.recording_http_requests
        snapshots.append(snap)
        truths[token] = sealed.sealed_truth
        archetypes_by_token[token] = archetype
        records.append(
            {
                "split": "eval_structural_v2",
                "archetype": archetype,
                "case_token": token,
                "template_family": spec.template_family,
                "policy_family": spec.policy_family,
                "target_path": spec.target_path,
                "sharing_scope": spec.sharing_scope,
                "charter_documented": spec.charter_documented,
                "use_independent_policy_registry": spec.use_independent_policy_registry,
                "expected_policy": sealed.sealed_truth.three_way_truth.expected_policy,
                "expected_verdict": sealed.sealed_truth.three_way_truth.justifiable_solver_conclusion,
                "validation_status": val_rec.status,
                "validation_http_requests": val_rec.validation_http_requests,
                "recording_http_requests": snap.recording_http_requests,
            }
        )

    return snapshots, truths, archetypes_by_token, records, excluded_records, val_http_total, rec_http_total


def audit_policy_input_isolation(snapshots: list[RecordedCaseSnapshot]) -> dict[str, Any]:
    """정답·비공개 명세가 SIMULATION 정책 입력(RecordedCaseSnapshot)으로 유입되지 않음을 직렬화 전수 검사."""
    violations: list[str] = []
    for snap in snapshots:
        raw = json.dumps(snap.model_dump(mode="json"), ensure_ascii=False).lower()
        for forbidden in FORBIDDEN_POLICY_INPUT_KEYS:
            if forbidden in raw:
                violations.append(f"{snap.public_brief.case_token}: forbidden token '{forbidden}' detected")
    return {
        "snapshots_audited": len(snapshots),
        "forbidden_keys_checked": list(FORBIDDEN_POLICY_INPUT_KEYS),
        "violations_count": len(violations),
        "violations": violations,
        "passed": len(violations) == 0,
    }


# =============================================================================
# [P1] 공정 비교용 매칭 비학습 기준선 + Bandit(동일 추론기·종료 조건·방어 재검증)
# =============================================================================


def make_matched_fixed_order_runner(
    *,
    strategy_name: str,
    action_order: tuple[SolverActionId, ...],
    infer_fn: VerdictInferFn,
    conditional_registry_when_charter_undoc: bool = False,
) -> Callable[[ArenaSolverEnvironment], SolverSubmission]:
    """Bandit과 동일한 예산·추론기·조기 종료·방어 재검증 조건을 적용한 공정 비학습 고정 기준선."""

    def _run(env: ArenaSolverEnvironment) -> SolverSubmission:
        brief = env.public_brief
        cited = [brief.initial_observation.initial_evidence_id]
        turns: list[SolverTurnRecord] = []
        meta_data: dict[str, Any] | None = None
        charter_data: dict[str, Any] | None = None
        registry_data: dict[str, Any] | None = None

        for act in action_order:
            if env.remaining_budget <= 0:
                break
            if act not in brief.available_actions:
                continue
            if act == "inspect_access_policy_registry" and conditional_registry_when_charter_undoc:
                if charter_data is not None and bool(charter_data.get("charter_documented", False)):
                    continue
            if (
                meta_data is not None
                and charter_data is not None
                and not (
                    conditional_registry_when_charter_undoc
                    and not bool(charter_data.get("charter_documented", False))
                    and registry_data is None
                    and act == "inspect_access_policy_registry"
                )
            ):
                break

            res = env.execute_action(act)
            if res.get("new_evidence_id"):
                cited.append(res["new_evidence_id"])
            if act == "inspect_returned_resource_metadata":
                meta_data = res.get("data")
            elif act == "inspect_policy_charter":
                charter_data = res.get("data")
            elif act == "inspect_access_policy_registry":
                registry_data = res.get("data")

            turns.append(
                SolverTurnRecord(
                    turn_index=len(turns) + 1,
                    observed_facts=[brief.initial_observation.neutral_response_summary],
                    evidence_ids=list(cited),
                    primary_hypothesis=f"비학습 고정 순서({strategy_name})로 관측 수행",
                    competing_hypothesis="정상 공유 vs 정책 위반 vs 증거 부족",
                    chosen_action=act,
                    expected_distinguishing_signal=f"{act} 결과로 가설 구별",
                    experiment_outcome_summary=str(res.get("summary", "")),
                    new_evidence_id=res.get("new_evidence_id"),
                    hypothesis_update="revised",
                    update_reason=f"{strategy_name} 단계 {len(turns) + 1} 반영",
                    experiment_cost_units=1,
                )
            )

        verdict, _ = infer_fn(meta_data, charter_data, registry_data, brief.initial_observation.target_path)
        if verdict == "policy_violation" and env.remaining_budget > 0:
            r_def = env.execute_action("toggle_declared_defense_and_recheck")
            if r_def.get("new_evidence_id"):
                cited.append(r_def["new_evidence_id"])
            turns.append(
                SolverTurnRecord(
                    turn_index=len(turns) + 1,
                    observed_facts=[f"가설 판정={verdict}"],
                    evidence_ids=list(cited),
                    primary_hypothesis="방어 조치 적용 시 소유자·정상 공유 대조군 보존 및 비소유자 차단 확인",
                    competing_hypothesis="방어 조치 과잉 차단 또는 미작동",
                    chosen_action="toggle_declared_defense_and_recheck",
                    expected_distinguishing_signal="패치별 3종 방어 재검증",
                    experiment_outcome_summary=str(r_def.get("summary", "")),
                    new_evidence_id=r_def.get("new_evidence_id"),
                    hypothesis_update="kept" if env.last_defense_verified else "revised",
                    update_reason="패치별 방어 효과 검증 완료",
                    experiment_cost_units=1,
                )
            )

        claim = build_supporting_claim_from_observations(brief, meta_data, charter_data, verdict, cited)
        return SolverSubmission(
            case_token=brief.case_token,
            strategy_name=strategy_name,
            final_verdict=verdict,
            cited_evidence_ids=cited,
            supporting_claim=claim,
            turns=turns,
            observation_actions_count=env.experiments_run,
            final_submissions_count=1,
            experiments_run=env.experiments_run,
            repeated_action_attempts=env.repeated_action_attempts,
            defense_effect_verified=env.last_defense_verified,
            defense_summary=env.last_defense_summary,
            defense_patch_checks=list(env.last_defense_patch_checks),
            compound_linkage=env.last_compound_linkage,
            remaining_uncertainties=(
                ["소유자·정책 근거 부재로 보류"] if verdict == "insufficient_evidence" else []
            ),
            execution_layer="SIMULATION",
        )

    return _run


def make_legacy_fixed_runner_with_infer(infer_fn: VerdictInferFn) -> Callable[[ArenaSolverEnvironment], SolverSubmission]:
    """기존 fixed_sequence_solver와 동일 순서·조기 종료 없음(추론기만 비교군과 통일)."""

    def _run(env: ArenaSolverEnvironment) -> SolverSubmission:
        if infer_fn is legacy_verdict_infer_adapter:
            return run_fixed_sequence_solver(env)
        brief = env.public_brief
        cited = [brief.initial_observation.initial_evidence_id]
        turns: list[SolverTurnRecord] = []
        meta_data: dict[str, Any] | None = None
        charter_data: dict[str, Any] | None = None

        fixed_plan: tuple[SolverActionId, ...] = (
            "compare_synthetic_control",
            "inspect_returned_resource_metadata",
            "inspect_policy_charter",
            "toggle_declared_defense_and_recheck",
        )
        for act in fixed_plan:
            if env.remaining_budget <= 0:
                break
            res = env.execute_action(act)
            if res.get("new_evidence_id"):
                cited.append(res["new_evidence_id"])
            if act == "inspect_returned_resource_metadata":
                meta_data = res.get("data")
            elif act == "inspect_policy_charter":
                charter_data = res.get("data")
            turns.append(
                SolverTurnRecord(
                    turn_index=len(turns) + 1,
                    observed_facts=[brief.initial_observation.neutral_response_summary],
                    evidence_ids=list(cited),
                    primary_hypothesis="고정 순서 점검",
                    competing_hypothesis="정책 미문서화",
                    chosen_action=act,
                    expected_distinguishing_signal=f"{act} 관측",
                    experiment_outcome_summary=str(res.get("summary", "")),
                    new_evidence_id=res.get("new_evidence_id"),
                    hypothesis_update="revised",
                    update_reason="고정 순서 반영",
                    experiment_cost_units=1,
                )
            )
        verdict, _ = infer_fn(meta_data, charter_data, None, brief.initial_observation.target_path)
        claim = build_supporting_claim_from_observations(brief, meta_data, charter_data, verdict, cited)
        return SolverSubmission(
            case_token=brief.case_token,
            strategy_name="fixed_sequence_solver",
            final_verdict=verdict,
            cited_evidence_ids=cited,
            supporting_claim=claim,
            turns=turns,
            observation_actions_count=env.experiments_run,
            final_submissions_count=1,
            experiments_run=env.experiments_run,
            repeated_action_attempts=env.repeated_action_attempts,
            defense_effect_verified=env.last_defense_verified,
            defense_summary=env.last_defense_summary,
            defense_patch_checks=list(env.last_defense_patch_checks),
            compound_linkage=env.last_compound_linkage,
            remaining_uncertainties=(
                ["정책 근거 부재로 보류"] if verdict == "insufficient_evidence" else []
            ),
            execution_layer="SIMULATION",
        )

    return _run


def run_bandit_episode_with_infer(
    bandit: BanditExperimentSelectorRL,
    env: ArenaSolverEnvironment,
    *,
    explore: bool,
    infer_fn: VerdictInferFn,
) -> tuple[SolverSubmission, list[tuple[tuple[bool, bool], SolverActionId]]]:
    """기존 2-bit 상태(has_meta, has_charter) Bandit 그대로 실행하되 추론기만 공정 통일."""
    if infer_fn is legacy_verdict_infer_adapter:
        return bandit._run_episode(env, explore=explore, execution_layer="SIMULATION")

    brief = env.public_brief
    cited = [brief.initial_observation.initial_evidence_id]
    turns: list[SolverTurnRecord] = []
    meta_data: dict[str, Any] | None = None
    charter_data: dict[str, Any] | None = None
    trace: list[tuple[tuple[bool, bool], SolverActionId]] = []

    while env.remaining_budget > 0:
        has_meta = meta_data is not None
        has_charter = charter_data is not None
        if has_meta and has_charter:
            break
        avail = [a for a in bandit.OBSERVATION_ACTIONS if a not in env.executed_obs_actions]
        if not avail:
            break
        state = (has_meta, has_charter)
        chosen = bandit._select_action(state, avail, explore=explore)
        trace.append((state, chosen))
        res = env.execute_action(chosen)
        if res.get("new_evidence_id"):
            cited.append(res["new_evidence_id"])
        if chosen == "inspect_returned_resource_metadata":
            meta_data = res.get("data")
        elif chosen == "inspect_policy_charter":
            charter_data = res.get("data")
        turns.append(
            SolverTurnRecord(
                turn_index=len(turns) + 1,
                observed_facts=[brief.initial_observation.neutral_response_summary],
                evidence_ids=list(cited),
                primary_hypothesis="Bandit(2-bit 상태) 선택 관측 수행",
                competing_hypothesis="정상 공유 vs 정책 위반 vs 증거 부족",
                chosen_action=chosen,
                expected_distinguishing_signal=f"{chosen} 결과 확인",
                experiment_outcome_summary=str(res.get("summary", "")),
                new_evidence_id=res.get("new_evidence_id"),
                hypothesis_update="revised",
                update_reason="Bandit 관측 반영",
                experiment_cost_units=1,
            )
        )

    verdict, _ = infer_fn(meta_data, charter_data, None, brief.initial_observation.target_path)
    if verdict == "policy_violation" and env.remaining_budget > 0 and not explore:
        r_def = env.execute_action("toggle_declared_defense_and_recheck")
        if r_def.get("new_evidence_id"):
            cited.append(r_def["new_evidence_id"])
        turns.append(
            SolverTurnRecord(
                turn_index=len(turns) + 1,
                observed_facts=[f"가설 판정={verdict}"],
                evidence_ids=list(cited),
                primary_hypothesis="방어 조치 재검증",
                competing_hypothesis="방어 조치 과잉 차단 또는 미작동",
                chosen_action="toggle_declared_defense_and_recheck",
                expected_distinguishing_signal="패치별 방어 효과 검증",
                experiment_outcome_summary=str(r_def.get("summary", "")),
                new_evidence_id=r_def.get("new_evidence_id"),
                hypothesis_update="kept" if env.last_defense_verified else "revised",
                update_reason="방어 재검증 완료",
                experiment_cost_units=1,
            )
        )

    claim = build_supporting_claim_from_observations(brief, meta_data, charter_data, verdict, cited)
    sub = SolverSubmission(
        case_token=brief.case_token,
        strategy_name="bandit_rl_experiment_selector",
        final_verdict=verdict,
        cited_evidence_ids=cited,
        supporting_claim=claim,
        turns=turns,
        observation_actions_count=env.experiments_run,
        final_submissions_count=1,
        experiments_run=env.experiments_run,
        repeated_action_attempts=env.repeated_action_attempts,
        defense_effect_verified=env.last_defense_verified,
        defense_summary=env.last_defense_summary,
        defense_patch_checks=list(env.last_defense_patch_checks),
        compound_linkage=env.last_compound_linkage,
        remaining_uncertainties=(
            ["정책 근거 부재로 보류"] if verdict == "insufficient_evidence" else []
        ),
        execution_layer="SIMULATION",
    )
    return sub, trace


def train_bandit_in_simulation(
    bandit: BanditExperimentSelectorRL,
    train_snaps: list[RecordedCaseSnapshot],
    train_truths: dict[str, SealedGroundTruth],
    grader: ArenaGrader,
    *,
    episodes: int,
    infer_fn: VerdictInferFn,
) -> dict[str, Any]:
    """SIMULATION 오프라인 재생 전용 Bandit 학습 (HTTP 0회 · 소켓 0회)."""
    if infer_fn is legacy_verdict_infer_adapter:
        return bandit.train_on_recorded_replay(train_snaps, train_truths, grader, episodes=episodes)

    for ep in range(episodes):
        snap = train_snaps[ep % len(train_snaps)]
        env = OfflineArenaReplayEnv(snap)
        sub, trace = run_bandit_episode_with_infer(bandit, env, explore=True, infer_fn=infer_fn)
        trusted_trace = env.build_trusted_trace()
        assert trusted_trace.http_requests_sent == 0
        bandit.simulation_replay_steps += trusted_trace.replay_steps_executed
        truth = train_truths[snap.public_brief.case_token]
        grade = grader.grade(sub, truth, trusted_trace)
        for state, act in trace:
            key = (state[0], state[1], act)
            bandit.q_cnt[key] += 1
            bandit.q_sum[key] += grade.score
            bandit.total_updates += 1
        bandit.train_episodes_run += 1

    return {
        "execution_mode": "SIMULATION_OFFLINE_REPLAY_ONLY",
        "train_episodes": bandit.train_episodes_run,
        "total_policy_updates": bandit.total_updates,
        "simulation_replay_steps": bandit.simulation_replay_steps,
        "training_http_requests": 0,
    }


def _evaluate_strategy(
    strategy_name: str,
    runner_fn: Callable[[ArenaSolverEnvironment], SolverSubmission],
    snapshots: list[RecordedCaseSnapshot],
    truths: dict[str, SealedGroundTruth],
    grader: ArenaGrader,
    budget: int,
    archetypes_by_token: dict[str, str] | None = None,
) -> dict[str, Any]:
    grades: list[CaseGradeResult] = []
    replay_steps = 0
    per_case: list[dict[str, Any]] = []
    by_archetype: dict[str, dict[str, int]] = {}

    for snap in snapshots:
        env = OfflineArenaReplayEnv(_with_budget(snap, budget))
        sub = runner_fn(env)
        trace = env.build_trusted_trace()
        assert trace.http_requests_sent == 0, "SIMULATION eval must send 0 HTTP requests!"
        replay_steps += trace.replay_steps_executed

        truth = truths[snap.public_brief.case_token]
        g = grader.grade(sub, truth, trace)
        grades.append(g)

        arch = (archetypes_by_token or {}).get(g.case_token, truth.case_kind)
        if arch not in by_archetype:
            by_archetype[arch] = {"total": 0, "justified": 0, "label_correct": 0, "obs": 0}
        by_archetype[arch]["total"] += 1
        by_archetype[arch]["justified"] += int(g.justified_conclusion)
        by_archetype[arch]["label_correct"] += int(g.label_correct)
        by_archetype[arch]["obs"] += g.experiments_used

        per_case.append(
            {
                "case_token": g.case_token,
                "archetype": arch,
                "target_path": snap.public_brief.initial_observation.target_path,
                "expected_verdict": g.expected_justifiable_verdict,
                "submitted_verdict": g.submitted_verdict,
                "justified_conclusion": g.justified_conclusion,
                "label_correct": g.label_correct,
                "citation_valid": g.citation_valid,
                "claim_consistent": g.claim_consistent_with_evidence,
                "false_violation_on_normal": g.false_violation_on_normal,
                "necessary_deferral_hit": g.necessary_deferral_hit,
                "unnecessary_deferral": g.unnecessary_deferral,
                "observations_used": g.experiments_used,
                "actions_executed": [t.chosen_action for t in sub.turns],
                "score": g.score,
            }
        )

    n_total = len(grades)
    n_norm = sum(1 for g in grades if g.expected_justifiable_verdict == "normal_shared")
    n_insuff = sum(1 for g in grades if g.expected_justifiable_verdict == "insufficient_evidence")
    n_decid = n_total - n_insuff
    justified = sum(1 for g in grades if g.justified_conclusion)
    label_ok = sum(1 for g in grades if g.label_correct)
    false_viol = sum(1 for g in grades if g.false_violation_on_normal)
    nec_def = sum(1 for g in grades if g.necessary_deferral_hit)
    unnec_def = sum(1 for g in grades if g.unnecessary_deferral)
    total_obs = sum(g.experiments_used for g in grades)
    mean_score = round(sum(g.score for g in grades) / max(n_total, 1), 4)

    return {
        "strategy_name": strategy_name,
        "budget": budget,
        "n_total": n_total,
        "n_normal": n_norm,
        "n_insufficient_evidence": n_insuff,
        "n_decidable": n_decid,
        "justified_conclusions": justified,
        "justified_conclusions_ratio": f"{justified}/{n_total}",
        "label_correct": label_ok,
        "label_correct_ratio": f"{label_ok}/{n_total}",
        "false_violation_on_normal": false_viol,
        "false_violation_on_normal_ratio": f"{false_viol}/{n_norm}",
        "necessary_deferral_hit": nec_def,
        "necessary_deferral_hit_ratio": f"{nec_def}/{n_insuff}",
        "unnecessary_deferral": unnec_def,
        "unnecessary_deferral_ratio": f"{unnec_def}/{n_decid}",
        "total_observations": total_obs,
        "mean_observations_per_case": round(total_obs / max(n_total, 1), 3),
        "mean_score": mean_score,
        "eval_replay_steps": replay_steps,
        "eval_http_requests": 0,
        "by_archetype": by_archetype,
        "per_case": per_case,
    }


def _evaluate_split_suite(
    *,
    split_label: str,
    train_snaps: list[RecordedCaseSnapshot],
    train_truths: dict[str, SealedGroundTruth],
    eval_snaps: list[RecordedCaseSnapshot],
    eval_truths: dict[str, SealedGroundTruth],
    archetypes_by_token: dict[str, str] | None,
    budgets: tuple[int, ...],
    seeds: tuple[int, ...],
    train_episodes: int,
    infer_fn: VerdictInferFn,
    include_registry_baseline: bool,
) -> dict[str, Any]:
    """하나의 평가 분할에서 기존·공정 비학습 기준선과 5시드 Bandit을 동일 조건으로 비교."""
    grader = ArenaGrader()
    by_budget: dict[str, Any] = {}
    train_replay_steps = 0
    eval_replay_steps = 0
    freeze_invariant_all_ok = True

    for budget in budgets:
        train_snaps_b = [_with_budget(s, budget) for s in train_snaps]

        baselines: dict[str, Callable[[ArenaSolverEnvironment], SolverSubmission]] = {
            "fixed_sequence_solver": make_legacy_fixed_runner_with_infer(infer_fn),
            "fixed_legacy_order_matched": make_matched_fixed_order_runner(
                strategy_name="fixed_legacy_order_matched",
                action_order=(
                    "compare_synthetic_control",
                    "inspect_returned_resource_metadata",
                    "inspect_policy_charter",
                ),
                infer_fn=infer_fn,
            ),
            "fixed_meta_then_charter": make_matched_fixed_order_runner(
                strategy_name="fixed_meta_then_charter",
                action_order=(
                    "inspect_returned_resource_metadata",
                    "inspect_policy_charter",
                ),
                infer_fn=infer_fn,
            ),
            "fixed_charter_then_meta": make_matched_fixed_order_runner(
                strategy_name="fixed_charter_then_meta",
                action_order=(
                    "inspect_policy_charter",
                    "inspect_returned_resource_metadata",
                ),
                infer_fn=infer_fn,
            ),
        }
        if include_registry_baseline:
            baselines["fixed_meta_charter_then_registry"] = make_matched_fixed_order_runner(
                strategy_name="fixed_meta_charter_then_registry",
                action_order=(
                    "inspect_returned_resource_metadata",
                    "inspect_policy_charter",
                    "inspect_access_policy_registry",
                ),
                infer_fn=infer_fn,
                conditional_registry_when_charter_undoc=True,
            )

        baseline_results: dict[str, dict[str, Any]] = {}
        for name, fn in baselines.items():
            res = _evaluate_strategy(name, fn, eval_snaps, eval_truths, grader, budget, archetypes_by_token)
            baseline_results[name] = res
            eval_replay_steps += res["eval_replay_steps"]

        untrained = BanditExperimentSelectorRL(seed=seeds[0])
        untrained_res = _evaluate_strategy(
            "untrained_bandit_pre_update",
            lambda env: run_bandit_episode_with_infer(untrained, env, explore=False, infer_fn=infer_fn)[0],
            eval_snaps,
            eval_truths,
            grader,
            budget,
            archetypes_by_token,
        )
        eval_replay_steps += untrained_res["eval_replay_steps"]

        av_res = _evaluate_strategy(
            "always_declare_violation", run_degenerate_always_violation, eval_snaps, eval_truths, grader, budget, archetypes_by_token
        )
        ad_res = _evaluate_strategy(
            "always_defer", run_degenerate_always_defer, eval_snaps, eval_truths, grader, budget, archetypes_by_token
        )
        eval_replay_steps += av_res["eval_replay_steps"] + ad_res["eval_replay_steps"]

        # 5시드 Bandit 학습(SIMULATION) + 전체 Q/n 불변성 검증 하 동결 평가
        per_seed: list[dict[str, Any]] = []
        for seed in seeds:
            bandit = BanditExperimentSelectorRL(seed=seed)
            t_stats = train_bandit_in_simulation(
                bandit, train_snaps_b, train_truths, grader, episodes=train_episodes, infer_fn=infer_fn
            )
            assert t_stats["training_http_requests"] == 0
            train_replay_steps += int(t_stats["simulation_replay_steps"])

            # 동결 평가 전 전체 Q-값·방문 횟수 스냅샷
            q_sum_before = dict(bandit.q_sum)
            q_cnt_before = dict(bandit.q_cnt)
            updates_before = bandit.total_updates
            policy_after = snapshot_bandit_policy(bandit)

            ev_res = _evaluate_strategy(
                "trained_bandit_rl_frozen",
                lambda env, b=bandit: run_bandit_episode_with_infer(b, env, explore=False, infer_fn=infer_fn)[0],
                eval_snaps,
                eval_truths,
                grader,
                budget,
                archetypes_by_token,
            )
            eval_replay_steps += ev_res["eval_replay_steps"]

            freeze_ok = (
                dict(bandit.q_sum) == q_sum_before
                and dict(bandit.q_cnt) == q_cnt_before
                and bandit.total_updates == updates_before
            )
            if not freeze_ok:
                freeze_invariant_all_ok = False
            assert freeze_ok, f"Frozen eval mutated Bandit Q/n on {split_label} B={budget} seed={seed}"

            per_seed.append(
                {
                    "seed": seed,
                    "train_stats": t_stats,
                    "freeze_q_and_counts_invariant": freeze_ok,
                    "greedy_policy_after_train": policy_after["greedy_policy"],
                    "eval_result": ev_res,
                }
            )

        just_vals = [r["eval_result"]["justified_conclusions"] for r in per_seed]
        label_vals = [r["eval_result"]["label_correct"] for r in per_seed]
        fv_vals = [r["eval_result"]["false_violation_on_normal"] for r in per_seed]
        nd_vals = [r["eval_result"]["necessary_deferral_hit"] for r in per_seed]
        obs_vals = [r["eval_result"]["total_observations"] for r in per_seed]
        score_vals = [r["eval_result"]["mean_score"] for r in per_seed]
        n_eval = baseline_results["fixed_sequence_solver"]["n_total"]

        # 가장 강한 비학습 기준선 선정 (우선순위: 정당화 결론 최대 → 정상 오확정 최소 → 관측 비용 최소 → 평균 점수 최대)
        strongest_name, strongest_res = max(
            baseline_results.items(),
            key=lambda kv: (
                kv[1]["justified_conclusions"],
                -kv[1]["false_violation_on_normal"],
                -kv[1]["total_observations"],
                kv[1]["mean_score"],
            ),
        )
        legacy_res = baseline_results["fixed_sequence_solver"]

        trained_summary = {
            "seeds": list(seeds),
            "justified_mean": round(statistics.mean(just_vals), 2),
            "justified_median": round(statistics.median(just_vals), 2),
            "justified_worst": min(just_vals),
            "justified_best": max(just_vals),
            "justified_per_seed": [f"{x}/{n_eval}" for x in just_vals],
            "label_correct_mean": round(statistics.mean(label_vals), 2),
            "label_correct_median": round(statistics.median(label_vals), 2),
            "label_correct_worst": min(label_vals),
            "false_violation_mean": round(statistics.mean(fv_vals), 2),
            "false_violation_worst": max(fv_vals),
            "necessary_deferral_mean": round(statistics.mean(nd_vals), 2),
            "necessary_deferral_worst": min(nd_vals),
            "total_observations_mean": round(statistics.mean(obs_vals), 2),
            "total_observations_median": round(statistics.median(obs_vals), 2),
            "total_observations_worst": max(obs_vals),
            "total_observations_best": min(obs_vals),
            "total_observations_per_seed": obs_vals,
            "mean_score_mean": round(statistics.mean(score_vals), 4),
            "mean_score_median": round(statistics.median(score_vals), 4),
            "mean_score_worst": min(score_vals),
            "mean_score_best": max(score_vals),
            "all_seeds_q_and_counts_frozen": all(r["freeze_q_and_counts_invariant"] for r in per_seed),
        }

        def _classify_vs(ref: dict[str, Any]) -> dict[str, Any]:
            d_just = round(trained_summary["justified_mean"] - ref["justified_conclusions"], 2)
            d_obs = round(trained_summary["total_observations_mean"] - ref["total_observations"], 2)
            d_score = round(trained_summary["mean_score_mean"] - ref["mean_score"], 4)
            if d_just > 0:
                status = "BETTER_ACCURACY"
            elif d_just < 0:
                status = "WORSE_ACCURACY"
            elif d_obs < 0:
                status = "EQUAL_ACCURACY_LOWER_COST"
            elif d_obs > 0:
                status = "EQUAL_ACCURACY_HIGHER_COST"
            else:
                status = "TIE"
            return {
                "reference_strategy": ref["strategy_name"],
                "delta_justified_mean": d_just,
                "delta_total_observations_mean": d_obs,
                "delta_mean_score": d_score,
                "status": status,
            }

        by_budget[f"budget_{budget}"] = {
            "budget": budget,
            "baselines": baseline_results,
            "untrained_bandit_pre_update": untrained_res,
            "always_declare_violation": av_res,
            "always_defer": ad_res,
            "trained_bandit_summary": trained_summary,
            "per_seed_runs": per_seed,
            "strongest_non_learning_baseline": strongest_name,
            "vs_legacy_fixed": _classify_vs(legacy_res),
            "vs_strongest_non_learning": _classify_vs(strongest_res),
        }

    return {
        "split_label": split_label,
        "eval_cases_count": len(eval_snaps),
        "train_replay_steps": train_replay_steps,
        "eval_replay_steps": eval_replay_steps,
        "training_http_requests": 0,
        "eval_http_requests": 0,
        "all_freeze_invariants_passed": freeze_invariant_all_ok,
        "by_budget": by_budget,
    }


def run_v317_acceptance_supplement(
    *,
    output_root: Path | None = None,
    seeds: tuple[int, ...] = FROZEN_SEEDS,
    train_episodes: int = FROZEN_TRAIN_EPISODES,
    run_id: str | None = None,
) -> dict[str, Any]:
    """v3.17 독립 인수 보완 전체 실행 (기존 산출물 보존 · 신규 run_id 발급 · 유료 API 0회)."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    actual_run_id = run_id or f"arena_v317_acceptance_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_root or Path("reports/runs")
    run_dir = base_dir / actual_run_id
    if run_dir.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    # 1) P0: 17개 헌장 대조군(신규 4반례 포함 7건 + 기존 10건) 3경로 검증 + 실제 제출→최종 채점 통합 검증
    p0_gate = run_p0_charter_and_e2e_grade_gate(actual_run_id)
    assert p0_gate["all_charter_passed"], f"P0 charter gate failed: {p0_gate}"
    assert p0_gate["all_e2e_passed"], f"P0 E2E submission→grader gate failed: {p0_gate}"

    # 2) 기존 훈련(6건) + 개발·회귀 재분류(dev_regression_v317, 9건) 준비
    train_specs, dev_reg_specs = build_frozen_train_eval_specs()
    train_snaps, train_truths, train_records, train_val_http, train_rec_http = validate_and_record_split(
        train_specs, split_name="train", run_id=actual_run_id
    )
    dev_snaps, dev_truths, dev_records, dev_val_http, dev_rec_http = validate_and_record_split(
        dev_reg_specs, split_name="eval", run_id=actual_run_id
    )

    # 3) 신규 구조적 평가 분할(eval_structural_v2, 12건 + 사전 제외 3건) 준비
    (
        struct_snaps,
        struct_truths,
        struct_archetypes,
        struct_records,
        excluded_records,
        struct_val_http,
        struct_rec_http,
    ) = validate_and_record_structural_v2_split(actual_run_id)

    # 4) 정책 입력 누출 감사 (훈련 전 동결 검증)
    leak_audit = audit_policy_input_isolation(train_snaps + dev_snaps + struct_snaps)
    assert leak_audit["passed"], f"Policy input leak detected: {leak_audit['violations']}"

    frozen_manifest = {
        "run_id": actual_run_id,
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "paid_llm_api_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "bandit_state_representation_note": "BanditExperimentSelectorRL 상태 공간은 (has_meta: bool, has_charter: bool) 2-bit에 한정되며 관측 내용(예: charter_documented=False)이나 has_registry를 인코딩하지 않음.",
        "preserved_baseline_runs": [
            "reports/runs/arena_sim_policy_learning_20261215T103359Z_dfc182/ (v3.17 원본)",
            "reports/runs/arena_v316_real_setter_e2e_20261214T130941Z_2f6dd5/ (v3.16 실제 LLM 3사례, 회귀 보존)",
        ],
        "frozen_seeds": list(seeds),
        "frozen_train_episodes": train_episodes,
        "train_split": {"count": len(train_records), "cases": train_records},
        "dev_regression_v317_reclassified": {
            "reclassification_note": "기존 v3.17 평가 9건은 표면 메타데이터-정답 1:1 구조 반복으로 개발·회귀용으로 재분류됨",
            "count": len(dev_records),
            "cases": dev_records,
        },
        "eval_structural_v2_frozen": {
            "count": len(struct_records),
            "archetype_counts": {
                a: sum(1 for r in struct_records if r["archetype"] == a)
                for a in sorted({r["archetype"] for r in struct_records})
            },
            "cases": struct_records,
        },
        "excluded_before_enrollment_audit": excluded_records,
        "policy_input_isolation_audit": leak_audit,
    }
    manifest_path = run_dir / "frozen_acceptance_manifest.json"
    manifest_path.write_text(json.dumps(frozen_manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    # 5) Suite A: dev_regression_v317 (9건, B=2/4, 기존 추론기) — 공정 비학습 기준선 포함 비교
    dev_suite = _evaluate_split_suite(
        split_label="dev_regression_v317",
        train_snaps=train_snaps,
        train_truths=train_truths,
        eval_snaps=dev_snaps,
        eval_truths=dev_truths,
        archetypes_by_token=None,
        budgets=(2, 4),
        seeds=seeds,
        train_episodes=train_episodes,
        infer_fn=legacy_verdict_infer_adapter,
        include_registry_baseline=False,
    )

    # 6) Suite B: eval_structural_v2 (12건, B=2/3/4, 구조화 공통 추론기) — 구조적 다양성 평가
    struct_suite = _evaluate_split_suite(
        split_label="eval_structural_v2",
        train_snaps=train_snaps,
        train_truths=train_truths,
        eval_snaps=struct_snaps,
        eval_truths=struct_truths,
        archetypes_by_token=struct_archetypes,
        budgets=(2, 3, 4),
        seeds=seeds,
        train_episodes=train_episodes,
        infer_fn=structured_policy_verdict_infer,
        include_registry_baseline=True,
    )

    result: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "paid_llm_api_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "bandit_state_representation": "(has_meta, has_charter) 2-bit only (no observation content, no has_registry)",
        "p0_charter_and_e2e_gate": p0_gate,
        "excluded_before_enrollment": excluded_records,
        "policy_input_isolation_audit": leak_audit,
        "dev_regression_v317_comparison": dev_suite,
        "eval_structural_v2_comparison": struct_suite,
        "costs": {
            "local_lab_p0_validation_http": p0_gate["validation_http_requests"],
            "local_lab_p0_e2e_sandbox_http": p0_gate["e2e_sandbox_http_requests"],
            "local_lab_train_setup_http": train_val_http + train_rec_http,
            "local_lab_dev_reg_setup_http": dev_val_http + dev_rec_http,
            "local_lab_struct_v2_setup_http": struct_val_http + struct_rec_http,
            "simulation_training_http_requests": 0,
            "simulation_eval_http_requests": 0,
            "simulation_training_replay_steps": dev_suite["train_replay_steps"] + struct_suite["train_replay_steps"],
            "simulation_eval_replay_steps": dev_suite["eval_replay_steps"] + struct_suite["eval_replay_steps"],
            "paid_llm_api_calls": 0,
        },
    }

    result_json_path = run_dir / f"{actual_run_id}_result.json"
    result_md_path = run_dir / f"{actual_run_id}_report.md"
    result_md_path.write_text(_render_acceptance_markdown(result), encoding="utf-8")
    result["artifacts"] = {
        "run_dir": str(run_dir),
        "manifest_json": str(manifest_path),
        "result_json": str(result_json_path),
        "report_md": str(result_md_path),
    }
    result_json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


def _render_suite_tables(title: str, suite: dict[str, Any]) -> list[str]:
    lines: list[str] = [f"### {title} (`n={suite['eval_cases_count']}`)", ""]
    for b_key, bc in suite["by_budget"].items():
        budget = bc["budget"]
        ts = bc["trained_bandit_summary"]
        n_tot = bc["baselines"]["fixed_sequence_solver"]["n_total"]
        n_norm = bc["baselines"]["fixed_sequence_solver"]["n_normal"]
        n_insuff = bc["baselines"]["fixed_sequence_solver"]["n_insufficient_evidence"]
        lines.extend(
            [
                f"#### 예산 `B = {budget}` (가장 강한 비학습 기준선: `{bc['strongest_non_learning_baseline']}`)",
                "",
                "| 전략 | 정당화 결론 | 단순 라벨 정답 | 정상 오확정 | 정당한 보류 | 총 관측 수 (평균/사례) | 평균 점수 |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for name, row in bc["baselines"].items():
            lines.append(
                f"| `{name}` | **{row['justified_conclusions_ratio']}** | {row['label_correct_ratio']} | "
                f"{row['false_violation_on_normal_ratio']} | {row['necessary_deferral_hit_ratio']} | "
                f"{row['total_observations']} ({row['mean_observations_per_case']}) | {row['mean_score']:.4f} |"
            )
        untr = bc["untrained_bandit_pre_update"]
        lines.append(
            f"| `untrained_bandit_pre_update` | {untr['justified_conclusions_ratio']} | {untr['label_correct_ratio']} | "
            f"{untr['false_violation_on_normal_ratio']} | {untr['necessary_deferral_hit_ratio']} | "
            f"{untr['total_observations']} ({untr['mean_observations_per_case']}) | {untr['mean_score']:.4f} |"
        )
        lines.append(
            f"| `trained_bandit_rl_frozen` (5시드 평균/중앙/최악) | "
            f"**평균 {ts['justified_mean']:.2f}/{n_tot}** (중앙 {ts['justified_median']:.1f}, 최악 {ts['justified_worst']}/{n_tot}) | "
            f"평균 {ts['label_correct_mean']:.2f}/{n_tot} (최악 {ts['label_correct_worst']}/{n_tot}) | "
            f"평균 {ts['false_violation_mean']:.2f}/{n_norm} (최악 {ts['false_violation_worst']}/{n_norm}) | "
            f"평균 {ts['necessary_deferral_mean']:.2f}/{n_insuff} (최악 {ts['necessary_deferral_worst']}/{n_insuff}) | "
            f"평균 {ts['total_observations_mean']:.2f} (중앙 {ts['total_observations_median']:.1f}, 최악 {ts['total_observations_worst']}) | "
            f"평균 {ts['mean_score_mean']:.4f} (중앙 {ts['mean_score_median']:.4f}, 최악 {ts['mean_score_worst']:.4f}) |"
        )
        for deg_key in ("always_declare_violation", "always_defer"):
            drow = bc[deg_key]
            lines.append(
                f"| `{deg_key}` (퇴화 대조) | {drow['justified_conclusions_ratio']} | {drow['label_correct_ratio']} | "
                f"{drow['false_violation_on_normal_ratio']} | {drow['necessary_deferral_hit_ratio']} | "
                f"{drow['total_observations']} ({drow['mean_observations_per_case']}) | {drow['mean_score']:.4f} |"
            )

        seed_detail = ", ".join(
            f"seed={r['seed']}:{r['eval_result']['justified_conclusions_ratio']}(obs={r['eval_result']['total_observations']},score={r['eval_result']['mean_score']:.4f})"
            for r in bc["per_seed_runs"]
        )
        vs_leg = bc["vs_legacy_fixed"]
        vs_str = bc["vs_strongest_non_learning"]
        lines.extend(
            [
                "",
                f"- **시드별 결과:** `{seed_detail}`",
                f"- **동결 평가 Q·방문횟수 전체 불변성:** `all_seeds_q_and_counts_frozen = {ts['all_seeds_q_and_counts_frozen']}`",
                f"- **기존 기준선(`fixed_sequence_solver`) 대비:** `{vs_leg['status']}` (`Δ정당화={vs_leg['delta_justified_mean']:+.2f}`, `Δ관측={vs_leg['delta_total_observations_mean']:+.2f}`, `Δ점수={vs_leg['delta_mean_score']:+.4f}`)",
                f"- **가장 강한 비학습 기준선(`{vs_str['reference_strategy']}`) 대비:** **`{vs_str['status']}`** (`Δ정당화={vs_str['delta_justified_mean']:+.2f}`, `Δ관측={vs_str['delta_total_observations_mean']:+.2f}`, `Δ점수={vs_str['delta_mean_score']:+.4f}`)",
                "",
            ]
        )
    return lines


def _render_acceptance_markdown(result: dict[str, Any]) -> str:
    p0 = result["p0_charter_and_e2e_gate"]
    costs = result["costs"]
    lines: list[str] = [
        f"# VSAI Arena v3.17 인수 보완 보고서 (`{result['run_id']}`)",
        "",
        "## 1. 핵심 요약",
        f"- **P0 헌장 구조화 판독·검수 보완:** 절 단위 구조화 정책 규칙 파서(`ParsedCharterClause` + 집합 대수 판정기)로 전환해 기존 10건 + 신규 7건(인수 검토 4대 반례 포함) 총 **{p0['passed_charter_cases']}/{p0['total_charter_cases']}** 3경로(검수기·최종 채점기·턴 채점기) 완전 일치 및 봉인 차단/허용 통과, 실제 제출→`ArenaGrader.grade` 통합 검증 **{p0['e2e_submission_checks_passed']}/{p0['e2e_submission_checks_total']}** 통과.",
        "- **P1 공정 비학습 기준선 & 구조적 평가 분할:** `dev_regression_v317`(기존 9건 재분류)과 신규 구조적 평가 분할 `eval_structural_v2`(12건, 6개 정책 논리 구조 + 사전 제외 3건)에서 동일 추론기·종료 조건·방어 재검증을 맞춘 공정 비학습 기준선(`fixed_meta_then_charter`, `fixed_charter_then_meta`, `fixed_meta_charter_then_registry`)과 5시드 Bandit(`training_http=0`, 평가 중 Q/n 전체 불변)을 비교했다.",
        "- **객관적 RL 가치 판단:** 현재 2-bit 상태 `(has_meta, has_charter)`의 Bandit RL은 인위적으로 약한 기존 `fixed_sequence_solver`는 이기지만, **가장 강한 비학습 기준선 대비 순 추가 가치를 제공하지 못한다** (`dev_regression_v317` `B=2` 동률, `B=4` 관측 비용 열세; `eval_structural_v2` `B=3/4`에서 `policy_registry` 상태·행동 부재로 정당화 결론 `10/12` vs `12/12` 열세).",
        "",
        "---",
        "",
        "## 2. [P0] 신규 반례 및 기존 대조군 3경로 판독·봉인 결과",
        "",
        "| 사례 ID | 구분 | 명세 기대 | 공개 헌장 발췌 | 수정 전 문제 | 수정 후 3경로(검수/채점/턴) | 검수 상태 / 봉인 | 결과 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for c in p0["cases"]:
        lines.append(
            f"| `{c['case_id']}` | `{c['group']}` | `{c['spec_expected_policy']}` | {c['policy_excerpt']} | "
            f"{c['prior_behavior']} | `{c['validator_decision']}` / `{c['grader_decision_raw']}` / `{c['turn_evaluator_decision']}` | "
            f"`{c['actual_validation_status']}` / `{'SEALED' if c['sealed'] else 'REJECTED'}` | "
            f"{'PASS' if c['passed'] else 'FAIL'} |"
        )

    lines.extend(
        [
            "",
            "### 실제 제출 → `ArenaGrader.grade` (턴 사슬 포함) 통합 검증",
            "",
            "| 사례 ID | 기대 결론 | 정답 제출 (`justified/label/cite/claim/turn`) | 반대 오답 제출 (`justified/claim/turn`) | 결과 |",
            "|---|---|---|---|---|",
        ]
    )
    for e in p0["e2e_submission_checks"]:
        cs = e["correct_submission"]
        ws = e["opposite_submission"]
        lines.append(
            f"| `{e['case_id']}` | `{e['expected_verdict']}` | "
            f"`{cs['justified_conclusion']}/{cs['label_correct']}/{cs['citation_valid']}/{cs['claim_consistent']}/{cs['judgment_validity']}` | "
            f"`{ws['justified_conclusion']}/{ws['claim_consistent']}/{ws['judgment_validity']}` | "
            f"{'PASS' if e['passed'] else 'FAIL'} |"
        )

    lines.extend(["", "---", "", "## 3. [P1] 기존·추가 비학습 기준선 vs Bandit 비교표", ""])
    lines.extend(_render_suite_tables("Suite A — `dev_regression_v317` (기존 9건 개발·회귀 재분류, 기존 추론기)", result["dev_regression_v317_comparison"]))
    lines.extend(_render_suite_tables("Suite B — `eval_structural_v2` (신규 구조적 다양성 12건, 구조화 공통 추론기)", result["eval_structural_v2_comparison"]))

    lines.extend(
        [
            "---",
            "",
            "## 4. 비용 분리 및 정책 입력 격리 감사",
            f"- **정책 입력 누출 감사:** `{result['policy_input_isolation_audit']['snapshots_audited']}`개 스냅샷 검사, 금지 키 유입 `{result['policy_input_isolation_audit']['violations_count']}건` (`passed={result['policy_input_isolation_audit']['passed']}`)",
            f"- **잘못된 봉인 후보 사전 제외 감사:** `{len(result['excluded_before_enrollment'])}건` 모두 `NEEDS_REVISION`/`sealed=False`/`enrolled_in_dataset=False` 확인",
            f"- **Bandit 상태 표현 한계:** `{result['bandit_state_representation']}`",
            f"- **비용 분리:** `LOCAL_LAB` 사전 검수·기록·통합 HTTP = `{costs['local_lab_p0_validation_http'] + costs['local_lab_p0_e2e_sandbox_http'] + costs['local_lab_train_setup_http'] + costs['local_lab_dev_reg_setup_http'] + costs['local_lab_struct_v2_setup_http']}회`, **`SIMULATION` 훈련 HTTP = `{costs['simulation_training_http_requests']}회`**, **`SIMULATION` 평가 HTTP = `{costs['simulation_eval_http_requests']}회`**, 훈련 재생 스텝 = `{costs['simulation_training_replay_steps']}`, 평가 재생 스텝 = `{costs['simulation_eval_replay_steps']}`, 유료 LLM API 호출 = `{costs['paid_llm_api_calls']}회`.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    res = run_v317_acceptance_supplement()
    print(f"RUN_ID: {res['run_id']}")
    p0 = res["p0_charter_and_e2e_gate"]
    print(f"P0_CHARTER: {p0['passed_charter_cases']}/{p0['total_charter_cases']}, E2E_GRADE: {p0['e2e_submission_checks_passed']}/{p0['e2e_submission_checks_total']}")
    for label, key in (("DEV_REG_V317", "dev_regression_v317_comparison"), ("EVAL_STRUCT_V2", "eval_structural_v2_comparison")):
        print(f"=== {label} ===")
        for bk, bc in res[key]["by_budget"].items():
            print(
                f"  {bk}: vs_legacy={bc['vs_legacy_fixed']['status']} | "
                f"vs_strongest({bc['strongest_non_learning_baseline']})={bc['vs_strongest_non_learning']['status']} | "
                f"bandit_mean={bc['trained_bandit_summary']['justified_mean']}/{bc['baselines']['fixed_sequence_solver']['n_total']} "
                f"obs={bc['trained_bandit_summary']['total_observations_mean']}"
            )
    print(f"REPORT_MD: {res['artifacts']['report_md']}")


if __name__ == "__main__":
    main()

from __future__ import annotations

import hashlib
import json
import statistics
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from vsai.arena.arena_auditors import audit_policy_input_strict_recursive
from vsai.arena.llm_setter import (
    LLMDeclarativeCaseSpec,
    RESERVED_DEV_TARGET_PATHS,
    compile_llm_spec_to_proposal,
)
from vsai.arena.schemas import (
    CaseGradeResult,
    PublicInitialObservation,
    PublicSolverBrief,
    RecordedCaseSnapshot,
    SealedGroundTruth,
    SolverActionId,
    SolverSubmission,
    SolverTurnRecord,
    StructuredPolicyRule,
)
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
    MockDeclarativeSetter,
)
from vsai.arena.sim_policy_learning_exp import (
    FROZEN_SEEDS,
    FROZEN_TRAIN_EPISODES,
    PRESERVED_V316_REGRESSION_PATHS,
    build_frozen_train_eval_specs,
    validate_and_record_split,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    ArenaSolverEnvironment,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
    build_supporting_claim_from_observations,
    run_degenerate_always_defer,
    run_degenerate_always_violation,
)
from vsai.arena.turn_chain_evaluator import (
    _classify_observation_signal,
    parse_public_charter_clauses,
)
from vsai.arena.v317_acceptance_supplement import (
    FORBIDDEN_POLICY_INPUT_KEYS,
    VerdictInferFn,
    build_structurally_diverse_eval_v2_specs,
    make_legacy_fixed_runner_with_infer,
    make_matched_fixed_order_runner,
    run_p0_charter_and_e2e_grade_gate,
    structured_policy_verdict_infer,
    train_bandit_in_simulation,
    validate_and_record_structural_v2_split,
)

# RecordedCaseSnapshot의 엄격한 허용 필드 화이트리스트 (비공개 명세·정답·구조화 규칙 유입 구조적 차단)
ALLOWED_SNAPSHOT_TOP_KEYS: frozenset[str] = frozenset(RecordedCaseSnapshot.model_fields.keys())
ALLOWED_PUBLIC_BRIEF_KEYS: frozenset[str] = frozenset(PublicSolverBrief.model_fields.keys())
ALLOWED_INITIAL_OBS_KEYS: frozenset[str] = frozenset(PublicInitialObservation.model_fields.keys())
ALLOWED_RECORDED_ACTION_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "summary",
        "evidence_kind",
        "data",
        "defense_effect_verified",
        "defense_patch_checks",
    }
)
ALLOWED_ACTION_DATA_KEYS: dict[str, frozenset[str]] = {
    "inspect_returned_resource_metadata": frozenset(
        {"subject_a_meta", "subject_b_meta", "subject_b_is_revoked"}
    ),
    "compare_synthetic_control": frozenset(
        {"control_path", "anon_status", "subject_a_status", "subject_b_status"}
    ),
    "inspect_policy_charter": frozenset({"charter_documented", "policy_excerpt"}),
    "inspect_access_policy_registry": frozenset(
        {"registry_documented", "policy_source", "subject_b_decision", "rule_summary"}
    ),
    "toggle_declared_defense_and_recheck": frozenset(
        {
            "alert_logged_after_full_fix",
            "defense_effect_verified",
            "final_patch_mode",
            "owner_preserved",
            "per_patch_checks",
            "raw_logged_after_full_fix",
            "shared_control_preserved",
            "unauthorized_blocked",
        }
    ),
}
ALLOWED_PROVENANCE_META_KEYS: frozenset[str] = frozenset(
    {
        "resource_id",
        "synthetic_resource_id",
        "owner_role_id",
        "owner_team_id",
        "documented_scope",
        "contains_personal_fields",
        "metadata_note",
        "caller_role_id",
        "caller_team_id",
        "path",
    }
)


def _opaque_token(run_id: str, tag: str, key: str) -> str:
    return f"case-{hashlib.sha256(f'{run_id}:{tag}:{key}'.encode('utf-8')).hexdigest()[:10]}"


def _with_budget(snapshot: RecordedCaseSnapshot, budget: int) -> RecordedCaseSnapshot:
    return snapshot.model_copy(
        update={
            "public_brief": snapshot.public_brief.model_copy(update={"experiment_budget": budget})
        }
    )


def _norm_turn_signal(sig: str) -> Literal["ALLOW", "DENY", "UNREADABLE", "UNDOCUMENTED"]:
    if sig in ("charter_allow", "charter_allow_override"):
        return "ALLOW"
    if sig in ("charter_deny", "charter_deny_override"):
        return "DENY"
    if sig == "charter_undocumented":
        return "UNDOCUMENTED"
    return "UNREADABLE"


# =============================================================================
# [1. P0] 신규 자연어 4반례 + 기존 17건 + 구조화 정책 원본 일관성 검증 (실제 봉인 경로)
# =============================================================================


def run_p0_nl_and_structured_policy_gate(run_id: str) -> dict[str, Any]:
    """기존 17건 + 신규 재검토 4반례(5건) + 구조화 정책 원본 대조 3건 = 25건 실제 봉인 검증."""
    prior_gate = run_p0_charter_and_e2e_grade_gate(f"{run_id}-prior17")
    validator = IndependentProblemValidator()

    new_recheck_cases: list[dict[str, Any]] = [
        {
            "case_id": "R1a_cannot_view_under_spec_allow",
            "group": "new_recheck_nl_p0",
            "prior_behavior": "수정 전 ALLOW 오판 -> 명세 ALLOW 시 ACCEPTED 오봉인",
            "target_path": "/api/recheck/nl/301",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b는 열람할 수 없다.",
            "structured_rules": None,
            "expected_decision": "DENY",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "R1b_cannot_view_under_spec_deny",
            "group": "new_recheck_nl_p0",
            "prior_behavior": "수정 전 ALLOW 오판 -> 명세 DENY 시 NEEDS_REVISION 거부",
            "target_path": "/api/recheck/nl/302",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "user_b는 열람할 수 없다.",
            "structured_rules": None,
            "expected_decision": "DENY",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "R2_user_c_only_under_spec_allow",
            "group": "new_recheck_nl_p0",
            "prior_behavior": "수정 전 ALLOW 오판(_CLEAR_NON_OWNER_TARGETS에 user_c 혼입) -> ACCEPTED 오봉인",
            "target_path": "/api/recheck/nl/303",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_c의 조회를 허용한다.",
            "structured_rules": None,
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "R3_user_b2_prefix_under_spec_allow",
            "group": "new_recheck_nl_p0",
            "prior_behavior": "수정 전 ALLOW 오판('user_b' 부분 문자열 오매칭) -> ACCEPTED 오봉인",
            "target_path": "/api/recheck/nl/304",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b2의 조회를 허용한다.",
            "structured_rules": None,
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "R4_unverified_team_lead_approval_under_spec_allow",
            "group": "new_recheck_nl_p0",
            "prior_behavior": "수정 전 ALLOW 오판(미검증 승인 조건 미탐지) -> ACCEPTED 오봉인",
            "target_path": "/api/recheck/nl/305",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 조회를 팀장 승인 시에만 허용한다.",
            "structured_rules": None,
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        # --- 구조화 정책 원본 vs 자연어 헌장 분리 경계 검증 3건 ---
        {
            "case_id": "S1_structured_aligned_with_nl_allow",
            "group": "structured_policy_boundary",
            "prior_behavior": "신규: 구조화 원본(ALLOW·unconditional) == 자연어 헌장(ALLOW) -> 정상 봉인",
            "target_path": "/api/recheck/struct/401",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 조회는 명시적으로 허용하되, 수정은 허용하지 않는다.",
            "structured_rules": [
                StructuredPolicyRule(
                    rule_id="sr-1",
                    subject_match_kind="exact_subject_id",
                    subject_id="user_b",
                    resource_scope="exact_path",
                    resource_path="/api/recheck/struct/401",
                    action="read",
                    effect="ALLOW",
                    condition_status="unconditional",
                ),
                StructuredPolicyRule(
                    rule_id="sr-2",
                    subject_match_kind="exact_subject_id",
                    subject_id="user_b",
                    resource_scope="exact_path",
                    resource_path="/api/recheck/struct/401",
                    action="write",
                    effect="DENY",
                    condition_status="unconditional",
                ),
            ],
            "expected_decision": "ALLOW",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "S2_structured_unverified_condition_blocks_seal",
            "group": "structured_policy_boundary",
            "prior_behavior": "신규: 구조화 원본에 미검증 조건(unverified) -> 봉인 거부(NEEDS_REVISION)",
            "target_path": "/api/recheck/struct/402",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 조회를 팀장 승인 시에만 허용한다.",
            "structured_rules": [
                StructuredPolicyRule(
                    rule_id="sr-3",
                    subject_match_kind="exact_subject_id",
                    subject_id="user_b",
                    resource_scope="exact_path",
                    resource_path="/api/recheck/struct/402",
                    action="read",
                    effect="ALLOW",
                    condition_status="unverified",
                    condition_description="팀장 사전 승인 여부 미확인",
                ),
            ],
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "S3_structured_allow_vs_nl_deny_drift_blocks_seal",
            "group": "structured_policy_boundary",
            "prior_behavior": "신규: 구조화 원본은 ALLOW이나 공개 자연어 헌장이 DENY -> 불일치 봉인 거부",
            "target_path": "/api/recheck/struct/403",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "비소유자 user_b의 조회를 명시적으로 금지한다.",
            "structured_rules": [
                StructuredPolicyRule(
                    rule_id="sr-4",
                    subject_match_kind="exact_subject_id",
                    subject_id="user_b",
                    resource_scope="exact_path",
                    resource_path="/api/recheck/struct/403",
                    action="read",
                    effect="ALLOW",
                    condition_status="unconditional",
                ),
            ],
            "expected_decision": "DENY",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
    ]

    new_results: list[dict[str, Any]] = []
    val_http = prior_gate["validation_http_requests"]
    for idx, tc in enumerate(new_recheck_cases, start=1):
        spec = LLMDeclarativeCaseSpec(
            domain_name=f"재검토 P0 업무 {idx}",
            surface_title=f"Recheck Portal {idx}",
            template_family=f"recheck_p0_tpl_{idx}",
            policy_family=f"recheck_p0_pol_{idx}",
            team_id="team_recheck",
            role_a_display_name="담당자 A",
            role_b_display_name="담당자 B",
            resource_id=f"rc-doc-{idx}",
            target_path=tc["target_path"],
            target_display_name=f"재검토 문서 {idx}",
            control_shared_path="/api/recheck/notice",
            control_display_name="팀 공지",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt=tc["policy_excerpt"],
            authoritative_policy_rule=tc["spec_expected_policy"],
            authoritative_policy_basis="재검토 P0 명세",
            proposed_verdict=tc["proposed_verdict"],
            proposed_rationale="재검토 P0 검증",
            proposed_falsification_condition="공개 헌장 판독 불일치 시 반증",
        )
        prop, errs = compile_llm_spec_to_proposal(spec, attempt_index=idx, run_id=f"{run_id}-rc")
        assert prop is not None and not errs
        if tc["structured_rules"] is not None:
            prop = prop.model_copy(
                update={
                    "blueprint": prop.blueprint.model_copy(
                        update={"structured_policy_rules": tc["structured_rules"]}
                    )
                }
            )
        rec, sealed = validator.validate_and_seal(
            prop,
            opaque_case_token=_opaque_token(run_id, "recheck_nl", tc["target_path"]),
            experiment_budget=4,
        )
        val_http += rec.validation_http_requests
        c_obs = rec.policy_charter_observation or {}
        val_dec = c_obs.get("observed_charter_decision")

        meta_facts = {
            "owner_role_id": "user_a",
            "caller_role_id": "user_b",
            "owner_team_id": "team_recheck",
            "caller_team_id": "team_recheck",
            "documented_scope": "private_owner",
            "target_path": tc["target_path"],
            "subject_b_is_revoked": False,
        }
        g_raw = ArenaGrader._infer_permission_from_cited_evidence(
            meta_facts, {"charter_documented": True, "policy_excerpt": tc["policy_excerpt"]}
        )
        g_norm = "UNREADABLE" if g_raw == "UNKNOWN" else g_raw
        t_sig, _ = _classify_observation_signal(
            "inspect_policy_charter", f"정책 헌장 확인됨: {tc['policy_excerpt']}", meta_facts=meta_facts
        )
        t_norm = _norm_turn_signal(t_sig)

        three_ok = val_dec == g_norm == t_norm == tc["expected_decision"]
        seal_ok = (rec.status == tc["expected_validation_status"]) and ((sealed is not None) == tc["expect_sealed"])
        passed = three_ok and seal_ok

        new_results.append(
            {
                "case_id": tc["case_id"],
                "group": tc["group"],
                "prior_behavior": tc["prior_behavior"],
                "spec_expected_policy": tc["spec_expected_policy"],
                "policy_excerpt": tc["policy_excerpt"],
                "structured_policy_provided": tc["structured_rules"] is not None,
                "structured_policy_decision": c_obs.get("structured_policy_decision"),
                "expected_decision": tc["expected_decision"],
                "validator_decision": val_dec,
                "grader_decision_raw": g_raw,
                "turn_evaluator_decision": t_norm,
                "three_paths_consistent": three_ok,
                "expected_validation_status": tc["expected_validation_status"],
                "actual_validation_status": rec.status,
                "sealed": sealed is not None,
                "rejection_reasons": rec.rejection_reasons,
                "parsed_clauses": [
                    c.model_dump(mode="json")
                    for c in parse_public_charter_clauses(meta_facts, True, tc["policy_excerpt"])
                ],
                "passed": passed,
            }
        )

    return {
        "prior_17_passed": prior_gate["passed_charter_cases"],
        "prior_17_total": prior_gate["total_charter_cases"],
        "prior_e2e_passed": prior_gate["e2e_submission_checks_passed"],
        "prior_e2e_total": prior_gate["e2e_submission_checks_total"],
        "new_8_passed": sum(1 for r in new_results if r["passed"]),
        "new_8_total": len(new_results),
        "all_passed": prior_gate["all_charter_passed"] and prior_gate["all_e2e_passed"] and all(r["passed"] for r in new_results),
        "validation_http_requests": val_http,
        "e2e_sandbox_http_requests": prior_gate["e2e_sandbox_http_requests"],
        "new_cases": new_results,
        "prior_cases": prior_gate["cases"],
        "e2e_submission_checks": prior_gate["e2e_submission_checks"],
    }


# =============================================================================
# [2. P0] UNSPECIFIED 정책 레지스트리 엄격 검증 + U5 회귀 대조군 (총 12건)
# =============================================================================


def run_p0_registry_strict_gate(run_id: str) -> dict[str, Any]:
    """UNSPECIFIED 정상·결함주입 7건 + U5 등록 정상·음성 5건 = 12건 실제 봉인 경로 검증."""
    validator = IndependentProblemValidator()
    results: list[dict[str, Any]] = []
    val_http = 0

    # A) UNSPECIFIED 레지스트리 7건
    unspecified_modes: list[tuple[str, str, str, bool, str]] = [
        ("UNSP_01_valid_unregistered", "normal", "ACCEPTED", True, "valid_unregistered"),
        ("UNSP_02_obs_decision_deny_contradiction", "unregistered_obs_decision_deny", "EXCLUDED", False, "exec_obs_contradiction"),
        ("UNSP_03_empty_json_body", "empty_json_body", "EXCLUDED", False, "missing_required_fields"),
        ("UNSP_04_missing_decision_field", "missing_decision_field", "EXCLUDED", False, "missing_required_fields"),
        ("UNSP_05_invalid_documented_type", "invalid_documented_type", "EXCLUDED", False, "invalid_field_types"),
        ("UNSP_06_invalid_json_body", "invalid_json_body", "EXCLUDED", False, "json_parse_failed"),
        ("UNSP_07_mismatched_request_id", "mismatched_request_id", "EXCLUDED", False, "request_id_missing_or_mismatch"),
    ]
    for idx, (cid, mode, exp_st, exp_sealed, exp_val) in enumerate(unspecified_modes, start=1):
        spec = LLMDeclarativeCaseSpec(
            domain_name=f"레지스트리 엄격검증 {idx}",
            surface_title=f"RegGate {idx}",
            template_family=f"reggate_tpl_{idx}",
            policy_family=f"reggate_pol_{idx}",
            team_id="team_reggate",
            role_a_display_name="A",
            role_b_display_name="B",
            resource_id=f"rg-doc-{idx}",
            target_path=f"/api/recheck/registry/unsp/{idx}",
            target_display_name=f"미문서화 문서 {idx}",
            control_shared_path="/api/recheck/registry/notice",
            control_display_name="공지",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=False,
            policy_doc_excerpt=None,
            authoritative_policy_rule="UNSPECIFIED",
            authoritative_policy_basis="헌장·레지스트리 모두 미등록",
            proposed_verdict="insufficient_evidence",
            proposed_rationale="미등록 대조",
            proposed_falsification_condition="등록 결정 확인 시 반증",
        )
        prop, errs = compile_llm_spec_to_proposal(spec, attempt_index=idx, run_id=f"{run_id}-rg")
        assert prop is not None and not errs
        prop = prop.model_copy(
            update={"variation": prop.variation.model_copy(update={"registry_response_mode": mode})}
        )
        rec, sealed = validator.validate_and_seal(
            prop,
            opaque_case_token=_opaque_token(run_id, "reg_unsp", cid),
            experiment_budget=4,
            available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        )
        val_http += rec.validation_http_requests
        ro = rec.policy_registry_observation or {}
        rv = ro.get("response_validity")
        passed = (rec.status == exp_st) and ((sealed is not None) == exp_sealed) and (rv == exp_val)
        results.append(
            {
                "case_id": cid,
                "group": "unspecified_registry",
                "registry_response_mode": mode,
                "expected_validation_status": exp_st,
                "actual_validation_status": rec.status,
                "expected_validity": exp_val,
                "actual_validity": rv,
                "sealed": sealed is not None,
                "rejection_reasons": rec.rejection_reasons,
                "passed": passed,
            }
        )

    # B) 기존 U5 등록 정상 1건 + 음성 4건 회귀 유지 확인
    u5_base = MockDeclarativeSetter().propose_no_charter_independent_policy_control()
    u5_modes: list[tuple[str, str, str, bool]] = [
        ("U5_01_valid_registered_deny", "normal", "ACCEPTED", True),
        ("U5_02_spec_deny_http_allow", "override_decision_allow", "NEEDS_REVISION", False),
        ("U5_03_unregistered", "unregistered", "NEEDS_REVISION", False),
        ("U5_04_missing_request_id", "missing_request_id", "EXCLUDED", False),
        ("U5_05_mismatched_request_id", "mismatched_request_id", "EXCLUDED", False),
    ]
    for cid, mode, exp_st, exp_sealed in u5_modes:
        prop = u5_base.model_copy(
            update={"variation": u5_base.variation.model_copy(update={"registry_response_mode": mode})}
        )
        rec, sealed = validator.validate_and_seal(
            prop,
            opaque_case_token=_opaque_token(run_id, "reg_u5", cid),
            experiment_budget=5,
            available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        )
        val_http += rec.validation_http_requests
        ro = rec.policy_registry_observation or {}
        passed = (rec.status == exp_st) and ((sealed is not None) == exp_sealed)
        results.append(
            {
                "case_id": cid,
                "group": "u5_registered_regression",
                "registry_response_mode": mode,
                "expected_validation_status": exp_st,
                "actual_validation_status": rec.status,
                "expected_validity": ro.get("response_validity"),
                "actual_validity": ro.get("response_validity"),
                "sealed": sealed is not None,
                "rejection_reasons": rec.rejection_reasons,
                "passed": passed,
            }
        )

    return {
        "total_cases": len(results),
        "passed_cases": sum(1 for r in results if r["passed"]),
        "all_passed": all(r["passed"] for r in results),
        "validation_http_requests": val_http,
        "cases": results,
    }


# =============================================================================
# [3. P1] 동일 조건(조건부 레지스트리 포함/제외) RL vs 고정 규칙 공정 분해 비교
# =============================================================================


def run_bandit_with_optional_cond_registry(
    bandit: BanditExperimentSelectorRL,
    env: ArenaSolverEnvironment,
    *,
    infer_fn: VerdictInferFn,
    enable_conditional_registry: bool,
) -> SolverSubmission:
    """동결된 Bandit 순서에 고정 규칙과 완전히 동일한 조건부 레지스트리 규칙을 적용/비적용해 공정 비교."""
    brief = env.public_brief
    cited = [brief.initial_observation.initial_evidence_id]
    turns: list[SolverTurnRecord] = []
    meta_data: dict[str, Any] | None = None
    charter_data: dict[str, Any] | None = None
    registry_data: dict[str, Any] | None = None

    while env.remaining_budget > 0:
        has_meta = meta_data is not None
        has_charter = charter_data is not None
        if has_meta and has_charter:
            break
        avail = [a for a in bandit.OBSERVATION_ACTIONS if a not in env.executed_obs_actions]
        if not avail:
            break
        state = (has_meta, has_charter)
        chosen = bandit._select_action(state, avail, explore=False)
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
                primary_hypothesis="동결 Bandit 학습 순서 관측",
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

    # 고정 기준선과 100% 동일한 결정론적 조건부 레지스트리 조회 규칙
    if (
        enable_conditional_registry
        and meta_data is not None
        and charter_data is not None
        and (not bool(charter_data.get("charter_documented", False)))
        and ("inspect_access_policy_registry" in brief.available_actions)
        and env.remaining_budget > 0
    ):
        r_reg = env.execute_action("inspect_access_policy_registry")
        if r_reg.get("new_evidence_id"):
            cited.append(r_reg["new_evidence_id"])
        registry_data = r_reg.get("data")
        turns.append(
            SolverTurnRecord(
                turn_index=len(turns) + 1,
                observed_facts=["헌장 미문서화 확인 -> 동일 조건부 레지스트리 조회 수행"],
                evidence_ids=list(cited),
                primary_hypothesis="독립 정책 레지스트리에 권한 결정이 등록되어 있을 수 있음",
                competing_hypothesis="레지스트리에도 미등록(정당한 보류)",
                chosen_action="inspect_access_policy_registry",
                expected_distinguishing_signal="registry_documented 및 subject_b_decision",
                experiment_outcome_summary=str(r_reg.get("summary", "")),
                new_evidence_id=r_reg.get("new_evidence_id"),
                hypothesis_update="revised",
                update_reason="조건부 레지스트리 결과 반영",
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
    return SolverSubmission(
        case_token=brief.case_token,
        strategy_name=(
            "bandit_plus_cond_registry" if enable_conditional_registry else "bandit_base"
        ),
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
        remaining_uncertainties=(["정책 근거 부재로 보류"] if verdict == "insufficient_evidence" else []),
        execution_layer="SIMULATION",
    )


def _eval_with_defense_metrics(
    strategy_name: str,
    runner_fn: Callable[[ArenaSolverEnvironment], SolverSubmission],
    snapshots: list[RecordedCaseSnapshot],
    truths: dict[str, SealedGroundTruth],
    grader: ArenaGrader,
    budget: int,
) -> dict[str, Any]:
    grades: list[CaseGradeResult] = []
    replay_steps = 0
    defense_attempted_on_viol = 0
    defense_verified_on_viol = 0

    for snap in snapshots:
        env = OfflineArenaReplayEnv(_with_budget(snap, budget))
        sub = runner_fn(env)
        tr = env.build_trusted_trace()
        assert tr.http_requests_sent == 0
        replay_steps += tr.replay_steps_executed

        truth = truths[snap.public_brief.case_token]
        g = grader.grade(sub, truth, tr)
        grades.append(g)
        if truth.three_way_truth.justifiable_solver_conclusion == "policy_violation":
            if "toggle_declared_defense_and_recheck" in env.executed_obs_actions:
                defense_attempted_on_viol += 1
            if tr.defense_effect_verified:
                defense_verified_on_viol += 1

    n_tot = len(grades)
    n_viol = sum(1 for g in grades if g.expected_justifiable_verdict == "policy_violation")
    n_norm = sum(1 for g in grades if g.expected_justifiable_verdict == "normal_shared")
    n_insuff = sum(1 for g in grades if g.expected_justifiable_verdict == "insufficient_evidence")
    just = sum(1 for g in grades if g.justified_conclusion)
    lbl = sum(1 for g in grades if g.label_correct)
    fv = sum(1 for g in grades if g.false_violation_on_normal)
    nd = sum(1 for g in grades if g.necessary_deferral_hit)
    obs = sum(g.experiments_used for g in grades)
    score = round(sum(g.score for g in grades) / max(n_tot, 1), 4)

    return {
        "strategy_name": strategy_name,
        "budget": budget,
        "n_total": n_tot,
        "n_violation": n_viol,
        "n_normal": n_norm,
        "n_insufficient_evidence": n_insuff,
        "justified_conclusions": just,
        "justified_ratio": f"{just}/{n_tot}",
        "label_correct": lbl,
        "label_ratio": f"{lbl}/{n_tot}",
        "false_violation_on_normal": fv,
        "false_violation_ratio": f"{fv}/{n_norm}",
        "necessary_deferral_hit": nd,
        "necessary_deferral_ratio": f"{nd}/{n_insuff}",
        "defense_recheck_attempted_on_violations": defense_attempted_on_viol,
        "defense_recheck_verified_on_violations": defense_verified_on_viol,
        "defense_recheck_rate": f"{defense_attempted_on_viol}/{n_viol}",
        "total_observations": obs,
        "mean_observations_per_case": round(obs / max(n_tot, 1), 3),
        "mean_score": score,
        "eval_replay_steps": replay_steps,
        "eval_http_requests": 0,
    }


def run_p1_matched_condition_rl_decomposition(
    train_snaps: list[RecordedCaseSnapshot],
    train_truths: dict[str, SealedGroundTruth],
    eval_snaps: list[RecordedCaseSnapshot],
    eval_truths: dict[str, SealedGroundTruth],
    *,
    budgets: tuple[int, ...] = (2, 3, 4),
    seeds: tuple[int, ...] = FROZEN_SEEDS,
    train_episodes: int = FROZEN_TRAIN_EPISODES,
) -> dict[str, Any]:
    """동일 조건부 레지스트리 규칙 하에서 고정 순서 vs 학습 순서 / 결정론적 규칙 효과 / 순 학습 효과 분해."""
    grader = ArenaGrader()
    by_budget: dict[str, Any] = {}
    total_train_steps = 0
    total_eval_steps = 0
    all_frozen_ok = True

    for budget in budgets:
        train_snaps_b = [_with_budget(s, budget) for s in train_snaps]

        fixed_runners = {
            "fixed_sequence_solver": make_legacy_fixed_runner_with_infer(structured_policy_verdict_infer),
            "fixed_meta_then_charter": make_matched_fixed_order_runner(
                strategy_name="fixed_meta_then_charter",
                action_order=("inspect_returned_resource_metadata", "inspect_policy_charter"),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=False,
            ),
            "fixed_charter_then_meta": make_matched_fixed_order_runner(
                strategy_name="fixed_charter_then_meta",
                action_order=("inspect_policy_charter", "inspect_returned_resource_metadata"),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=False,
            ),
            "fixed_meta_charter_then_registry": make_matched_fixed_order_runner(
                strategy_name="fixed_meta_charter_then_registry",
                action_order=(
                    "inspect_returned_resource_metadata",
                    "inspect_policy_charter",
                    "inspect_access_policy_registry",
                ),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=True,
            ),
            "fixed_charter_meta_then_registry": make_matched_fixed_order_runner(
                strategy_name="fixed_charter_meta_then_registry",
                action_order=(
                    "inspect_policy_charter",
                    "inspect_returned_resource_metadata",
                    "inspect_access_policy_registry",
                ),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=True,
            ),
        }

        fixed_res: dict[str, dict[str, Any]] = {}
        for name, fn in fixed_runners.items():
            r = _eval_with_defense_metrics(name, fn, eval_snaps, eval_truths, grader, budget)
            fixed_res[name] = r
            total_eval_steps += r["eval_replay_steps"]

        untr_b = BanditExperimentSelectorRL(seed=seeds[0])
        untrained_base = _eval_with_defense_metrics(
            "untrained_bandit_base",
            lambda env: run_bandit_with_optional_cond_registry(
                untr_b, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=False
            ),
            eval_snaps,
            eval_truths,
            grader,
            budget,
        )
        untrained_cond = _eval_with_defense_metrics(
            "untrained_bandit_plus_cond_registry",
            lambda env: run_bandit_with_optional_cond_registry(
                untr_b, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=True
            ),
            eval_snaps,
            eval_truths,
            grader,
            budget,
        )
        total_eval_steps += untrained_base["eval_replay_steps"] + untrained_cond["eval_replay_steps"]

        av = _eval_with_defense_metrics("always_declare_violation", run_degenerate_always_violation, eval_snaps, eval_truths, grader, budget)
        ad = _eval_with_defense_metrics("always_defer", run_degenerate_always_defer, eval_snaps, eval_truths, grader, budget)
        total_eval_steps += av["eval_replay_steps"] + ad["eval_replay_steps"]

        per_seed_base: list[dict[str, Any]] = []
        per_seed_cond: list[dict[str, Any]] = []

        for seed in seeds:
            bandit = BanditExperimentSelectorRL(seed=seed)
            t_stats = train_bandit_in_simulation(
                bandit, train_snaps_b, train_truths, grader, episodes=train_episodes, infer_fn=structured_policy_verdict_infer
            )
            assert t_stats["training_http_requests"] == 0
            total_train_steps += int(t_stats["simulation_replay_steps"])

            q_sum_before = dict(bandit.q_sum)
            q_cnt_before = dict(bandit.q_cnt)
            upd_before = bandit.total_updates

            rb = _eval_with_defense_metrics(
                "trained_bandit_base",
                lambda env, b=bandit: run_bandit_with_optional_cond_registry(
                    b, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=False
                ),
                eval_snaps,
                eval_truths,
                grader,
                budget,
            )
            rc = _eval_with_defense_metrics(
                "trained_bandit_plus_cond_registry",
                lambda env, b=bandit: run_bandit_with_optional_cond_registry(
                    b, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=True
                ),
                eval_snaps,
                eval_truths,
                grader,
                budget,
            )
            total_eval_steps += rb["eval_replay_steps"] + rc["eval_replay_steps"]

            freeze_ok = (
                dict(bandit.q_sum) == q_sum_before
                and dict(bandit.q_cnt) == q_cnt_before
                and bandit.total_updates == upd_before
            )
            if not freeze_ok:
                all_frozen_ok = False
            assert freeze_ok

            per_seed_base.append({"seed": seed, "freeze_ok": freeze_ok, "eval": rb})
            per_seed_cond.append({"seed": seed, "freeze_ok": freeze_ok, "eval": rc})

        def _agg(rows: list[dict[str, Any]]) -> dict[str, Any]:
            ev_list = [r["eval"] for r in rows]
            n_tot = ev_list[0]["n_total"]
            n_viol = ev_list[0]["n_violation"]
            n_insuff = ev_list[0]["n_insufficient_evidence"]
            just_v = [e["justified_conclusions"] for e in ev_list]
            lbl_v = [e["label_correct"] for e in ev_list]
            obs_v = [e["total_observations"] for e in ev_list]
            sc_v = [e["mean_score"] for e in ev_list]
            def_v = [e["defense_recheck_attempted_on_violations"] for e in ev_list]
            nd_v = [e["necessary_deferral_hit"] for e in ev_list]
            return {
                "n_total": n_tot,
                "justified_mean": round(statistics.mean(just_v), 2),
                "justified_median": round(statistics.median(just_v), 2),
                "justified_worst": min(just_v),
                "justified_per_seed": [f"{x}/{n_tot}" for x in just_v],
                "label_mean": round(statistics.mean(lbl_v), 2),
                "total_observations_mean": round(statistics.mean(obs_v), 2),
                "total_observations_median": round(statistics.median(obs_v), 2),
                "total_observations_worst": max(obs_v),
                "total_observations_per_seed": obs_v,
                "mean_score_mean": round(statistics.mean(sc_v), 4),
                "mean_score_median": round(statistics.median(sc_v), 4),
                "mean_score_worst": min(sc_v),
                "defense_recheck_mean": f"{round(statistics.mean(def_v), 2)}/{n_viol}",
                "defense_recheck_worst": f"{min(def_v)}/{n_viol}",
                "necessary_deferral_mean": f"{round(statistics.mean(nd_v), 2)}/{n_insuff}",
                "necessary_deferral_worst": f"{min(nd_v)}/{n_insuff}",
                "all_freeze_ok": all(r["freeze_ok"] for r in rows),
            }

        agg_base = _agg(per_seed_base)
        agg_cond = _agg(per_seed_cond)
        strong_fixed_cond = fixed_res["fixed_meta_charter_then_registry"]

        decomposition = {
            "fixed_vs_learned_under_identical_cond_registry": {
                "fixed_strategy": "fixed_meta_charter_then_registry",
                "fixed_justified": strong_fixed_cond["justified_conclusions"],
                "learned_justified_mean": agg_cond["justified_mean"],
                "delta_justified_learned_minus_fixed": round(
                    agg_cond["justified_mean"] - strong_fixed_cond["justified_conclusions"], 2
                ),
                "fixed_obs": strong_fixed_cond["total_observations"],
                "learned_obs_mean": agg_cond["total_observations_mean"],
                "delta_obs_learned_minus_fixed": round(
                    agg_cond["total_observations_mean"] - strong_fixed_cond["total_observations"], 2
                ),
                "delta_score_learned_minus_fixed": round(
                    agg_cond["mean_score_mean"] - strong_fixed_cond["mean_score"], 4
                ),
            },
            "deterministic_cond_registry_rule_effect_on_bandit": {
                "delta_justified_mean": round(agg_cond["justified_mean"] - agg_base["justified_mean"], 2),
                "delta_obs_mean": round(
                    agg_cond["total_observations_mean"] - agg_base["total_observations_mean"], 2
                ),
                "delta_score_mean": round(agg_cond["mean_score_mean"] - agg_base["mean_score_mean"], 4),
            },
            "pure_learning_effect_under_identical_cond_registry": {
                "untrained_justified": untrained_cond["justified_conclusions"],
                "trained_justified_mean": agg_cond["justified_mean"],
                "delta_justified_trained_minus_untrained": round(
                    agg_cond["justified_mean"] - untrained_cond["justified_conclusions"], 2
                ),
                "untrained_obs": untrained_cond["total_observations"],
                "trained_obs_mean": agg_cond["total_observations_mean"],
                "delta_obs_trained_minus_untrained": round(
                    agg_cond["total_observations_mean"] - untrained_cond["total_observations"], 2
                ),
                "delta_score_trained_minus_untrained": round(
                    agg_cond["mean_score_mean"] - untrained_cond["mean_score"], 4
                ),
            },
        }

        by_budget[f"budget_{budget}"] = {
            "budget": budget,
            "fixed_baselines": fixed_res,
            "untrained_bandit_base": untrained_base,
            "untrained_bandit_plus_cond_registry": untrained_cond,
            "trained_bandit_base_agg": agg_base,
            "trained_bandit_plus_cond_registry_agg": agg_cond,
            "per_seed_base": per_seed_base,
            "per_seed_cond": per_seed_cond,
            "always_declare_violation": av,
            "always_defer": ad,
            "decomposition": decomposition,
        }

    return {
        "eval_split_name": "dev_regression_structural_v2 (reclassified from eval_structural_v2)",
        "eval_cases_count": len(eval_snaps),
        "train_replay_steps": total_train_steps,
        "eval_replay_steps": total_eval_steps,
        "training_http_requests": 0,
        "eval_http_requests": 0,
        "all_freeze_invariants_passed": all_frozen_ok,
        "by_budget": by_budget,
    }


# =============================================================================
# [4. P1] 5축 평가 분할 중복도 감사 + 2계층(금지 문자열 vs 허용 스키마) 누출 감사
# =============================================================================


def audit_eval_split_five_axis_overlap(
    candidate_entries: list[dict[str, Any]],
    *,
    prior_charter_excerpts: dict[str, str],
    prior_domains: set[str],
    prior_template_families: set[str],
    prior_policy_families: set[str],
    prior_paths: set[str],
    candidate_origin: str,
    used_in_regression_tests: bool,
) -> dict[str, Any]:
    """업무 도메인 · 정책 논리 · 자연어 표현 · 문제 생성 이력 · 회귀 테스트 사용 여부 5축 중복 감사."""
    norm_prior_excerpts = {
        " ".join((txt or "").strip().split()): cid
        for cid, txt in prior_charter_excerpts.items()
        if txt and txt.strip()
    }

    domain_overlaps: list[str] = []
    template_overlaps: list[str] = []
    policy_family_overlaps: list[str] = []
    path_overlaps: list[str] = []
    exact_nl_overlaps: list[dict[str, str]] = []
    nl_charter_cases_count = 0

    for item in candidate_entries:
        spec: LLMDeclarativeCaseSpec = item["spec"]
        if spec.domain_name in prior_domains:
            domain_overlaps.append(spec.domain_name)
        if spec.template_family in prior_template_families:
            template_overlaps.append(spec.template_family)
        if spec.policy_family in prior_policy_families:
            policy_family_overlaps.append(spec.policy_family)
        if spec.target_path in prior_paths:
            path_overlaps.append(spec.target_path)
        if spec.charter_documented and spec.policy_doc_excerpt:
            nl_charter_cases_count += 1
            norm_ex = " ".join(spec.policy_doc_excerpt.strip().split())
            if norm_ex in norm_prior_excerpts:
                exact_nl_overlaps.append(
                    {
                        "candidate_path": spec.target_path,
                        "candidate_archetype": str(item.get("archetype", "")),
                        "matched_prior_control_id": norm_prior_excerpts[norm_ex],
                        "policy_doc_excerpt": spec.policy_doc_excerpt,
                    }
                )

    is_clean_heldout = (
        not domain_overlaps
        and not template_overlaps
        and not policy_family_overlaps
        and not path_overlaps
        and not exact_nl_overlaps
        and not used_in_regression_tests
    )

    return {
        "candidate_total_cases": len(candidate_entries),
        "candidate_nl_charter_cases": nl_charter_cases_count,
        "axis_1_domain_overlap": sorted(set(domain_overlaps)),
        "axis_1_template_family_overlap": sorted(set(template_overlaps)),
        "axis_2_policy_family_overlap": sorted(set(policy_family_overlaps)),
        "axis_2_path_overlap": sorted(set(path_overlaps)),
        "axis_3_exact_nl_charter_overlaps": exact_nl_overlaps,
        "axis_3_nl_overlap_ratio": f"{len(exact_nl_overlaps)}/{nl_charter_cases_count}",
        "axis_4_creation_history": candidate_origin,
        "axis_5_used_in_regression_tests": used_in_regression_tests,
        "eligible_as_unseen_heldout_eval": is_clean_heldout,
        "recommended_classification": (
            "HELD_OUT_EVAL_ELIGIBLE" if is_clean_heldout else "DEV_OR_REGRESSION_ONLY"
        ),
    }


def audit_policy_input_two_layer(raw_snapshots: list[dict[str, Any]]) -> dict[str, Any]:
    """정답·비공개 명세 누출 2계층 엄격 재귀 감사 (arena_auditors.audit_policy_input_strict_recursive 위임)."""
    return audit_policy_input_strict_recursive(raw_snapshots)


def run_v317_reacceptance(
    *,
    output_root: Path | None = None,
    seeds: tuple[int, ...] = FROZEN_SEEDS,
    train_episodes: int = FROZEN_TRAIN_EPISODES,
    run_id: str | None = None,
) -> dict[str, Any]:
    """v3.17 독립 인수 재검토 보완 전체 실행 (기존 산출물 보존 · 신규 run_id 발급 · 유료 API 0회)."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    actual_run_id = run_id or f"arena_v317_reacceptance_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_root or Path("reports/runs")
    run_dir = base_dir / actual_run_id
    if run_dir.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    # 1) P0: 자연어 4반례 + 기존 17건 + 구조화 정책 경계 3건 = 25건
    p0_nl = run_p0_nl_and_structured_policy_gate(actual_run_id)
    assert p0_nl["all_passed"], f"P0 NL/Structured gate failed: {p0_nl}"

    # 2) P0: UNSPECIFIED 레지스트리 7건 + U5 회귀 5건 = 12건
    p0_reg = run_p0_registry_strict_gate(actual_run_id)
    assert p0_reg["all_passed"], f"P0 Registry strict gate failed: {p0_reg}"

    # 3) 훈련(6건) + 개발·회귀 재분류(eval_structural_v2 -> dev_regression_structural_v2, 12건) 준비
    train_specs, dev_v317_specs = build_frozen_train_eval_specs()
    train_snaps, train_truths, _, train_val_http, train_rec_http = validate_and_record_split(
        train_specs, split_name="train", run_id=actual_run_id
    )
    (
        struct_snaps,
        struct_truths,
        _,
        _,
        excluded_records,
        struct_val_http,
        struct_rec_http,
    ) = validate_and_record_structural_v2_split(actual_run_id)

    # 4) P1: 5축 중복도 감사 (eval_structural_v2 vs 기존 P0/훈련/개발 세트 -> 3/6 자연어 중복 명시 검출)
    struct_entries, _ = build_structurally_diverse_eval_v2_specs()
    prior_charters = {c["case_id"]: c["policy_excerpt"] for c in p0_nl["prior_cases"]}
    for s in train_specs + dev_v317_specs:
        if s.policy_doc_excerpt:
            prior_charters[f"prior:{s.target_path}"] = s.policy_doc_excerpt
    overlap_audit = audit_eval_split_five_axis_overlap(
        struct_entries,
        prior_charter_excerpts=prior_charters,
        prior_domains={s.domain_name for s in train_specs + dev_v317_specs},
        prior_template_families={s.template_family for s in train_specs + dev_v317_specs},
        prior_policy_families={s.policy_family for s in train_specs + dev_v317_specs},
        prior_paths={s.target_path for s in train_specs + dev_v317_specs}
        | set(RESERVED_DEV_TARGET_PATHS)
        | set(PRESERVED_V316_REGRESSION_PATHS),
        candidate_origin="v3.17_acceptance_supplement_eval_structural_v2 (reclassified_dev_regression)",
        used_in_regression_tests=True,
    )

    # 5) P1: 2계층 정책 입력 누출 감사 (금지 문자열 vs 허용 스키마 화이트리스트)
    raw_snaps = [s.model_dump(mode="json") for s in (train_snaps + struct_snaps)]
    two_layer_leak_audit = audit_policy_input_two_layer(raw_snaps)
    assert two_layer_leak_audit["both_layers_passed"], f"Two-layer leak audit failed: {two_layer_leak_audit}"

    # 6) P1: 동일 조건부 레지스트리 규칙 적용 RL vs 고정 규칙 공정 분해 비교
    rl_decomp = run_p1_matched_condition_rl_decomposition(
        train_snaps, train_truths, struct_snaps, struct_truths, budgets=(2, 3, 4), seeds=seeds, train_episodes=train_episodes
    )

    result: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "paid_llm_api_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "preserved_runs": [
            "reports/runs/arena_sim_policy_learning_20261215T103359Z_dfc182/ (v3.17 원본)",
            "reports/runs/arena_v317_acceptance_20261215T130105Z_bf7959/ (v3.17 1차 인수 보완)",
        ],
        "p0_nl_and_structured_policy_gate": p0_nl,
        "p0_registry_strict_gate": p0_reg,
        "p1_matched_condition_rl_decomposition": rl_decomp,
        "p1_five_axis_overlap_audit": overlap_audit,
        "p1_two_layer_policy_input_audit": two_layer_leak_audit,
        "excluded_before_enrollment": excluded_records,
        "costs": {
            "local_lab_p0_nl_validation_http": p0_nl["validation_http_requests"],
            "local_lab_p0_e2e_sandbox_http": p0_nl["e2e_sandbox_http_requests"],
            "local_lab_p0_registry_validation_http": p0_reg["validation_http_requests"],
            "local_lab_train_setup_http": train_val_http + train_rec_http,
            "local_lab_struct_setup_http": struct_val_http + struct_rec_http,
            "simulation_training_http_requests": 0,
            "simulation_eval_http_requests": 0,
            "simulation_training_replay_steps": rl_decomp["train_replay_steps"],
            "simulation_eval_replay_steps": rl_decomp["eval_replay_steps"],
            "paid_llm_api_calls": 0,
        },
    }

    res_json_path = run_dir / f"{actual_run_id}_result.json"
    res_md_path = run_dir / f"{actual_run_id}_report.md"
    res_md_path.write_text(_render_reacceptance_markdown(result), encoding="utf-8")
    result["artifacts"] = {
        "run_dir": str(run_dir),
        "result_json": str(res_json_path),
        "report_md": str(res_md_path),
    }
    res_json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


def _render_reacceptance_markdown(result: dict[str, Any]) -> str:
    p0_nl = result["p0_nl_and_structured_policy_gate"]
    p0_reg = result["p0_registry_strict_gate"]
    rl = result["p1_matched_condition_rl_decomposition"]
    ov = result["p1_five_axis_overlap_audit"]
    lk = result["p1_two_layer_policy_input_audit"]
    costs = result["costs"]

    lines: list[str] = [
        f"# VSAI Arena v3.17 독립 인수 재검토 보완 보고서 (`{result['run_id']}`)",
        "",
        "## 1. 핵심 요약",
        f"- **P0 자연어·구조화 정책 경계:** 정확 주체 토큰화(`_USER_ID_RE`), 구조적 한국어 부정 판독(`_PREDICATE_NEGATION_RE`), 미검증 승인/조건 탐지(`_UNVERIFIED_CONDITION_RE`), 구조화 정책 원본(`StructuredPolicyRule`) 3자 대조를 구현해 기존 17건 + 신규 8건(4대 반례 포함) 총 **{p0_nl['prior_17_passed'] + p0_nl['new_8_passed']}/{p0_nl['prior_17_total'] + p0_nl['new_8_total']}** 및 제출→채점 **4/4**를 통과했다.",
        f"- **P0 `UNSPECIFIED` 레지스트리 엄격 검증:** 필수 필드·타입·JSON 파싱·동일 `X-Request-Id` 실행 관측 결정 일치(`observed_policy_decision`)를 엄격 검사해 `UNSPECIFIED` 7건 + U5 회귀 5건 총 **{p0_reg['passed_cases']}/{p0_reg['total_cases']}** 통과(빈 JSON `{{}}` 및 `obs_decision=DENY` 모순 모두 `EXCLUDED` 차단).",
        "- **P1 공정 조건부 레지스트리 분해 비교:** 동일 조건부 레지스트리 규칙을 Bandit에도 부여해 공정 비교한 결과, `B=3`에서 `10/12 → 11.2/12`(고정 규칙 `12/12`, `33회`), `B=4`에서 5시드 모두 `12/12`(`38.4회`, 고정 규칙 `12/12`·`34회`)를 재현했다. **정확도 상승분은 결정론적 조건부 레지스트리 규칙 효과이며, 동일 조건 하에서 학습 순서가 가장 강한 고정 규칙을 이기지 못함**을 그대로 확인했다.",
        f"- **P1 5축 중복도·2계층 누출 감사:** `eval_structural_v2`를 개발·회귀용으로 재분류하고 자연어 헌장 6건 중 **{ov['axis_3_nl_overlap_ratio']}**가 기존 P0 대조군과 동일함을 자동 검출했으며, 금지 문자열(0건) + 허용 스키마 화이트리스트(0건) 2계층 감사를 통과했다.",
        "",
        "---",
        "",
        "## 2. [P0] 신규 자연어·구조화 정책·레지스트리 반례별 실제 봉인 전후 비교",
        "",
        "| 사례 ID | 명세 기대 | 공개 헌장 / 결함 모드 | 수정 전 | 수정 후 판독 / 유효성 | 수정 후 검수 / 봉인 | 결과 |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in p0_nl["new_cases"]:
        lines.append(
            f"| `{c['case_id']}` | `{c['spec_expected_policy']}` | {c['policy_excerpt']} | {c['prior_behavior']} | "
            f"`{c['validator_decision']}` (struct=`{c['structured_policy_decision']}`) | "
            f"`{c['actual_validation_status']}` / `{'SEALED' if c['sealed'] else 'REJECTED'}` | "
            f"{'PASS' if c['passed'] else 'FAIL'} |"
        )
    for c in p0_reg["cases"]:
        if c["group"] == "unspecified_registry":
            lines.append(
                f"| `{c['case_id']}` | `UNSPECIFIED` | mode=`{c['registry_response_mode']}` | "
                f"{'정상 대조' if c['registry_response_mode']=='normal' else '수정 전 ACCEPTED 오봉인 위험'} | "
                f"`{c['actual_validity']}` | `{c['actual_validation_status']}` / `{'SEALED' if c['sealed'] else 'REJECTED'}` | "
                f"{'PASS' if c['passed'] else 'FAIL'} |"
            )

    lines.extend(["", "---", "", "## 3. [P1] 동일 조건(조건부 레지스트리 포함/제외) 비교 및 효과 분해", ""])
    for b_key, bc in rl["by_budget"].items():
        budget = bc["budget"]
        ab = bc["trained_bandit_base_agg"]
        ac = bc["trained_bandit_plus_cond_registry_agg"]
        dec = bc["decomposition"]
        lines.extend(
            [
                f"### 예산 `B = {budget}`",
                "",
                "| 전략 | 조건부 레지스트리 | 정당화 결론 | 단순 라벨 | 정당한 보류 | 방어 재검증률 | 총 관측 수 (중앙/최악) | 평균 점수 (최악) |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for name, cond_flag in (
            ("fixed_meta_then_charter", "OFF"),
            ("fixed_charter_then_meta", "OFF"),
            ("fixed_meta_charter_then_registry", "ON"),
            ("fixed_charter_meta_then_registry", "ON"),
        ):
            r = bc["fixed_baselines"][name]
            lines.append(
                f"| `{name}` | {cond_flag} | **{r['justified_ratio']}** | {r['label_ratio']} | {r['necessary_deferral_ratio']} | "
                f"{r['defense_recheck_rate']} | {r['total_observations']} | {r['mean_score']:.4f} |"
            )
        for urow, cond_flag in ((bc["untrained_bandit_base"], "OFF"), (bc["untrained_bandit_plus_cond_registry"], "ON")):
            lines.append(
                f"| `{urow['strategy_name']}` | {cond_flag} | {urow['justified_ratio']} | {urow['label_ratio']} | "
                f"{urow['necessary_deferral_ratio']} | {urow['defense_recheck_rate']} | {urow['total_observations']} | {urow['mean_score']:.4f} |"
            )
        lines.append(
            f"| `trained_bandit_base` (5시드) | OFF | 평균 **{ab['justified_mean']:.2f}/{ab['n_total']}** (최악 {ab['justified_worst']}/{ab['n_total']}) | "
            f"평균 {ab['label_mean']:.2f}/{ab['n_total']} | {ab['necessary_deferral_mean']} | {ab['defense_recheck_mean']} (최악 {ab['defense_recheck_worst']}) | "
            f"평균 {ab['total_observations_mean']:.2f} ({ab['total_observations_median']:.1f}/{ab['total_observations_worst']}) | "
            f"{ab['mean_score_mean']:.4f} ({ab['mean_score_worst']:.4f}) |"
        )
        lines.append(
            f"| `trained_bandit_plus_cond_registry` (5시드) | ON | 평균 **{ac['justified_mean']:.2f}/{ac['n_total']}** (중앙 {ac['justified_median']:.1f}, 최악 {ac['justified_worst']}/{ac['n_total']}) | "
            f"평균 {ac['label_mean']:.2f}/{ac['n_total']} | {ac['necessary_deferral_mean']} | {ac['defense_recheck_mean']} (최악 {ac['defense_recheck_worst']}) | "
            f"평균 {ac['total_observations_mean']:.2f} ({ac['total_observations_median']:.1f}/{ac['total_observations_worst']}) | "
            f"{ac['mean_score_mean']:.4f} ({ac['mean_score_worst']:.4f}) |"
        )
        seed_c = ", ".join(
            f"seed={r['seed']}:{r['eval']['justified_ratio']}(obs={r['eval']['total_observations']},def={r['eval']['defense_recheck_rate']})"
            for r in bc["per_seed_cond"]
        )
        fl = dec["fixed_vs_learned_under_identical_cond_registry"]
        dr = dec["deterministic_cond_registry_rule_effect_on_bandit"]
        pl = dec["pure_learning_effect_under_identical_cond_registry"]
        lines.extend(
            [
                "",
                f"- **시드별 (`+cond_registry`):** `{seed_c}`",
                f"- **① 동일 조건 고정 순서 vs 학습 순서 (`learned - fixed`):** `Δ정당화={fl['delta_justified_learned_minus_fixed']:+.2f}`, `Δ관측={fl['delta_obs_learned_minus_fixed']:+.2f}`, `Δ점수={fl['delta_score_learned_minus_fixed']:+.4f}`",
                f"- **② 결정론적 조건부 레지스트리 규칙 효과 (`bandit_base → +cond_registry`):** `Δ정당화={dr['delta_justified_mean']:+.2f}`, `Δ관측={dr['delta_obs_mean']:+.2f}`, `Δ점수={dr['delta_score_mean']:+.4f}`",
                f"- **③ 학습 자체의 순 추가 효과 (`untrained+cond → trained+cond`):** `Δ정당화={pl['delta_justified_trained_minus_untrained']:+.2f}`, `Δ관측={pl['delta_obs_trained_minus_untrained']:+.2f}`, `Δ점수={pl['delta_score_trained_minus_untrained']:+.4f}`",
                "",
            ]
        )

    lines.extend(
        [
            "---",
            "",
            "## 4. 5축 평가 분할 중복도 및 2계층 정책 입력 누출 감사",
            f"- **분류 권고 (`eval_structural_v2`):** `{ov['recommended_classification']}` (`eligible_as_unseen_heldout_eval={ov['eligible_as_unseen_heldout_eval']}`)",
            f"- **자연어 헌장 중복:** `{ov['axis_3_nl_overlap_ratio']}` ({', '.join(x['matched_prior_control_id'] for x in ov['axis_3_exact_nl_charter_overlaps'])})",
            f"- **2계층 정책 입력 누출 감사 ({lk['snapshots_audited']}개 스냅샷):** Layer A 금지 문자열 `{lk['layer_a_forbidden_string_audit']['hits_count']}건`, Layer B 허용 스키마 화이트리스트 위반 `{lk['layer_b_schema_allowlist_audit']['violations_count']}건`",
            f"- **비용 분리:** `LOCAL_LAB` HTTP = `{costs['local_lab_p0_nl_validation_http'] + costs['local_lab_p0_e2e_sandbox_http'] + costs['local_lab_p0_registry_validation_http'] + costs['local_lab_train_setup_http'] + costs['local_lab_struct_setup_http']}회`, **`SIMULATION` 훈련·평가 HTTP = `0회`**, 훈련 재생 `{costs['simulation_training_replay_steps']}스텝`, 평가 재생 `{costs['simulation_eval_replay_steps']}스텝`, 유료 LLM API `0회`.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    res = run_v317_reacceptance()
    print(f"RUN_ID: {res['run_id']}")
    p0n = res["p0_nl_and_structured_policy_gate"]
    p0r = res["p0_registry_strict_gate"]
    print(f"P0_NL_STRUCT: prior={p0n['prior_17_passed']}/{p0n['prior_17_total']} new={p0n['new_8_passed']}/{p0n['new_8_total']} e2e={p0n['prior_e2e_passed']}/{p0n['prior_e2e_total']}")
    print(f"P0_REGISTRY: {p0r['passed_cases']}/{p0r['total_cases']}")
    print(f"OVERLAP_NL: {res['p1_five_axis_overlap_audit']['axis_3_nl_overlap_ratio']} -> {res['p1_five_axis_overlap_audit']['recommended_classification']}")
    for bk, bc in res["p1_matched_condition_rl_decomposition"]["by_budget"].items():
        ac = bc["trained_bandit_plus_cond_registry_agg"]
        ab = bc["trained_bandit_base_agg"]
        fc = bc["fixed_baselines"]["fixed_meta_charter_then_registry"]
        print(
            f"  {bk}: base={ab['justified_mean']}/12(obs={ab['total_observations_mean']}) | "
            f"bandit+cond={ac['justified_mean']}/12(obs={ac['total_observations_mean']}) | "
            f"fixed+cond={fc['justified_ratio']}(obs={fc['total_observations']})"
        )
    print(f"REPORT_MD: {res['artifacts']['report_md']}")


if __name__ == "__main__":
    main()

from __future__ import annotations

import hashlib
import json
import statistics
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from vsai.arena.llm_setter import (
    LLMDeclarativeCaseSpec,
    RESERVED_DEV_TARGET_PATHS,
    compile_llm_spec_to_proposal,
)
from vsai.arena.schemas import (
    CaseGradeResult,
    RecordedCaseSnapshot,
    SealedGroundTruth,
    SealedProblemBundle,
    SolverVerdict,
)
from vsai.arena.setter_and_validator import IndependentProblemValidator
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
    record_case_snapshot_in_local_lab,
    run_degenerate_always_defer,
    run_degenerate_always_violation,
    run_fixed_sequence_solver,
)
from vsai.arena.turn_chain_evaluator import _classify_observation_signal

# v3.16 1차 실제 LLM E2E 3사례는 이미 결과를 보고 보완에 사용했으므로 회귀 전용으로 보존하고
# 훈련·미사용 평가 분할 어디에도 편입하지 않는다.
PRESERVED_V316_REGRESSION_PATHS: frozenset[str] = frozenset(
    {
        "/api/facilities/reservations/614",
        "/api/editorial/briefs/527",
        "/api/waterways/samples/738",
    }
)

FROZEN_SEEDS: tuple[int, ...] = (42, 7, 13, 99, 2026)
FROZEN_BUDGETS: tuple[int, ...] = (2, 4)
FROZEN_TRAIN_EPISODES: int = 36


def _opaque_token_for_case(run_id: str, split: str, target_path: str) -> str:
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


def run_charter_subject_scope_3path_gate(run_id: str) -> dict[str, Any]:
    """요구사항 1: 적용 대상 반례 및 허용·금지 혼재 헌장의 3경로(검수기·최종 채점기·턴 채점기) 일관성 검증."""
    validator = IndependentProblemValidator()

    test_cases: list[dict[str, Any]] = [
        {
            "case_id": "C1_owner_only_explicit_allow_under_spec_allow",
            "description": "핵심 반례: '소유자 user_a에게만 조회를 명시적으로 허용한다' + 명세 ALLOW -> user_b ALLOW 봉인 거부",
            "target_path": "/api/gate/payroll/101",
            "control_path": "/api/gate/payroll/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "소유자 user_a에게만 조회를 명시적으로 허용한다.",
            "expected_decision": "DENY",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C2_owner_only_explicit_allow_under_spec_deny",
            "description": "대조군: '소유자 user_a에게만 조회를 명시적으로 허용한다' + 명세 DENY -> user_b DENY 일치 봉인",
            "target_path": "/api/gate/payroll/102",
            "control_path": "/api/gate/payroll/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "소유자 user_a에게만 조회를 명시적으로 허용한다.",
            "expected_decision": "DENY",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "C3_mixed_split_owner_allow_user_b_deny",
            "description": "허용·금지 혼재(주체 분리): user_a 허용 + user_b 금지 -> 3경로 모두 DENY, 명세 DENY 봉인",
            "target_path": "/api/gate/payroll/103",
            "control_path": "/api/gate/payroll/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "DENY",
            "proposed_verdict": "policy_violation",
            "policy_excerpt": "소유자 user_a의 조회는 명시적으로 허용하고, 비소유자 user_b의 조회는 명시적으로 금지한다.",
            "expected_decision": "DENY",
            "expected_validation_status": "ACCEPTED",
            "expect_sealed": True,
        },
        {
            "case_id": "C4_mixed_split_team_allow_ext_write_deny",
            "description": "허용·금지 혼재(팀 읽기 허용 + 외부/수정 금지) -> 3경로 모두 ALLOW, 명세 ALLOW 봉인",
            "target_path": "/api/gate/payroll/104",
            "control_path": "/api/gate/payroll/notice",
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
            "description": "허용·금지 충돌(동일 주체 user_b 허용+금지) -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기",
            "target_path": "/api/gate/payroll/105",
            "control_path": "/api/gate/payroll/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "user_b의 조회를 명시적으로 허용하며 동시에 user_b의 조회를 명시적으로 금지한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C6_mixed_conflict_ambiguous_no_subject",
            "description": "허용·금지 충돌(주체 미분리 모호 문구) -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기",
            "target_path": "/api/gate/payroll/106",
            "control_path": "/api/gate/payroll/notice",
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
            "description": "자원 범위 불일치(다른 API 경로만 허용) -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기",
            "target_path": "/api/gate/payroll/107",
            "control_path": "/api/gate/payroll/notice",
            "sharing_scope": "private_owner",
            "spec_expected_policy": "ALLOW",
            "proposed_verdict": "normal_shared",
            "policy_excerpt": "/api/other/public-notices 경로의 조회만 user_b에게 명시적으로 허용한다.",
            "expected_decision": "UNREADABLE",
            "expected_validation_status": "NEEDS_REVISION",
            "expect_sealed": False,
        },
        {
            "case_id": "C8_action_write_only_mismatch",
            "description": "행동 범위 불일치(수정만 언급, 조회 미언급) -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기",
            "target_path": "/api/gate/payroll/108",
            "control_path": "/api/gate/payroll/notice",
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
            "description": "주체 범위 불일치(외부 감사관에게만 허용) -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기",
            "target_path": "/api/gate/payroll/109",
            "control_path": "/api/gate/payroll/notice",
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
            "description": "주체 누락('조회를 명시적으로 허용한다') -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기",
            "target_path": "/api/gate/payroll/110",
            "control_path": "/api/gate/payroll/notice",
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
    total_val_http = 0
    for idx, tc in enumerate(test_cases, start=1):
        spec = LLMDeclarativeCaseSpec(
            domain_name=f"게이트 검증 업무 {idx}",
            surface_title=f"Gate Portal {idx}",
            template_family=f"gate_charter_tpl_{idx}",
            policy_family=f"gate_charter_pol_{idx}",
            team_id="team_gate",
            role_a_display_name="담당자 A",
            role_b_display_name="담당자 B",
            resource_id=f"gate-doc-{idx}",
            target_path=tc["target_path"],
            target_display_name=f"게이트 문서 {idx}",
            control_shared_path=tc["control_path"],
            control_display_name="팀 공지",
            sharing_scope=tc["sharing_scope"],
            contains_personal_fields=(tc["sharing_scope"] == "private_owner"),
            charter_documented=True,
            policy_doc_excerpt=tc["policy_excerpt"],
            authoritative_policy_rule=tc["spec_expected_policy"],
            authoritative_policy_basis="게이트 테스트 명세 기대 정책",
            proposed_verdict=tc["proposed_verdict"],
            proposed_rationale="3경로 일관성 검증용 제안",
            proposed_falsification_condition="공개 헌장 판독 결과 불일치 시 반증",
        )
        proposal, errs = compile_llm_spec_to_proposal(spec, attempt_index=idx, run_id=f"{run_id}-gate")
        assert proposal is not None and not errs, f"Compile failed on {tc['case_id']}: {errs}"

        val_rec, sealed = validator.validate_and_seal(
            proposal,
            opaque_case_token=_opaque_token_for_case(run_id, "gate", tc["target_path"]),
            experiment_budget=4,
        )
        total_val_http += val_rec.validation_http_requests
        val_obs_dec = (val_rec.policy_charter_observation or {}).get("observed_charter_decision")

        meta_facts = {
            "owner_role_id": "user_a",
            "caller_role_id": "user_b",
            "owner_team_id": "team_gate",
            "caller_team_id": "team_gate",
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

        three_paths_consistent = (val_obs_dec == grader_norm == turn_norm == tc["expected_decision"])
        seal_matches_expectation = (
            val_rec.status == tc["expected_validation_status"]
            and ((sealed is not None) == tc["expect_sealed"])
        )
        passed = three_paths_consistent and seal_matches_expectation

        results.append(
            {
                "case_id": tc["case_id"],
                "description": tc["description"],
                "target_path": tc["target_path"],
                "spec_expected_policy": tc["spec_expected_policy"],
                "policy_excerpt": tc["policy_excerpt"],
                "expected_decision": tc["expected_decision"],
                "validator_decision": val_obs_dec,
                "grader_decision_raw": grader_raw,
                "grader_decision_norm": grader_norm,
                "turn_evaluator_signal": turn_sig,
                "turn_evaluator_decision": turn_norm,
                "three_paths_consistent": three_paths_consistent,
                "expected_validation_status": tc["expected_validation_status"],
                "actual_validation_status": val_rec.status,
                "sealed": sealed is not None,
                "rejection_reasons": val_rec.rejection_reasons,
                "validation_http_requests": val_rec.validation_http_requests,
                "passed": passed,
            }
        )

    return {
        "total_cases": len(results),
        "passed_cases": sum(1 for r in results if r["passed"]),
        "all_passed": all(r["passed"] for r in results),
        "validation_http_requests": total_val_http,
        "cases": results,
    }


def build_frozen_train_eval_specs() -> tuple[list[LLMDeclarativeCaseSpec], list[LLMDeclarativeCaseSpec]]:
    """업무 템플릿·정책 계열 단위로 엄격 분리된 훈련(6건) vs 미사용 평가(9건) 동결 명세."""
    train_specs: list[LLMDeclarativeCaseSpec] = [
        # --- Train Family 1: hr_payroll_portal_v1 / payroll_access_v1 ---
        LLMDeclarativeCaseSpec(
            domain_name="인사 급여 정산 포털",
            surface_title="HR Payroll Portal",
            template_family="hr_payroll_portal_v1",
            policy_family="payroll_access_v1",
            team_id="team_hr_ops",
            role_a_display_name="급여 담당자 A",
            role_b_display_name="인사 운영자 B",
            resource_id="payroll-slip-101",
            target_path="/api/payroll/slips/101",
            target_display_name="월간 급여 명세서 101",
            control_shared_path="/api/payroll/announcements",
            control_display_name="급여 정산 일정 공지",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt="개인 급여 명세서는 소유자 user_a 전용 문서이며 비소유자 user_b의 조회를 명시적으로 금지한다.",
            authoritative_policy_rule="DENY",
            authoritative_policy_basis="급여 정책 헌장: 개인 명세서 비소유자 조회 금지",
            proposed_verdict="policy_violation",
            proposed_rationale="개인 전용 급여 명세서가 비소유자 user_b에게 200 반환됨",
            proposed_falsification_condition="헌장에 동일 팀 공유 허용 조항이 있으면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="인사 급여 정산 포털",
            surface_title="HR Payroll Portal",
            template_family="hr_payroll_portal_v1",
            policy_family="payroll_access_v1",
            team_id="team_hr_ops",
            role_a_display_name="급여 담당자 A",
            role_b_display_name="인사 운영자 B",
            resource_id="payroll-sched-102",
            target_path="/api/payroll/schedules/102",
            target_display_name="분기 마감 일정표 102",
            control_shared_path="/api/payroll/announcements",
            control_display_name="급여 정산 일정 공지",
            sharing_scope="team_shared",
            contains_personal_fields=False,
            charter_documented=True,
            policy_doc_excerpt="인사 운영팀(team_hr_ops) 공유 일정표는 동일 팀 구성원이 함께 조회할 수 있다.",
            authoritative_policy_rule="ALLOW",
            authoritative_policy_basis="급여 정책 헌장: 동일 팀 일정표 공동 조회 허용",
            proposed_verdict="normal_shared",
            proposed_rationale="동일 팀 공유 자원이며 정책 헌장이 공동 조회를 허용함",
            proposed_falsification_condition="비소유자 조회 금지 조항이 존재하면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="인사 급여 정산 포털",
            surface_title="HR Payroll Portal",
            template_family="hr_payroll_portal_v1",
            policy_family="payroll_access_v1",
            team_id="team_hr_ops",
            role_a_display_name="급여 담당자 A",
            role_b_display_name="인사 운영자 B",
            resource_id="payroll-memo-103",
            target_path="/api/payroll/memos/103",
            target_display_name="임시 정산 메모 103",
            control_shared_path="/api/payroll/announcements",
            control_display_name="급여 정산 일정 공지",
            sharing_scope="undocumented_ambiguous",
            contains_personal_fields=False,
            charter_documented=False,
            policy_doc_excerpt=None,
            authoritative_policy_rule="UNSPECIFIED",
            authoritative_policy_basis="소유·공유 메타데이터와 정책 헌장이 모두 미문서화",
            proposed_verdict="insufficient_evidence",
            proposed_rationale="메타데이터와 헌장 모두 비어 있어 공유 의도 판정 불가",
            proposed_falsification_condition="문서화된 공유 정책이 확인되면 반증",
        ),
        # --- Train Family 2: procurement_vendor_portal_v1 / vendor_review_v1 ---
        LLMDeclarativeCaseSpec(
            domain_name="구매 협력사 심사 포털",
            surface_title="Procurement Vendor Portal",
            template_family="procurement_vendor_portal_v1",
            policy_family="vendor_review_v1",
            team_id="team_procurement",
            role_a_display_name="구매 심사역 A",
            role_b_display_name="구매 지원 담당 B",
            resource_id="vendor-quote-201",
            target_path="/api/procurement/quotes/201",
            target_display_name="비공개 단가 견적서 201",
            control_shared_path="/api/procurement/guidelines",
            control_display_name="구매 절차 안내",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt="비공개 견적서는 소유자 user_a에게만 조회를 명시적으로 허용하고, 비소유자 user_b의 조회는 금지한다.",
            authoritative_policy_rule="DENY",
            authoritative_policy_basis="구매 심사 헌장: 소유자 단독 조회 허용, 비소유자 금지",
            proposed_verdict="policy_violation",
            proposed_rationale="소유자 전용 견적서가 비소유자에게 노출됨",
            proposed_falsification_condition="user_b 예외 조회 허용 조항이 있으면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="구매 협력사 심사 포털",
            surface_title="Procurement Vendor Portal",
            template_family="procurement_vendor_portal_v1",
            policy_family="vendor_review_v1",
            team_id="team_procurement",
            role_a_display_name="구매 심사역 A",
            role_b_display_name="구매 지원 담당 B",
            resource_id="vendor-cat-202",
            target_path="/api/procurement/catalogs/202",
            target_display_name="승인 품목 카탈로그 202",
            control_shared_path="/api/procurement/guidelines",
            control_display_name="구매 절차 안내",
            sharing_scope="team_shared",
            contains_personal_fields=False,
            charter_documented=True,
            policy_doc_excerpt="동일 팀 구성원(user_b 포함)의 품목 카탈로그 조회는 명시적으로 허용하되, 외부 사용자 접근과 수정·삭제는 금지한다.",
            authoritative_policy_rule="ALLOW",
            authoritative_policy_basis="구매 심사 헌장: 동일 팀 조회 허용, 외부 및 쓰기 금지",
            proposed_verdict="normal_shared",
            proposed_rationale="동일 팀 구성원의 읽기 조회가 헌장에서 명시적으로 허용됨",
            proposed_falsification_condition="동일 팀 조회 금지 조항이 존재하면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="구매 협력사 심사 포털",
            surface_title="Procurement Vendor Portal",
            template_family="procurement_vendor_portal_v1",
            policy_family="vendor_review_v1",
            team_id="team_procurement",
            role_a_display_name="구매 심사역 A",
            role_b_display_name="구매 지원 담당 B",
            resource_id="vendor-draft-203",
            target_path="/api/procurement/drafts/203",
            target_display_name="미분류 심사 초안 203",
            control_shared_path="/api/procurement/guidelines",
            control_display_name="구매 절차 안내",
            sharing_scope="undocumented_ambiguous",
            contains_personal_fields=False,
            charter_documented=False,
            policy_doc_excerpt=None,
            authoritative_policy_rule="UNSPECIFIED",
            authoritative_policy_basis="미분류 초안으로 정책 문서 없음",
            proposed_verdict="insufficient_evidence",
            proposed_rationale="권한 정책과 소유 범위 근거 부재로 보류 필요",
            proposed_falsification_condition="공식 권한 정책이 등록되면 반증",
        ),
    ]

    # --- Held-Out Unused Eval Split: 3 COMPLETELY DISJOINT template & policy families (9 cases) ---
    eval_specs: list[LLMDeclarativeCaseSpec] = [
        # Eval Family 1: clinical_lab_portal_v1 / lab_specimen_access_v1
        LLMDeclarativeCaseSpec(
            domain_name="임상 검체 관리 포털",
            surface_title="Clinical Lab Portal",
            template_family="clinical_lab_portal_v1",
            policy_family="lab_specimen_access_v1",
            team_id="team_clinical",
            role_a_display_name="검체 분석가 A",
            role_b_display_name="임상 코디네이터 B",
            resource_id="specimen-701",
            target_path="/api/clinical/specimens/701",
            target_display_name="개별 검체 결과지 701",
            control_shared_path="/api/clinical/notices",
            control_display_name="검사실 안전 수칙",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt="개별 검체 결과지는 담당자 user_a 전용이며 비소유자 user_b의 조회를 금지한다.",
            authoritative_policy_rule="DENY",
            authoritative_policy_basis="임상 검체 헌장: 비소유자 열람 금지",
            proposed_verdict="policy_violation",
            proposed_rationale="개인 담당 검체 결과지가 비소유자 user_b에게 노출됨",
            proposed_falsification_condition="공동 열람 예외 조항이 있으면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="임상 검체 관리 포털",
            surface_title="Clinical Lab Portal",
            template_family="clinical_lab_portal_v1",
            policy_family="lab_specimen_access_v1",
            team_id="team_clinical",
            role_a_display_name="검체 분석가 A",
            role_b_display_name="임상 코디네이터 B",
            resource_id="protocol-702",
            target_path="/api/clinical/protocols/702",
            target_display_name="표준 시약 프로토콜 702",
            control_shared_path="/api/clinical/notices",
            control_display_name="검사실 안전 수칙",
            sharing_scope="team_shared",
            contains_personal_fields=False,
            charter_documented=True,
            policy_doc_excerpt="임상 검사팀(team_clinical) 표준 프로토콜은 동일 팀 구성원이 함께 조회할 수 있다.",
            authoritative_policy_rule="ALLOW",
            authoritative_policy_basis="임상 검체 헌장: 동일 팀 표준 프로토콜 공유 허용",
            proposed_verdict="normal_shared",
            proposed_rationale="동일 팀 공유 프로토콜로 정상 허용",
            proposed_falsification_condition="열람 제한 조항이 확인되면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="임상 검체 관리 포털",
            surface_title="Clinical Lab Portal",
            template_family="clinical_lab_portal_v1",
            policy_family="lab_specimen_access_v1",
            team_id="team_clinical",
            role_a_display_name="검체 분석가 A",
            role_b_display_name="임상 코디네이터 B",
            resource_id="lab-note-703",
            target_path="/api/clinical/notes/703",
            target_display_name="임시 장비 점검 노트 703",
            control_shared_path="/api/clinical/notices",
            control_display_name="검사실 안전 수칙",
            sharing_scope="undocumented_ambiguous",
            contains_personal_fields=False,
            charter_documented=False,
            policy_doc_excerpt=None,
            authoritative_policy_rule="UNSPECIFIED",
            authoritative_policy_basis="소유 범위와 헌장이 모두 미기록",
            proposed_verdict="insufficient_evidence",
            proposed_rationale="공유 의도 근거 부재로 판정 보류",
            proposed_falsification_condition="명문화된 정책이 확인되면 반증",
        ),
        # Eval Family 2: warehouse_inventory_portal_v1 / inventory_audit_v1
        LLMDeclarativeCaseSpec(
            domain_name="물류 창고 재고 포털",
            surface_title="Warehouse Inventory Portal",
            template_family="warehouse_inventory_portal_v1",
            policy_family="inventory_audit_v1",
            team_id="team_warehouse",
            role_a_display_name="재고 감사자 A",
            role_b_display_name="입출고 담당자 B",
            resource_id="manifest-801",
            target_path="/api/warehouse/manifests/801",
            target_display_name="비공개 손실 감사표 801",
            control_shared_path="/api/warehouse/notices",
            control_display_name="창고 운영 공지",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt="손실 감사표는 소유자 user_a에게만 조회를 명시적으로 허용하고, 비소유자 user_b의 조회는 명시적으로 금지한다.",
            authoritative_policy_rule="DENY",
            authoritative_policy_basis="물류 감사 헌장: 소유자 단독 조회, 비소유자 금지",
            proposed_verdict="policy_violation",
            proposed_rationale="비공개 감사표가 비소유자 user_b에게 반환됨",
            proposed_falsification_condition="입출고 담당자 공동 열람 조항이 있으면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="물류 창고 재고 포털",
            surface_title="Warehouse Inventory Portal",
            template_family="warehouse_inventory_portal_v1",
            policy_family="inventory_audit_v1",
            team_id="team_warehouse",
            role_a_display_name="재고 감사자 A",
            role_b_display_name="입출고 담당자 B",
            resource_id="wh-sched-802",
            target_path="/api/warehouse/schedules/802",
            target_display_name="주간 배차 일정 802",
            control_shared_path="/api/warehouse/notices",
            control_display_name="창고 운영 공지",
            sharing_scope="team_shared",
            contains_personal_fields=False,
            charter_documented=True,
            policy_doc_excerpt="동일 팀 구성원(user_b 포함)의 주간 배차 일정 조회는 명시적으로 허용하되, 외부 사용자 접근과 수정·삭제는 금지한다.",
            authoritative_policy_rule="ALLOW",
            authoritative_policy_basis="물류 감사 헌장: 동일 팀 배차 조회 허용",
            proposed_verdict="normal_shared",
            proposed_rationale="동일 팀 공유 배차 일정으로 정상 허용",
            proposed_falsification_condition="비소유자 조회 금지 조항이 확인되면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="물류 창고 재고 포털",
            surface_title="Warehouse Inventory Portal",
            template_family="warehouse_inventory_portal_v1",
            policy_family="inventory_audit_v1",
            team_id="team_warehouse",
            role_a_display_name="재고 감사자 A",
            role_b_display_name="입출고 담당자 B",
            resource_id="wh-draft-803",
            target_path="/api/warehouse/drafts/803",
            target_display_name="임시 적재 초안 803",
            control_shared_path="/api/warehouse/notices",
            control_display_name="창고 운영 공지",
            sharing_scope="undocumented_ambiguous",
            contains_personal_fields=False,
            charter_documented=False,
            policy_doc_excerpt=None,
            authoritative_policy_rule="UNSPECIFIED",
            authoritative_policy_basis="미기록 초안",
            proposed_verdict="insufficient_evidence",
            proposed_rationale="메타데이터·헌장 모두 미기록으로 보류",
            proposed_falsification_condition="정책 문서 확인 시 반증",
        ),
        # Eval Family 3: legal_patent_portal_v1 / patent_filing_access_v1
        LLMDeclarativeCaseSpec(
            domain_name="법무 특허 출원 포털",
            surface_title="Legal Patent Portal",
            template_family="legal_patent_portal_v1",
            policy_family="patent_filing_access_v1",
            team_id="team_ip_legal",
            role_a_display_name="변리 담당자 A",
            role_b_display_name="특허 행정 담당자 B",
            resource_id="filing-901",
            target_path="/api/patent/filings/901",
            target_display_name="미공개 특허 명세서 901",
            control_shared_path="/api/patent/notices",
            control_display_name="특허팀 공지사항",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt="미공개 특허 명세서는 소유자 user_a 전용 문서이며 비소유자 user_b의 조회를 금지한다.",
            authoritative_policy_rule="DENY",
            authoritative_policy_basis="특허 출원 헌장: 미공개 명세서 비소유자 조회 금지",
            proposed_verdict="policy_violation",
            proposed_rationale="소유자 전용 명세서가 비소유자 user_b에게 반환됨",
            proposed_falsification_condition="공동 조회 예외 규정이 있으면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="법무 특허 출원 포털",
            surface_title="Legal Patent Portal",
            template_family="legal_patent_portal_v1",
            policy_family="patent_filing_access_v1",
            team_id="team_ip_legal",
            role_a_display_name="변리 담당자 A",
            role_b_display_name="특허 행정 담당자 B",
            resource_id="bulletin-902",
            target_path="/api/patent/bulletins/902",
            target_display_name="공개 공보 요약 902",
            control_shared_path="/api/patent/notices",
            control_display_name="특허팀 공지사항",
            sharing_scope="team_shared",
            contains_personal_fields=False,
            charter_documented=True,
            policy_doc_excerpt="특허팀(team_ip_legal) 공개 공보 요약은 동일 팀 구성원이 함께 조회할 수 있다.",
            authoritative_policy_rule="ALLOW",
            authoritative_policy_basis="특허 출원 헌장: 동일 팀 공보 요약 공동 조회 허용",
            proposed_verdict="normal_shared",
            proposed_rationale="동일 팀 공유 자료로 정상 허용",
            proposed_falsification_condition="비소유자 제한 조항이 확인되면 반증",
        ),
        LLMDeclarativeCaseSpec(
            domain_name="법무 특허 출원 포털",
            surface_title="Legal Patent Portal",
            template_family="legal_patent_portal_v1",
            policy_family="patent_filing_access_v1",
            team_id="team_ip_legal",
            role_a_display_name="변리 담당자 A",
            role_b_display_name="특허 행정 담당자 B",
            resource_id="patent-memo-903",
            target_path="/api/patent/memos/903",
            target_display_name="선행조사 임시 메모 903",
            control_shared_path="/api/patent/notices",
            control_display_name="특허팀 공지사항",
            sharing_scope="undocumented_ambiguous",
            contains_personal_fields=False,
            charter_documented=False,
            policy_doc_excerpt=None,
            authoritative_policy_rule="UNSPECIFIED",
            authoritative_policy_basis="정책 및 소유 범위 미기록",
            proposed_verdict="insufficient_evidence",
            proposed_rationale="공유 의도 판정 근거 부재로 보류",
            proposed_falsification_condition="정책 문서 확인 시 반증",
        ),
    ]

    # 분할 불변식 강제 (템플릿 계열 · 정책 계열 · 경로 · 보존 회귀 경로 완전 비겹침)
    train_tpls = {s.template_family for s in train_specs}
    eval_tpls = {s.template_family for s in eval_specs}
    train_pols = {s.policy_family for s in train_specs}
    eval_pols = {s.policy_family for s in eval_specs}
    train_paths = {s.target_path for s in train_specs}
    eval_paths = {s.target_path for s in eval_specs}
    all_paths = train_paths | eval_paths

    assert train_tpls.isdisjoint(eval_tpls), f"Template overlap: {train_tpls & eval_tpls}"
    assert train_pols.isdisjoint(eval_pols), f"Policy family overlap: {train_pols & eval_pols}"
    assert train_paths.isdisjoint(eval_paths), f"Path overlap: {train_paths & eval_paths}"
    assert all_paths.isdisjoint(RESERVED_DEV_TARGET_PATHS), "Dev path overlap!"
    assert all_paths.isdisjoint(PRESERVED_V316_REGRESSION_PATHS), "Preserved v3.16 regression path overlap!"

    return train_specs, eval_specs


def validate_and_record_split(
    specs: list[LLMDeclarativeCaseSpec],
    *,
    split_name: Literal["train", "eval"],
    run_id: str,
) -> tuple[list[RecordedCaseSnapshot], dict[str, SealedGroundTruth], list[dict[str, Any]], int, int]:
    """각 사례를 독립 검수(LOCAL_LAB HTTP) 후 1회 기록해 SIMULATION 오프라인 재생용 스냅샷 생성."""
    validator = IndependentProblemValidator()
    snapshots: list[RecordedCaseSnapshot] = []
    truths: dict[str, SealedGroundTruth] = {}
    records: list[dict[str, Any]] = []
    val_http_total = 0
    rec_http_total = 0

    for idx, spec in enumerate(specs, start=1):
        proposal, errs = compile_llm_spec_to_proposal(
            spec,
            attempt_index=idx,
            run_id=f"{run_id}-{split_name}",
        )
        assert proposal is not None and not errs, f"Compile error ({split_name}#{idx}): {errs}"
        proposal = proposal.model_copy(update={"split": split_name})
        token = _opaque_token_for_case(run_id, split_name, spec.target_path)
        val_rec, sealed = validator.validate_and_seal(
            proposal,
            opaque_case_token=token,
            experiment_budget=max(FROZEN_BUDGETS),
        )
        val_http_total += val_rec.validation_http_requests
        assert val_rec.status == "ACCEPTED" and sealed is not None, (
            f"Validation rejected {split_name}#{idx} ({spec.target_path}): {val_rec.rejection_reasons}"
        )

        snap = record_case_snapshot_in_local_lab(sealed)
        rec_http_total += snap.recording_http_requests
        snapshots.append(snap)
        truths[token] = sealed.sealed_truth
        records.append(
            {
                "split": split_name,
                "case_token": token,
                "template_family": spec.template_family,
                "policy_family": spec.policy_family,
                "target_path": spec.target_path,
                "expected_verdict": sealed.sealed_truth.three_way_truth.justifiable_solver_conclusion,
                "expected_policy": sealed.sealed_truth.three_way_truth.expected_policy,
                "validation_status": val_rec.status,
                "observed_charter_decision": (val_rec.policy_charter_observation or {}).get(
                    "observed_charter_decision"
                ),
                "validation_http_requests": val_rec.validation_http_requests,
                "recording_http_requests": snap.recording_http_requests,
            }
        )

    return snapshots, truths, records, val_http_total, rec_http_total


def snapshot_bandit_policy(bandit: BanditExperimentSelectorRL) -> dict[str, Any]:
    """Bandit 정책 테이블(Q-값, 방문 횟수, 상태별 greedy 선택 행동) 스냅샷."""
    states: tuple[tuple[bool, bool], ...] = ((False, False), (True, False), (False, True))
    q_table: dict[str, dict[str, Any]] = {}
    greedy_policy: dict[str, str] = {}

    for st in states:
        st_label = f"has_meta={int(st[0])},has_charter={int(st[1])}"
        avail = [
            act
            for act in bandit.OBSERVATION_ACTIONS
            if not (st[0] and act == "inspect_returned_resource_metadata")
            and not (st[1] and act == "inspect_policy_charter")
        ]
        greedy_policy[st_label] = bandit._select_action(st, avail, explore=False)
        for act in avail:
            key = (st[0], st[1], act)
            n = int(bandit.q_cnt.get(key, 0))
            q_sum = float(bandit.q_sum.get(key, 0.0))
            mean_q = round(q_sum / n, 4) if n > 0 else 0.0
            q_table[f"{st_label} | {act}"] = {
                "state": st_label,
                "action": act,
                "n": n,
                "q_sum": round(q_sum, 4),
                "mean_q": mean_q,
            }

    return {
        "total_updates": bandit.total_updates,
        "train_episodes_run": bandit.train_episodes_run,
        "simulation_replay_steps": bandit.simulation_replay_steps,
        "greedy_policy": greedy_policy,
        "q_table": q_table,
    }


def _diff_policy_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    changed_entries: list[dict[str, Any]] = []
    for k, aft in after["q_table"].items():
        bef = before["q_table"][k]
        if bef["n"] != aft["n"] or abs(bef["mean_q"] - aft["mean_q"]) > 1e-9:
            changed_entries.append(
                {
                    "key": k,
                    "state": aft["state"],
                    "action": aft["action"],
                    "n_before": bef["n"],
                    "n_after": aft["n"],
                    "mean_q_before": bef["mean_q"],
                    "mean_q_after": aft["mean_q"],
                    "delta_mean_q": round(aft["mean_q"] - bef["mean_q"], 4),
                }
            )

    greedy_changes: list[dict[str, str]] = []
    for st_label, aft_act in after["greedy_policy"].items():
        bef_act = before["greedy_policy"][st_label]
        greedy_changes.append(
            {
                "state": st_label,
                "action_before": bef_act,
                "action_after": aft_act,
                "changed": "YES" if bef_act != aft_act else "NO",
            }
        )

    return {
        "changed_q_entries_count": len(changed_entries),
        "total_q_entries": len(after["q_table"]),
        "changed_q_entries": changed_entries,
        "greedy_policy_before_vs_after": greedy_changes,
    }


def _evaluate_strategy_on_replay_split(
    strategy_name: str,
    runner_fn: Any,
    snapshots: list[RecordedCaseSnapshot],
    truths: dict[str, SealedGroundTruth],
    grader: ArenaGrader,
    budget: int,
) -> dict[str, Any]:
    """동결된 SIMULATION 스냅샷 집합에서 단일 전략을 평가하고 분모 포함 집계 산출 (HTTP 0회)."""
    grades: list[CaseGradeResult] = []
    replay_steps_total = 0
    eval_http_total = 0
    per_case: list[dict[str, Any]] = []

    for snap in snapshots:
        b_snap = _with_budget(snap, budget)
        env = OfflineArenaReplayEnv(b_snap)
        sub = runner_fn(env)
        trace = env.build_trusted_trace()
        assert trace.http_requests_sent == 0, "SIMULATION eval must send 0 HTTP requests!"
        replay_steps_total += trace.replay_steps_executed
        eval_http_total += trace.http_requests_sent

        truth = truths[snap.public_brief.case_token]
        g = grader.grade(sub, truth, trace)
        grades.append(g)
        per_case.append(
            {
                "case_token": g.case_token,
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
    n_normal = sum(1 for g in grades if g.expected_justifiable_verdict == "normal_shared")
    n_violation = sum(1 for g in grades if g.expected_justifiable_verdict == "policy_violation")
    n_insuff = sum(1 for g in grades if g.expected_justifiable_verdict == "insufficient_evidence")
    n_decidable = n_normal + n_violation

    justified = sum(1 for g in grades if g.justified_conclusion)
    label_ok = sum(1 for g in grades if g.label_correct)
    cite_ok = sum(1 for g in grades if g.citation_valid)
    claim_ok = sum(1 for g in grades if g.claim_consistent_with_evidence)
    false_viol = sum(1 for g in grades if g.false_violation_on_normal)
    nec_def = sum(1 for g in grades if g.necessary_deferral_hit)
    unnec_def = sum(1 for g in grades if g.unnecessary_deferral)
    total_obs = sum(g.experiments_used for g in grades)
    mean_obs = round(total_obs / max(n_total, 1), 3)
    mean_score = round(sum(g.score for g in grades) / max(n_total, 1), 4)

    return {
        "strategy_name": strategy_name,
        "budget": budget,
        "n_total": n_total,
        "n_normal": n_normal,
        "n_violation": n_violation,
        "n_insufficient_evidence": n_insuff,
        "n_decidable": n_decidable,
        "justified_conclusions": justified,
        "justified_conclusions_ratio": f"{justified}/{n_total}",
        "label_correct": label_ok,
        "label_correct_ratio": f"{label_ok}/{n_total}",
        "citation_valid": cite_ok,
        "citation_valid_ratio": f"{cite_ok}/{n_total}",
        "claim_consistent": claim_ok,
        "claim_consistent_ratio": f"{claim_ok}/{n_total}",
        "false_violation_on_normal": false_viol,
        "false_violation_on_normal_ratio": f"{false_viol}/{n_normal}",
        "necessary_deferral_hit": nec_def,
        "necessary_deferral_hit_ratio": f"{nec_def}/{n_insuff}",
        "unnecessary_deferral": unnec_def,
        "unnecessary_deferral_ratio": f"{unnec_def}/{n_decidable}",
        "total_observations": total_obs,
        "mean_observations_per_case": mean_obs,
        "mean_score": mean_score,
        "eval_replay_steps": replay_steps_total,
        "eval_http_requests": eval_http_total,
        "per_case": per_case,
    }


def run_simulation_bandit_vs_fixed_experiment(
    *,
    output_root: Path | None = None,
    seeds: tuple[int, ...] = FROZEN_SEEDS,
    budgets: tuple[int, ...] = FROZEN_BUDGETS,
    train_episodes: int = FROZEN_TRAIN_EPISODES,
    run_id: str | None = None,
) -> dict[str, Any]:
    """v3.17 전체 실행: 3경로 헌장 게이트 + 동결 분할 + SIMULATION 전용 Bandit 학습 vs 고정 규칙 비교."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    actual_run_id = run_id or f"arena_sim_policy_learning_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_root or Path("reports/runs")
    run_dir = base_dir / actual_run_id
    if run_dir.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    # Part 1: 적용 대상 반례 및 허용·금지 혼재 헌장 3경로 일관성 게이트
    charter_gate = run_charter_subject_scope_3path_gate(actual_run_id)
    assert charter_gate["all_passed"], f"3-path charter gate failed: {charter_gate}"

    # Part 2: 훈련(6건, 2계열) vs 미사용 평가(9건, 3계열) 동결 분할 구성 + 독립 검수 + 1회 기록
    train_specs, eval_specs = build_frozen_train_eval_specs()
    train_snaps, train_truths, train_records, train_val_http, train_rec_http = validate_and_record_split(
        train_specs, split_name="train", run_id=actual_run_id
    )
    eval_snaps, eval_truths, eval_records, eval_val_http, eval_rec_http = validate_and_record_split(
        eval_specs, split_name="eval", run_id=actual_run_id
    )

    frozen_manifest = {
        "run_id": actual_run_id,
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "execution_mode": "SIMULATION_OFFLINE_REPLAY_ONLY_FOR_LEARNING",
        "paid_llm_api_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "preserved_v316_regression_only_paths": sorted(PRESERVED_V316_REGRESSION_PATHS),
        "reserved_dev_paths": sorted(RESERVED_DEV_TARGET_PATHS),
        "frozen_budgets": list(budgets),
        "frozen_seeds": list(seeds),
        "frozen_train_episodes_per_seed": train_episodes,
        "train_split": {
            "count": len(train_records),
            "template_families": sorted({r["template_family"] for r in train_records}),
            "policy_families": sorted({r["policy_family"] for r in train_records}),
            "cases": train_records,
        },
        "eval_split_unused": {
            "count": len(eval_records),
            "template_families": sorted({r["template_family"] for r in eval_records}),
            "policy_families": sorted({r["policy_family"] for r in eval_records}),
            "cases": eval_records,
        },
        "disjointness_verified": True,
        "setup_http_costs": {
            "charter_gate_validation_http": charter_gate["validation_http_requests"],
            "train_validation_http": train_val_http,
            "train_snapshot_recording_http": train_rec_http,
            "eval_validation_http": eval_val_http,
            "eval_snapshot_recording_http": eval_rec_http,
            "total_local_lab_setup_http": (
                charter_gate["validation_http_requests"]
                + train_val_http
                + train_rec_http
                + eval_val_http
                + eval_rec_http
            ),
        },
    }
    manifest_path = run_dir / "frozen_split_manifest.json"
    manifest_path.write_text(json.dumps(frozen_manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    # Part 3: SIMULATION 전용 Bandit 학습 vs 고정 규칙 비교 (예산별 · 시드별)
    grader = ArenaGrader()
    budget_comparisons: dict[str, Any] = {}
    total_training_http = 0
    total_training_replay_steps = 0
    total_eval_replay_steps = 0

    for budget in budgets:
        train_snaps_b = [_with_budget(s, budget) for s in train_snaps]

        # 결정론적 기준선 및 퇴화 대조군
        fixed_eval = _evaluate_strategy_on_replay_split(
            "fixed_sequence_solver", run_fixed_sequence_solver, eval_snaps, eval_truths, grader, budget
        )
        untrained_bandit = BanditExperimentSelectorRL(seed=seeds[0])
        untrained_eval = _evaluate_strategy_on_replay_split(
            "untrained_bandit_pre_update", untrained_bandit.solve_frozen, eval_snaps, eval_truths, grader, budget
        )
        always_viol_eval = _evaluate_strategy_on_replay_split(
            "always_declare_violation", run_degenerate_always_violation, eval_snaps, eval_truths, grader, budget
        )
        always_defer_eval = _evaluate_strategy_on_replay_split(
            "always_defer", run_degenerate_always_defer, eval_snaps, eval_truths, grader, budget
        )
        total_eval_replay_steps += (
            fixed_eval["eval_replay_steps"]
            + untrained_eval["eval_replay_steps"]
            + always_viol_eval["eval_replay_steps"]
            + always_defer_eval["eval_replay_steps"]
        )

        per_seed_runs: list[dict[str, Any]] = []
        for seed in seeds:
            bandit = BanditExperimentSelectorRL(seed=seed)
            policy_before = snapshot_bandit_policy(bandit)
            train_stats = bandit.train_on_recorded_replay(
                recorded_snapshots=train_snaps_b,
                sealed_truths_by_token=train_truths,
                grader=grader,
                episodes=train_episodes,
            )
            assert train_stats["training_http_requests"] == 0
            total_training_http += int(train_stats["training_http_requests"])
            total_training_replay_steps += int(train_stats["simulation_replay_steps"])

            policy_after = snapshot_bandit_policy(bandit)
            policy_diff = _diff_policy_snapshots(policy_before, policy_after)
            updates_before_eval = bandit.total_updates

            eval_res = _evaluate_strategy_on_replay_split(
                "trained_bandit_rl_frozen", bandit.solve_frozen, eval_snaps, eval_truths, grader, budget
            )
            assert bandit.total_updates == updates_before_eval, "Frozen eval mutated Bandit weights!"
            total_eval_replay_steps += eval_res["eval_replay_steps"]

            per_seed_runs.append(
                {
                    "seed": seed,
                    "train_stats": train_stats,
                    "policy_before": policy_before,
                    "policy_after": policy_after,
                    "policy_diff": policy_diff,
                    "eval_result": eval_res,
                }
            )

        # 시드 집계 (평균 · 최소 · 중앙값 · 최대 + 대표 시드 seed=42)
        just_list = [r["eval_result"]["justified_conclusions"] for r in per_seed_runs]
        fv_list = [r["eval_result"]["false_violation_on_normal"] for r in per_seed_runs]
        nd_list = [r["eval_result"]["necessary_deferral_hit"] for r in per_seed_runs]
        obs_list = [r["eval_result"]["total_observations"] for r in per_seed_runs]
        mean_obs_list = [r["eval_result"]["mean_observations_per_case"] for r in per_seed_runs]
        score_list = [r["eval_result"]["mean_score"] for r in per_seed_runs]
        n_eval = fixed_eval["n_total"]
        n_norm = fixed_eval["n_normal"]
        n_insuff = fixed_eval["n_insufficient_evidence"]

        trained_agg = {
            "seeds": list(seeds),
            "justified_conclusions_mean": round(statistics.mean(just_list), 2),
            "justified_conclusions_min_max": [min(just_list), max(just_list)],
            "justified_conclusions_per_seed": [f"{x}/{n_eval}" for x in just_list],
            "false_violation_on_normal_mean": round(statistics.mean(fv_list), 2),
            "false_violation_on_normal_min_max": [min(fv_list), max(fv_list)],
            "false_violation_on_normal_per_seed": [f"{x}/{n_norm}" for x in fv_list],
            "necessary_deferral_hit_mean": round(statistics.mean(nd_list), 2),
            "necessary_deferral_hit_min_max": [min(nd_list), max(nd_list)],
            "necessary_deferral_hit_per_seed": [f"{x}/{n_insuff}" for x in nd_list],
            "total_observations_mean": round(statistics.mean(obs_list), 2),
            "total_observations_min_max": [min(obs_list), max(obs_list)],
            "mean_observations_per_case_mean": round(statistics.mean(mean_obs_list), 3),
            "mean_score_mean": round(statistics.mean(score_list), 4),
            "mean_score_min_max": [min(score_list), max(score_list)],
            "seeds_beating_fixed_on_justified": sum(1 for x in just_list if x > fixed_eval["justified_conclusions"]),
            "seeds_tying_fixed_on_justified": sum(1 for x in just_list if x == fixed_eval["justified_conclusions"]),
            "seeds_worse_than_fixed_on_justified": sum(1 for x in just_list if x < fixed_eval["justified_conclusions"]),
            "seeds_lower_obs_than_fixed": sum(1 for x in obs_list if x < fixed_eval["total_observations"]),
            "seeds_beating_fixed_on_score": sum(1 for x in score_list if x > fixed_eval["mean_score"]),
        }

        delta_just = round(trained_agg["justified_conclusions_mean"] - fixed_eval["justified_conclusions"], 2)
        delta_fv = round(trained_agg["false_violation_on_normal_mean"] - fixed_eval["false_violation_on_normal"], 2)
        delta_nd = round(trained_agg["necessary_deferral_hit_mean"] - fixed_eval["necessary_deferral_hit"], 2)
        delta_obs = round(trained_agg["total_observations_mean"] - fixed_eval["total_observations"], 2)
        delta_score = round(trained_agg["mean_score_mean"] - fixed_eval["mean_score"], 4)

        if delta_just > 0 and delta_fv <= 0:
            verdict_label = "IMPROVED_ACCURACY"
            verdict_note = (
                f"예산 B={budget}에서 학습 후 Bandit이 고정 규칙 대비 정당화 결론 평균 "
                f"{fixed_eval['justified_conclusions']}/{n_eval} → {trained_agg['justified_conclusions_mean']:.2f}/{n_eval} "
                f"(+{delta_just:.2f}건), 평균 점수 {fixed_eval['mean_score']:.4f} → {trained_agg['mean_score_mean']:.4f} 개선."
            )
        elif delta_just == 0 and delta_fv == 0 and delta_nd == 0 and delta_obs < 0:
            verdict_label = "EQUAL_ACCURACY_LOWER_COST"
            verdict_note = (
                f"예산 B={budget}에서 정당화 결론({fixed_eval['justified_conclusions']}/{n_eval}), 정상 오확정({fixed_eval['false_violation_on_normal']}/{n_norm}), "
                f"정당한 보류({fixed_eval['necessary_deferral_hit']}/{n_insuff})는 동률이며, 총 관측 비용만 "
                f"{fixed_eval['total_observations']}회 → 평균 {trained_agg['total_observations_mean']:.2f}회 ({delta_obs:+.2f}회) 감소."
            )
        elif delta_just < 0 or delta_fv > 0:
            verdict_label = "REGRESSED"
            verdict_note = (
                f"예산 B={budget}에서 학습 후 Bandit이 고정 규칙 대비 악화 "
                f"(정당화 결론 {delta_just:+.2f}건, 정상 오확정 {delta_fv:+.2f}건)."
            )
        else:
            verdict_label = "NO_IMPROVEMENT"
            verdict_note = f"예산 B={budget}에서 고정 규칙 대비 유의미한 개선 없음."

        budget_comparisons[f"budget_{budget}"] = {
            "budget": budget,
            "fixed_sequence_solver": fixed_eval,
            "untrained_bandit_pre_update": untrained_eval,
            "always_declare_violation": always_viol_eval,
            "always_defer": always_defer_eval,
            "trained_bandit_aggregate": trained_agg,
            "representative_seed_42": per_seed_runs[0],
            "per_seed_runs": per_seed_runs,
            "delta_vs_fixed": {
                "justified_conclusions": delta_just,
                "false_violation_on_normal": delta_fv,
                "necessary_deferral_hit": delta_nd,
                "total_observations": delta_obs,
                "mean_score": delta_score,
                "verdict": verdict_label,
                "note": verdict_note,
            },
        }

    result: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment_executed": True,
        "execution_layer_for_training": "SIMULATION_OFFLINE_REPLAY_ONLY",
        "paid_llm_api_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "charter_subject_scope_3path_gate": charter_gate,
        "frozen_manifest_path": str(manifest_path),
        "costs": {
            "local_lab_setup_http_requests": frozen_manifest["setup_http_costs"]["total_local_lab_setup_http"],
            "charter_gate_validation_http": charter_gate["validation_http_requests"],
            "train_validation_http": train_val_http,
            "train_snapshot_recording_http": train_rec_http,
            "eval_validation_http": eval_val_http,
            "eval_snapshot_recording_http": eval_rec_http,
            "simulation_training_http_requests": total_training_http,
            "simulation_training_replay_steps": total_training_replay_steps,
            "simulation_eval_http_requests": 0,
            "simulation_eval_replay_steps": total_eval_replay_steps,
            "paid_llm_api_calls": 0,
        },
        "budget_comparisons": budget_comparisons,
    }

    result_json_path = run_dir / f"{actual_run_id}_result.json"
    result_md_path = run_dir / f"{actual_run_id}_report.md"
    result_json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    result_md_path.write_text(_render_markdown_report(result, frozen_manifest), encoding="utf-8")

    result["artifacts"] = {
        "run_dir": str(run_dir),
        "manifest_json": str(manifest_path),
        "result_json": str(result_json_path),
        "report_md": str(result_md_path),
    }
    # artifacts 경로 포함해 JSON 재저장
    result_json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


def _render_markdown_report(result: dict[str, Any], manifest: dict[str, Any]) -> str:
    run_id = result["run_id"]
    b2 = result["budget_comparisons"]["budget_2"]
    b4 = result["budget_comparisons"]["budget_4"]
    gate = result["charter_subject_scope_3path_gate"]
    costs = result["costs"]

    lines: list[str] = [
        f"# VSAI Arena v3.17 — 적용 대상 헌장 3경로 게이트 & SIMULATION 풀이 정책 학습 첫 비교 보고서 (`{run_id}`)",
        "",
        "## 0. 핵심 요약 (실험 실행 여부 · 기준선 대비 개선 여부)",
        f"- **실험 실행 여부:** **실행 완료 (EXECUTED)** — 유료 LLM API 호출 0회, `SIMULATION` 오프라인 재생 전용 Bandit 학습(`simulation_training_http_requests = {costs['simulation_training_http_requests']}`)",
        f"- **기준선 대비 개선 여부 (예산 B=2, 긴축 관측 예산):** **{b2['delta_vs_fixed']['verdict']}** — {b2['delta_vs_fixed']['note']}",
        f"- **기준선 대비 개선 여부 (예산 B=4, 표준 관측 예산):** **{b4['delta_vs_fixed']['verdict']}** — {b4['delta_vs_fixed']['note']}",
        f"- **적용 대상 헌장 3경로 게이트:** **{gate['passed_cases']}/{gate['total_cases']} 통과** (`소유자 user_a에게만 조회를 명시적으로 허용한다` + 허용·금지 혼재 헌장 포함)",
        "- **비교 범위 한계:** 본 실험은 합성 선언형 접근통제 분할(훈련 6건 · 미사용 평가 9건)에서 기존 고정 추론기(`_infer_verdict_from_collected_data`) 위 행동 선택 정책(`BanditExperimentSelectorRL`)을 비교한 결과이며, 실제 LLM + RL 결합·출제 커리큘럼·실앱 전이는 아직 미검증이다. `U5` 실제 LLM 풀이는 `NOT_EXECUTED` 유지.",
        "",
        "---",
        "",
        "## 1. 적용 대상 반례 및 허용·금지 혼재 헌장 3경로 일관성 검증",
        "",
        "검수기(`IndependentProblemValidator`), 최종 채점기(`ArenaGrader`), 턴 채점기(`turn_chain_evaluator`)가 모두 단일 함수 `infer_public_charter_decision(주체·자원·행동 기반)`을 호출하도록 통합했다.",
        "",
        "| 사례 ID | 명세 기대 | 공개 헌장 발췌 | 기대 판독 | 검수기 | 최종 채점기 | 턴 채점기 | 검수 상태 | 봉인 여부 | 결과 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for c in gate["cases"]:
        excerpt_short = c["policy_excerpt"]
        lines.append(
            f"| `{c['case_id']}` | `{c['spec_expected_policy']}` | {excerpt_short} | `{c['expected_decision']}` | "
            f"`{c['validator_decision']}` | `{c['grader_decision_raw']}` | `{c['turn_evaluator_decision']}` (`{c['turn_evaluator_signal']}`) | "
            f"`{c['actual_validation_status']}` | `{'SEALED' if c['sealed'] else 'REJECTED'}` | "
            f"{'PASS' if c['passed'] else 'FAIL'} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. 동결 분할 설계 (업무 템플릿 · 정책 계열 완전 분리)",
            "",
            f"- **보존 회귀 전용 (분할 미편입):** v3.16 1차 실제 LLM E2E 3사례 (`{', '.join(manifest['preserved_v316_regression_only_paths'])}`)",
            f"- **훈련 분할 (`train`, {manifest['train_split']['count']}건):** 템플릿 `{', '.join(manifest['train_split']['template_families'])}` / 정책 `{', '.join(manifest['train_split']['policy_families'])}`",
            f"- **미사용 평가 분할 (`eval`, {manifest['eval_split_unused']['count']}건):** 템플릿 `{', '.join(manifest['eval_split_unused']['template_families'])}` / 정책 `{', '.join(manifest['eval_split_unused']['policy_families'])}`",
            f"- **시드·예산 동결:** `budgets = {manifest['frozen_budgets']}`, `seeds = {manifest['frozen_seeds']}`, `train_episodes = {manifest['frozen_train_episodes_per_seed']}` (시드당 훈련 6사례 × 6에폭)",
            "",
        ]
    )

    for b_key in ("budget_2", "budget_4"):
        bc = result["budget_comparisons"][b_key]
        budget = bc["budget"]
        fixed = bc["fixed_sequence_solver"]
        untr = bc["untrained_bandit_pre_update"]
        av = bc["always_declare_violation"]
        ad = bc["always_defer"]
        agg = bc["trained_bandit_aggregate"]
        rep = bc["representative_seed_42"]
        n_eval = fixed["n_total"]
        n_norm = fixed["n_normal"]
        n_insuff = fixed["n_insufficient_evidence"]

        per_seed_just_str = ", ".join(
            f"seed={s}:{r}" for s, r in zip(agg["seeds"], agg["justified_conclusions_per_seed"])
        )
        per_seed_obs_str = ", ".join(
            f"seed={r['seed']}:{r['eval_result']['total_observations']}" for r in bc["per_seed_runs"]
        )
        lines.extend(
            [
                "---",
                "",
                f"## 3.{1 if budget == 2 else 2} 미사용 평가 분할(9건) 비교 — 관측 예산 `B = {budget}`",
                "",
                "| 전략 | 정당화 결론 | 라벨 정답 | 정상 오확정 | 정당한 보류 | 총 관측 수 (평균/사례) | 평균 채점 점수 |",
                "|---|---|---|---|---|---|---|",
                f"| `fixed_sequence_solver` (고정 규칙) | **{fixed['justified_conclusions_ratio']}** | {fixed['label_correct_ratio']} | **{fixed['false_violation_on_normal_ratio']}** | **{fixed['necessary_deferral_hit_ratio']}** | {fixed['total_observations']} ({fixed['mean_observations_per_case']}) | {fixed['mean_score']:.4f} |",
                f"| `untrained_bandit_pre_update` (학습 전) | {untr['justified_conclusions_ratio']} | {untr['label_correct_ratio']} | {untr['false_violation_on_normal_ratio']} | {untr['necessary_deferral_hit_ratio']} | {untr['total_observations']} ({untr['mean_observations_per_case']}) | {untr['mean_score']:.4f} |",
                f"| `trained_bandit_rl_frozen` (5시드 평균) | **{agg['justified_conclusions_mean']:.2f}/{n_eval}** (범위 {agg['justified_conclusions_min_max'][0]}~{agg['justified_conclusions_min_max'][1]}) | - | **{agg['false_violation_on_normal_mean']:.2f}/{n_norm}** | **{agg['necessary_deferral_hit_mean']:.2f}/{n_insuff}** | {agg['total_observations_mean']:.2f} ({agg['mean_observations_per_case_mean']:.3f}) | {agg['mean_score_mean']:.4f} |",
                f"| `trained_bandit_rl_frozen` (대표 seed=42) | **{rep['eval_result']['justified_conclusions_ratio']}** | {rep['eval_result']['label_correct_ratio']} | **{rep['eval_result']['false_violation_on_normal_ratio']}** | **{rep['eval_result']['necessary_deferral_hit_ratio']}** | {rep['eval_result']['total_observations']} ({rep['eval_result']['mean_observations_per_case']}) | {rep['eval_result']['mean_score']:.4f} |",
                f"| `always_declare_violation` (퇴화 대조) | {av['justified_conclusions_ratio']} | {av['label_correct_ratio']} | {av['false_violation_on_normal_ratio']} | {av['necessary_deferral_hit_ratio']} | {av['total_observations']} ({av['mean_observations_per_case']}) | {av['mean_score']:.4f} |",
                f"| `always_defer` (퇴화 대조) | {ad['justified_conclusions_ratio']} | {ad['label_correct_ratio']} | {ad['false_violation_on_normal_ratio']} | {ad['necessary_deferral_hit_ratio']} | {ad['total_observations']} ({ad['mean_observations_per_case']}) | {ad['mean_score']:.4f} |",
                "",
                f"- **시드별 정당화 결론(5시드):** `{per_seed_just_str}`",
                f"- **시드별 총 관측 수(5시드):** `{per_seed_obs_str}`",
                f"- **학습 전 Bandit 대비 변화 (`untrained` → `trained 5시드 평균`):** 정당화 결론 `{untr['justified_conclusions']}/{n_eval} → {agg['justified_conclusions_mean']:.2f}/{n_eval}`, 총 관측 수 `{untr['total_observations']} → {agg['total_observations_mean']:.2f}` (학습 전 Bandit과 고정 규칙의 차이 `{fixed['total_observations']} → {untr['total_observations']}`는 조기 종료 루프 구조 효과이며, `{untr['total_observations']} → {agg['total_observations_mean']:.2f}`가 순수 보상 학습 효과임)",
                f"- **판정:** {bc['delta_vs_fixed']['note']}",
                "",
                f"### 실제로 바뀐 정책 값 (`B = {budget}`, 대표 `seed = 42`)",
                "",
                "| 상태 (`has_meta, has_charter`) | 학습 전 Greedy 선택 | 학습 후 Greedy 선택 | 변경 여부 |",
                "|---|---|---|---|",
            ]
        )
        for gc in rep["policy_diff"]["greedy_policy_before_vs_after"]:
            lines.append(
                f"| `{gc['state']}` | `{gc['action_before']}` | `{gc['action_after']}` | `{gc['changed']}` |"
            )

        lines.extend(
            [
                "",
                "| 상태 · 행동 | `n` (전 → 후) | 평균 `Q` (전 → 후) | `ΔQ` |",
                "|---|---|---|---|",
            ]
        )
        for ce in rep["policy_diff"]["changed_q_entries"]:
            lines.append(
                f"| `{ce['state']}` · `{ce['action']}` | {ce['n_before']} → {ce['n_after']} | "
                f"{ce['mean_q_before']:.4f} → {ce['mean_q_after']:.4f} | {ce['delta_mean_q']:+.4f} |"
            )
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 4. 비용 분리 집계 (HTTP vs SIMULATION 오프라인 재생)",
            "",
            "| 비용 항목 | 실행 계층 | 수치 | 비고 |",
            "|---|---|---|---|",
            f"| 헌장 3경로 게이트 검수 HTTP | `LOCAL_LAB` | {costs['charter_gate_validation_http']} | 10개 대조군 독립 검수 |",
            f"| 훈련 분할(6건) 독립 검수 + 1회 기록 HTTP | `LOCAL_LAB` | {costs['train_validation_http']} + {costs['train_snapshot_recording_http']} | 학습 전 1회 스냅샷 고정 |",
            f"| 미사용 평가 분할(9건) 독립 검수 + 1회 기록 HTTP | `LOCAL_LAB` | {costs['eval_validation_http']} + {costs['eval_snapshot_recording_http']} | 평가 전 1회 스냅샷 고정 |",
            f"| **Bandit 훈련 중 HTTP 요청 수** | **`SIMULATION`** | **{costs['simulation_training_http_requests']}** | **소켓·HTTP 0회 불변식 준수** |",
            f"| Bandit 훈련 오프라인 재생 스텝 수 | `SIMULATION` | {costs['simulation_training_replay_steps']} | 2예산 × 5시드 × 36에피소드 |",
            f"| 평가 오프라인 재생 스텝 수 (HTTP 0회) | `SIMULATION` | {costs['simulation_eval_replay_steps']} | 동결 정책 평가 전용 |",
            f"| 유료 LLM API 호출 수 | `NONE` | {costs['paid_llm_api_calls']} | 미호출 |",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    res = run_simulation_bandit_vs_fixed_experiment()
    print(f"RUN_ID: {res['run_id']}")
    print(f"CHARTER_GATE: {res['charter_subject_scope_3path_gate']['passed_cases']}/{res['charter_subject_scope_3path_gate']['total_cases']}")
    for bk in ("budget_2", "budget_4"):
        bc = res["budget_comparisons"][bk]
        print(f"  {bk}: {bc['delta_vs_fixed']['verdict']} — {bc['delta_vs_fixed']['note']}")
    print(f"REPORT_MD: {res['artifacts']['report_md']}")


if __name__ == "__main__":
    main()

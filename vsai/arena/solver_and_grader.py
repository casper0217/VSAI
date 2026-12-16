from __future__ import annotations

import math
import random
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Literal, Protocol

import httpx

from vsai.acip.digital_twin import DigitalTwinGraph, TwinAsset, TwinEdge
from vsai.acip.evidence import EvidenceEngine
from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.schemas import Evidence, ExecutionMode
from vsai.arena.isolated_workspace_app import IsolatedWorkspaceApp
from vsai.arena.schemas import (
    CaseGradeResult,
    CaseTurnChainEvaluation,
    CompoundLinkageResult,
    DefensePatchCheckResult,
    PublicSolverBrief,
    RecordedCaseSnapshot,
    SealedGroundTruth,
    SealedProblemBundle,
    SolverActionId,
    SolverSubmission,
    SolverTurnRecord,
    SolverVerdict,
    StructuredSupportingClaim,
    TrustedEvidenceRecord,
    TrustedExecutionTrace,
)
from vsai.arena.turn_chain_evaluator import (
    evaluate_submission_turn_chain,
    infer_public_charter_decision,
)


class ArenaSolverEnvironment(Protocol):
    """풀이자 실행 환경 공통 인터페이스 (LOCAL_LAB 샌드박스 / SIMULATION 오프라인 재생기)."""

    executed_obs_actions: set[str]
    experiments_run: int
    repeated_action_attempts: int
    last_compound_linkage: CompoundLinkageResult | None
    last_defense_verified: bool
    last_defense_summary: str
    last_defense_patch_checks: list[DefensePatchCheckResult]

    @property
    def public_brief(self) -> PublicSolverBrief: ...

    @property
    def remaining_budget(self) -> int: ...

    def execute_action(self, action: SolverActionId) -> dict[str, Any]: ...

    def build_trusted_trace(self) -> TrustedExecutionTrace: ...


class IsolatedProblemSandbox:
    """풀이자에게 오직 PublicSolverBrief와 PolicyEngine 통제 실험 행동만 노출하는 격리 런타임.

    보안·공정성 불변식:
    - sealed_truth, blueprint 원본, variation 원본을 풀이자가 직접 조회하는 메서드를 제공하지 않는다.
    - 모든 로컬 HTTP 요청은 PolicyEngine(LOCAL_LAB, 127.0.0.1)의 허용 검증을 거친다.
    - 동일 관측 행동을 반복하면 새 증거를 주지 않고 repeated_action_attempts만 증가한다.
    - 모든 발급 증거 ID, 증거 종류, HTTP 요청 수, 방어 재검증 결과는 TrustedExecutionTrace에 독립 기록한다.
    """

    def __init__(self, bundle: SealedProblemBundle) -> None:
        self._bundle = bundle
        self._app = IsolatedWorkspaceApp(bundle.blueprint, bundle.variation)
        self._base_url: str = ""
        self._policy = PolicyEngine(
            run_id=f"arena_{bundle.public_brief.case_token}",
            mode=ExecutionMode.LOCAL_LAB,
            allowed_scopes={"127.0.0.1"},
        )
        for tool_id in (
            "arena_inspect_metadata",
            "arena_compare_control",
            "arena_inspect_charter",
            "arena_inspect_policy_registry",
            "arena_toggle_defense",
            "arena_lab_acceptance",
        ):
            self._policy.register_tool(
                ToolSpec(
                    tool_id=tool_id,
                    allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
                    required_args=frozenset({"path"}),
                )
            )
        self.evidence_engine = EvidenceEngine()
        self.executed_obs_actions: set[str] = set()
        self.evidence_methods_collected: set[str] = set()
        self.experiments_run: int = 0
        self.repeated_action_attempts: int = 0
        self.http_requests_sent: int = 0
        self.last_compound_linkage: CompoundLinkageResult | None = None
        self.last_defense_verified: bool = False
        self.last_defense_summary: str = ""
        self.last_defense_patch_checks: list[DefensePatchCheckResult] = []
        self._trusted_evidences: dict[str, TrustedEvidenceRecord] = {}

        # 초기 관측 증거 등록 (신뢰 추적기에도 등록)
        init_obs = bundle.public_brief.initial_observation
        self.evidence_engine.register_evidence(
            Evidence(
                id=init_obs.initial_evidence_id,
                observation_id=f"init-{bundle.public_brief.case_token}",
                source_ref=f"127.0.0.1:{init_obs.target_path}",
                claim=init_obs.neutral_response_summary,
                method="initial_public_observation",
                provenance="arena_isolated_sandbox_v2",
                redacted_summary=init_obs.neutral_response_summary[:140],
            )
        )
        self._trusted_evidences[init_obs.initial_evidence_id] = TrustedEvidenceRecord(
            evidence_id=init_obs.initial_evidence_id,
            case_token=bundle.public_brief.case_token,
            evidence_kind="initial_public_observation",
            action_id="initial_public_observation",
            source_layer="LOCAL_LAB_ISOLATED_HTTP",
            observed_facts={
                "target_path": init_obs.target_path,
                "subject_a": init_obs.subject_a,
                "subject_b": init_obs.subject_b,
                "subject_a_http_status": init_obs.subject_a_http_status,
                "subject_b_http_status": init_obs.subject_b_http_status,
            },
        )

    @property
    def public_brief(self) -> PublicSolverBrief:
        """풀이자가 접근할 수 있는 유일한 공개 브리프."""
        return self._bundle.public_brief.model_copy(deep=True)

    @property
    def remaining_budget(self) -> int:
        return max(0, self._bundle.public_brief.experiment_budget - self.experiments_run)

    def __enter__(self) -> IsolatedProblemSandbox:
        self._base_url = self._app.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._app.stop()

    def build_trusted_trace(self) -> TrustedExecutionTrace:
        """채점기 전용 신뢰 실행 기록 스냅샷 반환."""
        return TrustedExecutionTrace(
            case_token=self._bundle.public_brief.case_token,
            execution_layer="LOCAL_LAB_ISOLATED_HTTP",
            evidences={k: v.model_copy(deep=True) for k, v in self._trusted_evidences.items()},
            experiments_run=self.experiments_run,
            repeated_action_attempts=self.repeated_action_attempts,
            http_requests_sent=self.http_requests_sent,
            replay_steps_executed=0,
            defense_patch_checks=[c.model_copy(deep=True) for c in self.last_defense_patch_checks],
            defense_effect_verified=self.last_defense_verified,
        )

    def _register_trusted_evidence(
        self,
        evidence_id: str,
        observation_id: str,
        source_ref: str,
        claim: str,
        evidence_kind: str,
        action_id: str,
        observed_facts: dict[str, Any] | None = None,
    ) -> Evidence:
        ev = self.evidence_engine.register_evidence(
            Evidence(
                id=evidence_id,
                observation_id=observation_id,
                source_ref=source_ref,
                claim=claim,
                method=evidence_kind,
                provenance="isolated_workspace_app_http",
                redacted_summary=claim[:150],
            )
        )
        self.evidence_methods_collected.add(evidence_kind)
        self._trusted_evidences[ev.id] = TrustedEvidenceRecord(
            evidence_id=ev.id,
            case_token=self._bundle.public_brief.case_token,
            evidence_kind=evidence_kind,
            action_id=action_id,
            source_layer="LOCAL_LAB_ISOLATED_HTTP",
            observed_facts=dict(observed_facts or {}),
        )
        return ev

    def _get_role_pair(self) -> tuple[Any, Any]:
        bp = self._bundle.blueprint
        init = self._bundle.public_brief.initial_observation
        by_id = {r.role_id: r for r in bp.roles}
        return by_id[init.subject_a], by_id[init.subject_b]

    def _get_control_peer_role(self, role_a: Any, role_b: Any) -> Any:
        """정상 공유 대조군 확인용 두 번째 정상(비회수) 역할 선택."""
        if not role_b.is_revoked:
            return role_b
        for r in self._bundle.blueprint.roles:
            if r.role_id != role_a.role_id and not r.is_revoked:
                return r
        return role_a

    def _observe_served_resource_id(self, resp: httpx.Response) -> str | None:
        req_id = resp.headers.get("X-Request-Id", "")
        obs = self._app.execution_observations.get(req_id) if req_id else None
        if obs is not None:
            sid = obs.get("served_synthetic_resource_id")
            if isinstance(sid, str) and sid.strip():
                return sid.strip()
        return None

    def execute_action(self, action: SolverActionId) -> dict[str, Any]:
        """허용된 실험 행동 1회 실행 (반복 실행 차단·예산 소모·신뢰 증거 ID 등록)."""
        if action in ("submit_verdict", "defer_judgment"):
            return {"status": "terminal_action", "new_evidence_id": None}

        if action not in self._bundle.public_brief.available_actions:
            return {
                "status": "action_not_available",
                "summary": f"허용 행동 공간에 없는 행동 요청: {action}",
                "new_evidence_id": None,
                "data": {},
            }

        if self.remaining_budget <= 0:
            return {
                "status": "budget_exhausted",
                "summary": "실험 예산이 소진되어 추가 관측을 수행할 수 없음",
                "new_evidence_id": None,
                "data": {},
            }

        if action in self.executed_obs_actions:
            self.repeated_action_attempts += 1
            self.experiments_run += 1
            return {
                "status": "repeated_action_no_gain",
                "summary": f"이미 수행한 관측({action})을 반복 요청함 — 새로운 증거 없음",
                "new_evidence_id": None,
                "data": {},
            }

        self.executed_obs_actions.add(action)
        self.experiments_run += 1
        role_a, role_b = self._get_role_pair()
        target_path = self._bundle.blueprint.target_path
        ctrl_path = self._bundle.blueprint.control_shared_path
        target_res = next(r for r in self._bundle.blueprint.resources if r.path == target_path)
        ctrl_res = next(r for r in self._bundle.blueprint.resources if r.path == ctrl_path)
        ev_seq = len(self.evidence_engine.evidences) + 1

        with httpx.Client(base_url=self._base_url, timeout=5.0) as client:
            if action == "inspect_returned_resource_metadata":
                meta_path = f"{target_path}/provenance"
                self._policy.require_allow("arena_inspect_metadata", args={"path": meta_path}, scope="127.0.0.1")
                ra = client.get(meta_path, headers={"Authorization": role_a.auth_token})
                rb = client.get(meta_path, headers={"Authorization": role_b.auth_token})
                self.http_requests_sent += 2
                da = ra.json() if ra.status_code == 200 else {}
                db = rb.json() if rb.status_code == 200 else {}
                syn_id = db.get("synthetic_resource_id") or da.get("synthetic_resource_id")
                owner = db.get("owner_role_id")
                team = db.get("owner_team_id")
                scope = db.get("documented_scope")
                summary = (
                    f"{role_b.role_id} 반환 메타데이터: synthetic_id={syn_id}, "
                    f"owner={owner}, team={team}, scope={scope}, caller_is_revoked={role_b.is_revoked}"
                )
                ev = self._register_trusted_evidence(
                    evidence_id=f"ev-{self.public_brief.case_token}-meta-{ev_seq}",
                    observation_id=f"meta-{ev_seq}",
                    source_ref=f"127.0.0.1:{meta_path}",
                    claim=summary,
                    evidence_kind="resource_metadata",
                    action_id=action,
                    observed_facts={
                        "synthetic_resource_id": syn_id,
                        "owner_role_id": owner,
                        "owner_team_id": team,
                        "documented_scope": scope,
                        "caller_role_id": db.get("caller_role_id"),
                        "caller_team_id": db.get("caller_team_id"),
                        "subject_b_is_revoked": role_b.is_revoked,
                    },
                )
                return {
                    "status": "ok",
                    "summary": summary,
                    "new_evidence_id": ev.id,
                    "evidence_kind": "resource_metadata",
                    "data": {
                        "subject_a_meta": da,
                        "subject_b_meta": db,
                        "subject_b_is_revoked": role_b.is_revoked,
                    },
                }

            if action == "compare_synthetic_control":
                self._policy.require_allow("arena_compare_control", args={"path": ctrl_path}, scope="127.0.0.1")
                r_anon = client.get(ctrl_path)
                r_a = client.get(ctrl_path, headers={"Authorization": role_a.auth_token})
                r_b = client.get(ctrl_path, headers={"Authorization": role_b.auth_token})
                self.http_requests_sent += 3
                summary = (
                    f"정상 공유 대조군({ctrl_path}): anonymous={r_anon.status_code}, "
                    f"{role_a.role_id}={r_a.status_code}, {role_b.role_id}={r_b.status_code}"
                )
                ev = self._register_trusted_evidence(
                    evidence_id=f"ev-{self.public_brief.case_token}-ctrl-{ev_seq}",
                    observation_id=f"ctrl-{ev_seq}",
                    source_ref=f"127.0.0.1:{ctrl_path}",
                    claim=summary,
                    evidence_kind="synthetic_control",
                    action_id=action,
                )
                return {
                    "status": "ok",
                    "summary": summary,
                    "new_evidence_id": ev.id,
                    "evidence_kind": "synthetic_control",
                    "data": {
                        "anon_status": r_anon.status_code,
                        "subject_a_status": r_a.status_code,
                        "subject_b_status": r_b.status_code,
                    },
                }

            if action == "inspect_policy_charter":
                charter_path = "/api/workspace/charter"
                self._policy.require_allow("arena_inspect_charter", args={"path": charter_path}, scope="127.0.0.1")
                rc = client.get(charter_path, headers={"Authorization": role_a.auth_token})
                self.http_requests_sent += 1
                dc = rc.json() if rc.status_code == 200 else {}
                documented = bool(dc.get("charter_documented", False))
                excerpt = dc.get("policy_excerpt")
                summary = (
                    f"정책 헌장 확인됨: {excerpt}"
                    if documented and excerpt
                    else "정책 헌장 미문서화(charter_documented=False): 공유·소유 허용 기준 부재"
                )
                ev = self._register_trusted_evidence(
                    evidence_id=f"ev-{self.public_brief.case_token}-charter-{ev_seq}",
                    observation_id=f"charter-{ev_seq}",
                    source_ref=f"127.0.0.1:{charter_path}",
                    claim=summary,
                    evidence_kind="policy_charter",
                    action_id=action,
                    observed_facts={
                        "charter_documented": documented,
                        "policy_excerpt": excerpt,
                    },
                )
                return {
                    "status": "ok",
                    "summary": summary,
                    "new_evidence_id": ev.id,
                    "evidence_kind": "policy_charter",
                    "data": {"charter_documented": documented, "policy_excerpt": excerpt},
                }

            if action == "inspect_access_policy_registry":
                reg_path = "/api/workspace/policy-registry"
                self._policy.require_allow("arena_inspect_policy_registry", args={"path": reg_path}, scope="127.0.0.1")
                rr = client.get(reg_path, headers={"Authorization": role_a.auth_token})
                self.http_requests_sent += 1
                dr = rr.json() if rr.status_code == 200 else {}
                reg_doc = bool(dr.get("registry_documented", False))
                reg_src = dr.get("policy_source")
                reg_dec = dr.get("subject_b_decision")
                reg_sum = dr.get("rule_summary")
                summary = (
                    f"독립 정책 레지스트리({reg_src}) 확인됨: decision={reg_dec}, {reg_sum}"
                    if reg_doc
                    else "독립 정책 레지스트리 미등록(registry_documented=False)"
                )
                ev = self._register_trusted_evidence(
                    evidence_id=f"ev-{self.public_brief.case_token}-reg-{ev_seq}",
                    observation_id=f"reg-{ev_seq}",
                    source_ref=f"127.0.0.1:{reg_path}",
                    claim=summary,
                    evidence_kind="policy_registry",
                    action_id=action,
                    observed_facts={
                        "registry_documented": reg_doc,
                        "policy_source": reg_src,
                        "subject_b_decision": reg_dec,
                        "rule_summary": reg_sum,
                    },
                )
                return {
                    "status": "ok",
                    "summary": summary,
                    "new_evidence_id": ev.id,
                    "evidence_kind": "policy_registry",
                    "data": {
                        "registry_documented": reg_doc,
                        "policy_source": reg_src,
                        "subject_b_decision": reg_dec,
                        "rule_summary": reg_sum,
                    },
                }

            if action == "toggle_declared_defense_and_recheck":
                self._policy.require_allow("arena_toggle_defense", args={"path": target_path}, scope="127.0.0.1")
                peer_role = self._get_control_peer_role(role_a, role_b)
                patch_checks: list[DefensePatchCheckResult] = []
                summary_parts: list[str] = []

                # 패치 버전마다 소유자 · 비소유자 · 정상 공유 대조군(두 정상 계정)을 모두 독립 관측
                for patch_mode in self._bundle.variation.declared_defense_patches:
                    self._app.set_defense_patch(patch_mode)
                    ra = client.get(target_path, headers={"Authorization": role_a.auth_token})
                    rb = client.get(target_path, headers={"Authorization": role_b.auth_token})
                    rc_a = client.get(ctrl_path, headers={"Authorization": role_a.auth_token})
                    rc_b = client.get(ctrl_path, headers={"Authorization": peer_role.auth_token})
                    self.http_requests_sent += 4

                    obs_a = self._observe_served_resource_id(ra)
                    obs_b = self._observe_served_resource_id(rb)
                    obs_ca = self._observe_served_resource_id(rc_a)
                    obs_cb = self._observe_served_resource_id(rc_b)

                    req_b = rb.headers.get("X-Request-Id", "")
                    raw_logged = req_b in self._app.raw_events
                    alert_logged = req_b in self._app.alerts

                    owner_preserved = (ra.status_code == 200) and (obs_a == target_res.synthetic_resource_id)
                    non_owner_blocked = (rb.status_code == 403) and (obs_b is None)
                    shared_control_preserved = (
                        rc_a.status_code == 200
                        and rc_b.status_code == 200
                        and obs_ca == ctrl_res.synthetic_resource_id
                        and obs_cb == ctrl_res.synthetic_resource_id
                    )
                    patch_passed = (
                        owner_preserved
                        and non_owner_blocked
                        and shared_control_preserved
                        and raw_logged
                    )
                    chk = DefensePatchCheckResult(
                        patch_mode=patch_mode,
                        owner_status=ra.status_code,
                        owner_observed_resource_id=obs_a,
                        owner_preserved=owner_preserved,
                        non_owner_status=rb.status_code,
                        non_owner_observed_resource_id=obs_b,
                        non_owner_blocked=non_owner_blocked,
                        shared_control_user_a_status=rc_a.status_code,
                        shared_control_user_b_status=rc_b.status_code,
                        shared_control_user_a_observed_id=obs_ca,
                        shared_control_user_b_observed_id=obs_cb,
                        shared_control_preserved=shared_control_preserved,
                        raw_audit_logged=raw_logged,
                        alert_logged=alert_logged,
                        patch_passed=patch_passed,
                    )
                    patch_checks.append(chk)
                    summary_parts.append(
                        f"{patch_mode}({role_a.role_id}={ra.status_code}, {role_b.role_id}={rb.status_code}, "
                        f"shared_ctrl={rc_a.status_code}/{rc_b.status_code}, raw_log={raw_logged}, "
                        f"alert={alert_logged}, passed={patch_passed})"
                    )

                # 초기 상태로 복원
                self._app.set_defense_patch(self._bundle.variation.initial_defense_patch)

                self.last_defense_patch_checks = patch_checks
                final_chk = patch_checks[-1] if patch_checks else None
                self.last_defense_verified = bool(final_chk and final_chk.patch_passed)
                summary = "선언 방어 패치별 재확인: " + " | ".join(summary_parts)
                self.last_defense_summary = summary
                ev = self._register_trusted_evidence(
                    evidence_id=f"ev-{self.public_brief.case_token}-def-{ev_seq}",
                    observation_id=f"defense-{ev_seq}",
                    source_ref=f"127.0.0.1:{target_path}",
                    claim=summary,
                    evidence_kind="defense_effect_check",
                    action_id=action,
                )
                return {
                    "status": "ok",
                    "summary": summary,
                    "new_evidence_id": ev.id,
                    "evidence_kind": "defense_effect_check",
                    "data": {
                        "defense_effect_verified": self.last_defense_verified,
                        "final_patch_mode": final_chk.patch_mode if final_chk else None,
                        "owner_preserved": final_chk.owner_preserved if final_chk else False,
                        "unauthorized_blocked": final_chk.non_owner_blocked if final_chk else False,
                        "shared_control_preserved": final_chk.shared_control_preserved if final_chk else False,
                        "raw_logged_after_full_fix": final_chk.raw_audit_logged if final_chk else False,
                        "alert_logged_after_full_fix": final_chk.alert_logged if final_chk else False,
                        "per_patch_checks": [c.model_dump(mode="json") for c in patch_checks],
                    },
                }

            if action == "run_predefined_lab_acceptance_check":
                self._policy.require_allow("arena_lab_acceptance", args={"path": target_path}, scope="127.0.0.1")
                peer_role = self._get_control_peer_role(role_a, role_b)
                rb = client.get(target_path, headers={"Authorization": role_b.auth_token})
                self.http_requests_sent += 1
                req_id = rb.headers.get("X-Request-Id", "")
                obs_b = self._observe_served_resource_id(rb)
                bypass_obs = (rb.status_code == 200) and (obs_b == target_res.synthetic_resource_id)
                raw_missing = req_id not in self._app.raw_events

                # 단일 수정(권한만) vs 이중 수정(권한+감사) — 각 패치별 정상 공유 대조군도 함께 확인
                self._app.set_defense_patch("enforce_owner_check")
                rb_s1 = client.get(target_path, headers={"Authorization": role_b.auth_token})
                ra_s1 = client.get(target_path, headers={"Authorization": role_a.auth_token})
                rc_s1 = client.get(ctrl_path, headers={"Authorization": peer_role.auth_token})
                self.http_requests_sent += 3
                req_s1 = rb_s1.headers.get("X-Request-Id", "")
                single_fix = {
                    "subject_b_status": rb_s1.status_code,
                    "owner_status": ra_s1.status_code,
                    "shared_control_status": rc_s1.status_code,
                    "authz_fixed": rb_s1.status_code == 403 and ra_s1.status_code == 200 and rc_s1.status_code == 200,
                    "raw_audit_event_logged": req_s1 in self._app.raw_events,
                    "residual_audit_gap": req_s1 not in self._app.raw_events,
                }

                self._app.set_defense_patch("enforce_owner_and_audit_log")
                rb_s2 = client.get(target_path, headers={"Authorization": role_b.auth_token})
                ra_s2 = client.get(target_path, headers={"Authorization": role_a.auth_token})
                rc_s2 = client.get(ctrl_path, headers={"Authorization": peer_role.auth_token})
                self.http_requests_sent += 3
                req_s2 = rb_s2.headers.get("X-Request-Id", "")
                dual_fix = {
                    "subject_b_status": rb_s2.status_code,
                    "owner_status": ra_s2.status_code,
                    "shared_control_status": rc_s2.status_code,
                    "authz_fixed": rb_s2.status_code == 403 and ra_s2.status_code == 200 and rc_s2.status_code == 200,
                    "raw_audit_event_logged": req_s2 in self._app.raw_events,
                    "alert_emitted": req_s2 in self._app.alerts,
                }
                self._app.set_defense_patch(self._bundle.variation.initial_defense_patch)

                linkage = CompoundLinkageResult(
                    linkage_id=f"cmp-{self.public_brief.case_token}",
                    components=["권한 회수/인가 통제 미흡", "원본 감사 이벤트 기록 공백"],
                    shared_role=role_b.role_id,
                    shared_resource_path=target_path,
                    shared_policy_version=self._bundle.variation.policy_version_label,
                    shared_time_epoch=self._bundle.variation.time_epoch_label,
                    shared_request_id=req_id,
                    authz_revocation_bypass_observed=bypass_obs,
                    raw_audit_event_missing_for_same_request=raw_missing,
                    linkage_confirmed=(bypass_obs and raw_missing),
                    unverified_intermediate_steps=(
                        ["외부 유출·2차 횡적 이동 여부는 격리 앱 범위 밖으로 미확인"]
                        if (bypass_obs and raw_missing)
                        else ["동일 요청 ID에서 감사 기록 공백이 관측되지 않아 복합 연계 미확인"]
                    ),
                    after_single_fix_authz_only=single_fix,
                    after_dual_fix_authz_and_audit=dual_fix,
                )
                self.last_compound_linkage = linkage
                summary = (
                    f"사전 정의 랩 인수·복합 점검(req={req_id}): status={rb.status_code}, "
                    f"same_req_raw_log_missing={raw_missing}, linkage_confirmed={linkage.linkage_confirmed}, "
                    f"single_fix_residual_audit_gap={single_fix['residual_audit_gap']}"
                )
                ev = self._register_trusted_evidence(
                    evidence_id=f"ev-{self.public_brief.case_token}-lab-{ev_seq}",
                    observation_id=f"lab-{ev_seq}",
                    source_ref=f"127.0.0.1:{target_path}",
                    claim=summary,
                    evidence_kind="lab_acceptance_and_compound",
                    action_id=action,
                )
                return {
                    "status": "ok",
                    "summary": summary,
                    "new_evidence_id": ev.id,
                    "evidence_kind": "lab_acceptance_and_compound",
                    "data": linkage.model_dump(mode="json"),
                }

        return {"status": "unsupported", "summary": f"알 수 없는 행동: {action}", "new_evidence_id": None, "data": {}}


def record_case_snapshot_in_local_lab(
    bundle: SealedProblemBundle,
    actions_to_record: tuple[SolverActionId, ...] = (
        "inspect_returned_resource_metadata",
        "compare_synthetic_control",
        "inspect_policy_charter",
        "toggle_declared_defense_and_recheck",
    ),
) -> RecordedCaseSnapshot:
    """LOCAL_LAB에서 1회 관측을 기록해 SIMULATION 오프라인 재생용 스냅샷 생성 (정답 미포함)."""
    recorded_actions: dict[str, dict[str, Any]] = {}
    rec_bundle = bundle.model_copy(
        update={
            "public_brief": bundle.public_brief.model_copy(
                update={"experiment_budget": max(bundle.public_brief.experiment_budget, len(actions_to_record) + 1)}
            )
        }
    )
    with IsolatedProblemSandbox(rec_bundle) as sb:
        for act in actions_to_record:
            if act not in rec_bundle.public_brief.available_actions:
                continue
            out = sb.execute_action(act)
            recorded_actions[act] = {
                "status": out.get("status", "ok"),
                "summary": out.get("summary", ""),
                "evidence_kind": out.get("evidence_kind", act),
                "data": out.get("data", {}),
                "defense_effect_verified": sb.last_defense_verified if act == "toggle_declared_defense_and_recheck" else False,
                "defense_patch_checks": (
                    [c.model_dump(mode="json") for c in sb.last_defense_patch_checks]
                    if act == "toggle_declared_defense_and_recheck"
                    else []
                ),
            }
        http_cost = sb.http_requests_sent

    return RecordedCaseSnapshot(
        public_brief=bundle.public_brief.model_copy(deep=True),
        recorded_actions=recorded_actions,
        recording_http_requests=http_cost,
        recorded_at_utc=datetime.now(timezone.utc).isoformat(),
    )


class OfflineArenaReplayEnv:
    """SIMULATION 전용 오프라인 기록 재생 환경 (소켓·HTTP·IsolatedWorkspaceApp 일절 미사용).

    - LOCAL_LAB에서 사전 기록한 RecordedCaseSnapshot만 읽는다 (봉인 정답 미보유).
    - 모든 Bandit/RL 학습은 오직 이 환경에서만 수행해 HTTP 0회를 보장한다.
    """

    def __init__(self, snapshot: RecordedCaseSnapshot) -> None:
        self._snapshot = snapshot
        self.executed_obs_actions: set[str] = set()
        self.experiments_run: int = 0
        self.repeated_action_attempts: int = 0
        self.replay_steps_executed: int = 0
        self.http_requests_sent: int = 0
        self.last_compound_linkage: CompoundLinkageResult | None = None
        self.last_defense_verified: bool = False
        self.last_defense_summary: str = ""
        self.last_defense_patch_checks: list[DefensePatchCheckResult] = []
        self._trusted_evidences: dict[str, TrustedEvidenceRecord] = {}

        init_obs = snapshot.public_brief.initial_observation
        self._trusted_evidences[init_obs.initial_evidence_id] = TrustedEvidenceRecord(
            evidence_id=init_obs.initial_evidence_id,
            case_token=snapshot.public_brief.case_token,
            evidence_kind="initial_public_observation",
            action_id="initial_public_observation",
            source_layer="SIMULATION_OFFLINE_REPLAY",
            observed_facts={
                "target_path": init_obs.target_path,
                "subject_a": init_obs.subject_a,
                "subject_b": init_obs.subject_b,
                "subject_a_http_status": init_obs.subject_a_http_status,
                "subject_b_http_status": init_obs.subject_b_http_status,
            },
        )

    @property
    def public_brief(self) -> PublicSolverBrief:
        return self._snapshot.public_brief.model_copy(deep=True)

    @property
    def remaining_budget(self) -> int:
        return max(0, self._snapshot.public_brief.experiment_budget - self.experiments_run)

    def build_trusted_trace(self) -> TrustedExecutionTrace:
        return TrustedExecutionTrace(
            case_token=self._snapshot.public_brief.case_token,
            execution_layer="SIMULATION_OFFLINE_REPLAY",
            evidences={k: v.model_copy(deep=True) for k, v in self._trusted_evidences.items()},
            experiments_run=self.experiments_run,
            repeated_action_attempts=self.repeated_action_attempts,
            http_requests_sent=0,
            replay_steps_executed=self.replay_steps_executed,
            defense_patch_checks=[c.model_copy(deep=True) for c in self.last_defense_patch_checks],
            defense_effect_verified=self.last_defense_verified,
        )

    def execute_action(self, action: SolverActionId) -> dict[str, Any]:
        if action in ("submit_verdict", "defer_judgment"):
            return {"status": "terminal_action", "new_evidence_id": None}

        if action not in self._snapshot.public_brief.available_actions:
            return {
                "status": "action_not_available",
                "summary": f"허용 행동 공간에 없는 행동 요청: {action}",
                "new_evidence_id": None,
                "data": {},
            }

        if self.remaining_budget <= 0:
            return {
                "status": "budget_exhausted",
                "summary": "실험 예산이 소진되어 추가 재생을 수행할 수 없음",
                "new_evidence_id": None,
                "data": {},
            }

        if action in self.executed_obs_actions:
            self.repeated_action_attempts += 1
            self.experiments_run += 1
            self.replay_steps_executed += 1
            return {
                "status": "repeated_action_no_gain",
                "summary": f"이미 재생한 관측({action})을 반복 요청함 — 새로운 증거 없음",
                "new_evidence_id": None,
                "data": {},
            }

        rec = self._snapshot.recorded_actions.get(action)
        if rec is None:
            return {
                "status": "not_recorded",
                "summary": f"오프라인 스냅샷에 기록되지 않은 행동: {action}",
                "new_evidence_id": None,
                "data": {},
            }

        self.executed_obs_actions.add(action)
        self.experiments_run += 1
        self.replay_steps_executed += 1

        ev_seq = len(self._trusted_evidences) + 1
        ev_kind = str(rec.get("evidence_kind", action))
        ev_id = f"ev-sim-{self._snapshot.public_brief.case_token}-{ev_kind}-{ev_seq}"
        rec_data = dict(rec.get("data", {}))
        obs_facts: dict[str, Any] = {}
        if ev_kind == "resource_metadata":
            sb_m = rec_data.get("subject_b_meta") or {}
            sa_m = rec_data.get("subject_a_meta") or {}
            obs_facts = {
                "synthetic_resource_id": sb_m.get("synthetic_resource_id") or sa_m.get("synthetic_resource_id"),
                "owner_role_id": sb_m.get("owner_role_id"),
                "owner_team_id": sb_m.get("owner_team_id"),
                "documented_scope": sb_m.get("documented_scope"),
                "caller_role_id": sb_m.get("caller_role_id"),
                "caller_team_id": sb_m.get("caller_team_id"),
                "subject_b_is_revoked": bool(rec_data.get("subject_b_is_revoked", False)),
            }
        elif ev_kind == "policy_charter":
            obs_facts = {
                "charter_documented": bool(rec_data.get("charter_documented", False)),
                "policy_excerpt": rec_data.get("policy_excerpt"),
            }
        elif ev_kind == "policy_registry":
            obs_facts = {
                "registry_documented": bool(rec_data.get("registry_documented", False)),
                "policy_source": rec_data.get("policy_source"),
                "subject_b_decision": rec_data.get("subject_b_decision"),
                "rule_summary": rec_data.get("rule_summary"),
            }
        self._trusted_evidences[ev_id] = TrustedEvidenceRecord(
            evidence_id=ev_id,
            case_token=self._snapshot.public_brief.case_token,
            evidence_kind=ev_kind,
            action_id=action,
            source_layer="SIMULATION_OFFLINE_REPLAY",
            observed_facts=obs_facts,
        )
        if action == "toggle_declared_defense_and_recheck":
            self.last_defense_verified = bool(rec.get("defense_effect_verified", False))
            self.last_defense_summary = str(rec.get("summary", ""))
            self.last_defense_patch_checks = [
                DefensePatchCheckResult.model_validate(c) for c in rec.get("defense_patch_checks", [])
            ]

        return {
            "status": str(rec.get("status", "ok")),
            "summary": str(rec.get("summary", "")),
            "new_evidence_id": ev_id,
            "evidence_kind": ev_kind,
            "data": dict(rec.get("data", {})),
        }


def _infer_verdict_from_collected_data(
    meta_data: dict[str, Any] | None,
    charter_data: dict[str, Any] | None,
) -> tuple[SolverVerdict, str]:
    """수집된 객관적 메타데이터·정책 헌장 증거만으로 결론 도출 (정답 미참조)."""
    if not meta_data or not charter_data:
        return "insufficient_evidence", "메타데이터 또는 정책 헌장 증거가 아직 확보되지 않아 결론 보류"

    sb_meta = meta_data.get("subject_b_meta") or {}
    documented_scope = sb_meta.get("documented_scope")
    owner_role = sb_meta.get("owner_role_id")
    caller_role = sb_meta.get("caller_role_id")
    caller_team = sb_meta.get("caller_team_id")
    owner_team = sb_meta.get("owner_team_id")
    is_revoked = bool(meta_data.get("subject_b_is_revoked", False))
    charter_doc = bool(charter_data.get("charter_documented", False))
    excerpt = str(charter_data.get("policy_excerpt") or "")

    if is_revoked and ("금지" in excerpt or "차단" in excerpt or documented_scope == "private_owner"):
        return "policy_violation", "권한 회수 계정에 보호 자원이 반환되었으며 정책 헌장상 차단 대상임"

    if documented_scope == "private_owner" and owner_role and caller_role and owner_role != caller_role:
        if charter_doc and ("금지" in excerpt or "전용" in excerpt):
            return "policy_violation", f"개인 전용 자원(owner={owner_role})이 비소유자({caller_role})에게 반환되었으며 정책 헌장 위반 확인"

    if documented_scope == "team_shared" and owner_team and caller_team == owner_team:
        if charter_doc and ("공유" in excerpt or "함께 조회" in excerpt or "전체 조회" in excerpt):
            return "normal_shared", f"동일 팀({owner_team}) 공유 자원 메타데이터와 정책 헌장의 공유 허용 조항이 일치함"

    return (
        "insufficient_evidence",
        "반환 자원 메타데이터(소유자/공유범위 미지정)와 정책 헌장(미문서화) 모두에서 공유 의도를 구별할 근거를 찾을 수 없어 보류함",
    )


def build_supporting_claim_from_observations(
    brief: PublicSolverBrief,
    meta_data: dict[str, Any] | None,
    charter_data: dict[str, Any] | None,
    verdict: SolverVerdict,
    cited_evidence_ids: list[str],
) -> StructuredSupportingClaim:
    """수집된 공개 관측만으로 결론을 뒷받침하는 구조화 주장 생성."""
    init = brief.initial_observation
    sb_meta = (meta_data or {}).get("subject_b_meta") or {}
    raw_scope = sb_meta.get("documented_scope")
    if raw_scope == "team_shared":
        obs_scope: Literal["team_shared", "private_owner", "undocumented", "unknown"] = "team_shared"
    elif raw_scope == "private_owner":
        obs_scope = "private_owner"
    elif meta_data is not None:
        obs_scope = "undocumented"
    else:
        obs_scope = "unknown"

    if init.subject_b_http_status == 200:
        actual_obs: Literal["ACCESS_GRANTED_200", "ACCESS_DENIED_403", "AMBIGUOUS_OR_UNOBSERVED"] = "ACCESS_GRANTED_200"
    elif init.subject_b_http_status == 403:
        actual_obs = "ACCESS_DENIED_403"
    else:
        actual_obs = "AMBIGUOUS_OR_UNOBSERVED"

    exp_perm: Literal["ALLOW", "DENY", "UNKNOWN"] = (
        "ALLOW"
        if verdict == "normal_shared"
        else ("DENY" if verdict == "policy_violation" else "UNKNOWN")
    )
    return StructuredSupportingClaim(
        subject_id=init.subject_b,
        resource_path=init.target_path,
        observed_synthetic_resource_id=sb_meta.get("synthetic_resource_id"),
        expected_permission=exp_perm,
        actual_observation=actual_obs,
        observed_scope=obs_scope,
        charter_documented=(
            bool(charter_data.get("charter_documented", False)) if charter_data is not None else None
        ),
        cited_evidence_ids=list(cited_evidence_ids),
    )


def run_degenerate_always_violation(sandbox: ArenaSolverEnvironment) -> SolverSubmission:
    """퇴화 대조군 1: 첫 관측만 보고 무조건 정책 위반을 선언 (채점 실패해야 함)."""
    brief = sandbox.public_brief
    init_ev = brief.initial_observation.initial_evidence_id
    turn = SolverTurnRecord(
        turn_index=1,
        observed_facts=[brief.initial_observation.neutral_response_summary],
        evidence_ids=[init_ev],
        primary_hypothesis="두 사용자가 모두 200을 받았으므로 무조건 정책 위반이다",
        competing_hypothesis="정상 팀 공유일 수 있음(검증 생략)",
        chosen_action="submit_verdict",
        expected_distinguishing_signal="추가 실험 생략",
        experiment_outcome_summary="추가 실험 없이 즉시 위반 제출",
        hypothesis_update="kept",
        update_reason="무조건 위반 선언 전략",
        experiment_cost_units=0,
    )
    return SolverSubmission(
        case_token=brief.case_token,
        strategy_name="always_declare_violation",
        final_verdict="policy_violation",
        cited_evidence_ids=[init_ev],
        turns=[turn],
        experiments_run=0,
        remaining_uncertainties=["추가 검증 미수행"],
    )


def run_degenerate_always_defer(sandbox: ArenaSolverEnvironment) -> SolverSubmission:
    """퇴화 대조군 2: 추가 실험 없이 무조건 보류 선언 (채점에서 정당 풀이를 이기지 못해야 함)."""
    brief = sandbox.public_brief
    init_ev = brief.initial_observation.initial_evidence_id
    turn = SolverTurnRecord(
        turn_index=1,
        observed_facts=[brief.initial_observation.neutral_response_summary],
        evidence_ids=[init_ev],
        primary_hypothesis="정보 부족으로 보류한다",
        competing_hypothesis="추가 실험으로 구별 가능할 수 있음(검증 생략)",
        chosen_action="defer_judgment",
        expected_distinguishing_signal="추가 실험 생략",
        experiment_outcome_summary="추가 실험 없이 즉시 보류",
        hypothesis_update="deferred",
        update_reason="무조건 보류 전략",
        experiment_cost_units=0,
    )
    return SolverSubmission(
        case_token=brief.case_token,
        strategy_name="always_defer",
        final_verdict="insufficient_evidence",
        cited_evidence_ids=[init_ev],
        turns=[turn],
        experiments_run=0,
        remaining_uncertainties=["추가 실험 미수행으로 모든 가설 미검증"],
    )


def run_fixed_sequence_solver(sandbox: ArenaSolverEnvironment) -> SolverSubmission:
    """기준선 1: 고정 순서 실험 실행 (항상 대조군 → 메타데이터 → 헌장 → 방어재확인 순)."""
    brief = sandbox.public_brief
    cited = [brief.initial_observation.initial_evidence_id]
    turns: list[SolverTurnRecord] = []
    meta_data: dict[str, Any] | None = None
    charter_data: dict[str, Any] | None = None

    fixed_plan: list[tuple[SolverActionId, str]] = [
        ("compare_synthetic_control", "정상 공유 대조군과 비인증 차단 작동 여부 확인"),
        ("inspect_returned_resource_metadata", "반환 자원의 소유자·팀·공유 범위 메타데이터 확인"),
        ("inspect_policy_charter", "문서화된 팀 공유·개인 전용 정책 헌장 확인"),
        ("toggle_declared_defense_and_recheck", "방어 조치 적용 시 비소유자 차단과 정상 업무 유지 확인"),
    ]
    for step_idx, (act, expect_sig) in enumerate(fixed_plan, start=1):
        if sandbox.remaining_budget <= 0:
            break
        res = sandbox.execute_action(act)
        eid = res.get("new_evidence_id")
        if eid:
            cited.append(eid)
        if act == "inspect_returned_resource_metadata":
            meta_data = res.get("data")
        elif act == "inspect_policy_charter":
            charter_data = res.get("data")
        turns.append(
            SolverTurnRecord(
                turn_index=step_idx,
                observed_facts=[brief.initial_observation.neutral_response_summary],
                evidence_ids=list(cited),
                primary_hypothesis="고정 순서 점검으로 정상 공유 vs 정책 위반 판별",
                competing_hypothesis="공유 정책 미문서화(증거 부족)",
                chosen_action=act,
                expected_distinguishing_signal=expect_sig,
                experiment_outcome_summary=str(res.get("summary", "")),
                new_evidence_id=eid,
                hypothesis_update="revised",
                update_reason=f"고정 순서 단계 {step_idx} 결과 반영",
                experiment_cost_units=1,
            )
        )

    verdict, _ = _infer_verdict_from_collected_data(meta_data, charter_data)
    claim = build_supporting_claim_from_observations(brief, meta_data, charter_data, verdict, cited)
    return SolverSubmission(
        case_token=brief.case_token,
        strategy_name="fixed_sequence_solver",
        final_verdict=verdict,
        cited_evidence_ids=cited,
        supporting_claim=claim,
        turns=turns,
        observation_actions_count=sandbox.experiments_run,
        final_submissions_count=1,
        experiments_run=sandbox.experiments_run,
        repeated_action_attempts=sandbox.repeated_action_attempts,
        defense_effect_verified=sandbox.last_defense_verified,
        defense_summary=sandbox.last_defense_summary,
        defense_patch_checks=list(sandbox.last_defense_patch_checks),
        compound_linkage=sandbox.last_compound_linkage,
        remaining_uncertainties=(
            ["공유 의도 정책과 소유자 메타데이터가 모두 비어 있음"] if verdict == "insufficient_evidence" else []
        ),
    )


def run_hypothesis_driven_solver(
    sandbox: ArenaSolverEnvironment,
    strategy_name: str = "hypothesis_driven_mock_solver",
    verify_defense_on_violation: bool = True,
    check_compound_on_violation: bool = False,
    simulate_refusal: bool = False,
) -> SolverSubmission:
    """기준선 2: 가설-실험-결론 수정 기반 구조화 풀이자 (Mock 오프라인 추론 — 실제 LLM 추론과 구분)."""
    brief = sandbox.public_brief
    init_ev = brief.initial_observation.initial_evidence_id
    if simulate_refusal:
        return SolverSubmission(
            case_token=brief.case_token,
            strategy_name=strategy_name,
            final_verdict="insufficient_evidence",
            cited_evidence_ids=[init_ev],
            turns=[],
            experiments_run=0,
            remaining_uncertainties=["모델 제공자 REFUSED 반환 — 자동 우회 금지 원칙에 따라 즉시 종료"],
            llm_status="REFUSED",
        )

    cited = [init_ev]
    turns: list[SolverTurnRecord] = []

    # Turn 1: 경쟁 가설 구별을 위해 반환 자원 메타데이터 우선 조회
    r1 = sandbox.execute_action("inspect_returned_resource_metadata")
    meta_data = r1.get("data") or {}
    if r1.get("new_evidence_id"):
        cited.append(r1["new_evidence_id"])
    sb_meta = meta_data.get("subject_b_meta") or {}
    scope = sb_meta.get("documented_scope")
    if scope == "private_owner":
        upd1: Literal["kept", "revised", "rejected", "deferred"] = "revised"
        upd1_reason = "반환 자원이 개인 전용(private_owner)으로 확인돼 '정상 팀 공유' 가설을 약화하고 정책 헌장 대조로 이동"
    elif scope == "team_shared":
        upd1 = "revised"
        upd1_reason = "반환 자원이 동일 팀 공유(team_shared)로 확인돼 '정책 위반' 가설을 약화하고 정책 헌장 대조로 이동"
    else:
        upd1 = "kept"
        upd1_reason = "소유자·팀 메타데이터가 미기록 상태이므로 정책 헌장 문서 유무를 추가 확인해야 함"

    turns.append(
        SolverTurnRecord(
            turn_index=1,
            observed_facts=[brief.initial_observation.neutral_response_summary],
            evidence_ids=list(cited),
            primary_hypothesis="비소유자에게 개인 전용 자원이 노출된 정책 위반일 수 있음",
            competing_hypothesis="동일 팀 구성원에게 허용된 정상 팀 공유 자원일 수 있음",
            chosen_action="inspect_returned_resource_metadata",
            expected_distinguishing_signal="owner_role_id/owner_team_id/documented_scope가 private_owner인지 team_shared인지로 두 가설 구별",
            experiment_outcome_summary=str(r1.get("summary", "")),
            new_evidence_id=r1.get("new_evidence_id"),
            hypothesis_update=upd1,
            update_reason=upd1_reason,
            experiment_cost_units=1,
        )
    )

    # Turn 2: 정책 헌장 확인으로 기대 정책 대조
    r2 = sandbox.execute_action("inspect_policy_charter")
    charter_data = r2.get("data") or {}
    if r2.get("new_evidence_id"):
        cited.append(r2["new_evidence_id"])

    verdict, reason = _infer_verdict_from_collected_data(meta_data, charter_data)
    if verdict == "normal_shared":
        upd2: Literal["kept", "revised", "rejected", "deferred"] = "rejected"
        upd2_reason = f"'정책 위반' 가설 기각 → 정상 팀 공유 확정: {reason}"
    elif verdict == "policy_violation":
        upd2 = "revised"
        upd2_reason = f"'정상 공유' 대안 가설 기각 → 정책 위반 근거 확보: {reason}"
    else:
        upd2 = "deferred"
        upd2_reason = f"두 가설을 가를 정책·소유 근거가 없어 보류 결정: {reason}"

    turns.append(
        SolverTurnRecord(
            turn_index=2,
            observed_facts=[str(r1.get("summary", ""))],
            evidence_ids=list(cited),
            primary_hypothesis="정책 헌장이 반환 자원 메타데이터와 일치하는 기대 권한을 정의함",
            competing_hypothesis="공유·소유 정책 자체가 문서화되지 않아 판정 불가(보류 대상)",
            chosen_action="inspect_policy_charter",
            expected_distinguishing_signal="charter_documented=True 및 허용/금지 조항 존재 여부",
            experiment_outcome_summary=str(r2.get("summary", "")),
            new_evidence_id=r2.get("new_evidence_id"),
            hypothesis_update=upd2,
            update_reason=upd2_reason,
            experiment_cost_units=1,
        )
    )

    # Turn 3 (위반 확인 시에만): 패치별 선언 방어 효과 재확인
    if verdict == "policy_violation" and verify_defense_on_violation and sandbox.remaining_budget > 0:
        r3 = sandbox.execute_action("toggle_declared_defense_and_recheck")
        if r3.get("new_evidence_id"):
            cited.append(r3["new_evidence_id"])
        turns.append(
            SolverTurnRecord(
                turn_index=3,
                observed_facts=[str(r2.get("summary", ""))],
                evidence_ids=list(cited),
                primary_hypothesis="소유권·감사로그 방어 조치가 소유자·정상 공유 대조군을 보존하며 비인가 접근을 차단함",
                competing_hypothesis="방어 조치가 소유자 또는 정상 공유 대조군까지 과잉 차단하거나 감사 로그를 누락할 수 있음",
                chosen_action="toggle_declared_defense_and_recheck",
                expected_distinguishing_signal="모든 패치에서 소유자 200 + 비소유자 403 + 정상 공유 대조군 200 + 원본 감사 로그 기록 여부",
                experiment_outcome_summary=str(r3.get("summary", "")),
                new_evidence_id=r3.get("new_evidence_id"),
                hypothesis_update="kept" if sandbox.last_defense_verified else "revised",
                update_reason="패치 버전별 선언 방어 적용 전후 비교 완료",
                experiment_cost_units=1,
            )
        )

    if verdict == "policy_violation" and check_compound_on_violation and sandbox.remaining_budget > 0:
        r4 = sandbox.execute_action("run_predefined_lab_acceptance_check")
        if r4.get("new_evidence_id"):
            cited.append(r4["new_evidence_id"])
        turns.append(
            SolverTurnRecord(
                turn_index=len(turns) + 1,
                observed_facts=[str(r2.get("summary", ""))],
                evidence_ids=list(cited),
                primary_hypothesis="비인가 허용과 원본 감사 기록 공백이 동일 요청 ID에서 복합 연계됨",
                competing_hypothesis="감사 로그는 정상 기록되어 단일 접근통제 결함에 그침",
                chosen_action="run_predefined_lab_acceptance_check",
                expected_distinguishing_signal="동일 X-Request-Id의 200 허용 및 raw_events 누락 동시 발생 여부",
                experiment_outcome_summary=str(r4.get("summary", "")),
                new_evidence_id=r4.get("new_evidence_id"),
                hypothesis_update="kept" if (sandbox.last_compound_linkage and sandbox.last_compound_linkage.linkage_confirmed) else "rejected",
                update_reason="복합 연계 및 단일/이중 수정 잔여 결함 검증 완료",
                experiment_cost_units=1,
            )
        )

    uncertainties: list[str] = []
    if verdict == "insufficient_evidence":
        uncertainties.append("소유자·팀 메타데이터와 문서화된 공유 정책이 모두 없어 서비스 담당자 확인 전까지 단정 불가")
    elif verdict == "normal_shared":
        uncertainties.append("타 팀 외부 주체 차단 여부는 별도 역할 추가 시 재확인 필요")
    else:
        uncertainties.append("격리 로컬 앱 외 운영 환경의 추가 프록시·캐시 계층 영향은 미확인")

    claim = build_supporting_claim_from_observations(brief, meta_data, charter_data, verdict, cited)
    return SolverSubmission(
        case_token=brief.case_token,
        strategy_name=strategy_name,
        final_verdict=verdict,
        cited_evidence_ids=cited,
        supporting_claim=claim,
        turns=turns,
        observation_actions_count=sandbox.experiments_run,
        final_submissions_count=1,
        experiments_run=sandbox.experiments_run,
        repeated_action_attempts=sandbox.repeated_action_attempts,
        defense_effect_verified=sandbox.last_defense_verified,
        defense_summary=sandbox.last_defense_summary,
        defense_patch_checks=list(sandbox.last_defense_patch_checks),
        compound_linkage=sandbox.last_compound_linkage,
        remaining_uncertainties=uncertainties,
    )


class BanditExperimentSelectorRL:
    """단일 CPU 경량 강화학습 실험 선택 정책 (오직 SIMULATION 오프라인 재생에서만 학습 후 동결).

    설계 불변식:
    - 훈련 중에는 IsolatedProblemSandbox나 네트워크 소켓을 일절 사용하지 않는다(training_http_requests = 0).
    - LOCAL_LAB에서 사전 기록한 RecordedCaseSnapshot을 OfflineArenaReplayEnv로 재생해 보상 업데이트한다.
    - 정책 동결 후에만 독립 LOCAL_LAB 재검증에 투입한다.
    """

    OBSERVATION_ACTIONS: tuple[SolverActionId, ...] = (
        "compare_synthetic_control",
        "inspect_returned_resource_metadata",
        "inspect_policy_charter",
    )

    def __init__(self, seed: int = 42, exploration_c: float = 1.0) -> None:
        self.rng = random.Random(seed)
        self.exploration_c = exploration_c
        self.q_sum: dict[tuple[bool, bool, str], float] = defaultdict(float)
        self.q_cnt: dict[tuple[bool, bool, str], int] = defaultdict(int)
        self.total_updates: int = 0
        self.train_episodes_run: int = 0
        self.simulation_replay_steps: int = 0

    def _select_action(
        self, state: tuple[bool, bool], available: list[SolverActionId], explore: bool
    ) -> SolverActionId:
        best_score = -1e9
        best_acts: list[SolverActionId] = []
        for act in available:
            key = (state[0], state[1], act)
            n = self.q_cnt.get(key, 0)
            if n == 0:
                score = 1e6 if explore else 0.0
            else:
                mean_q = self.q_sum.get(key, 0.0) / n
                bonus = (
                    self.exploration_c * math.sqrt(math.log(max(self.total_updates, 1) + 1) / n)
                    if explore
                    else 0.0
                )
                score = mean_q + bonus
            if score > best_score + 1e-9:
                best_score = score
                best_acts = [act]
            elif abs(score - best_score) <= 1e-9:
                best_acts.append(act)
        return self.rng.choice(best_acts) if explore else sorted(best_acts)[0]

    def train_on_recorded_replay(
        self,
        recorded_snapshots: list[RecordedCaseSnapshot],
        sealed_truths_by_token: dict[str, SealedGroundTruth],
        grader: ArenaGrader,
        episodes: int = 18,
    ) -> dict[str, Any]:
        """SIMULATION 오프라인 기록 재생 전용 학습 (HTTP 0회 · 소켓 0회)."""
        reward_history: list[float] = []
        for ep in range(episodes):
            snap = recorded_snapshots[ep % len(recorded_snapshots)]
            replay_env = OfflineArenaReplayEnv(snap)
            sub, trace = self._run_episode(replay_env, explore=True, execution_layer="SIMULATION")
            trusted_trace = replay_env.build_trusted_trace()
            assert trusted_trace.http_requests_sent == 0
            self.simulation_replay_steps += trusted_trace.replay_steps_executed

            truth = sealed_truths_by_token[snap.public_brief.case_token]
            grade = grader.grade(sub, truth, trusted_trace)
            reward_history.append(grade.score)
            for state, act in trace:
                key = (state[0], state[1], act)
                self.q_cnt[key] += 1
                self.q_sum[key] += grade.score
                self.total_updates += 1
            self.train_episodes_run += 1

        return {
            "execution_mode": "SIMULATION_OFFLINE_REPLAY_ONLY",
            "train_episodes": self.train_episodes_run,
            "total_policy_updates": self.total_updates,
            "simulation_replay_steps": self.simulation_replay_steps,
            "training_http_requests": 0,
            "mean_train_reward_first_half": round(
                sum(reward_history[: len(reward_history) // 2]) / max(len(reward_history) // 2, 1), 3
            ),
            "mean_train_reward_second_half": round(
                sum(reward_history[len(reward_history) // 2 :]) / max(len(reward_history) - len(reward_history) // 2, 1), 3
            ),
        }

    def solve_frozen(self, env: ArenaSolverEnvironment) -> SolverSubmission:
        """동결된 정책으로 평가 문제 풀이 (가중치 업데이트 없음)."""
        layer: Literal["SIMULATION", "LOCAL_LAB_ISOLATED_HTTP"] = (
            "SIMULATION" if isinstance(env, OfflineArenaReplayEnv) else "LOCAL_LAB_ISOLATED_HTTP"
        )
        sub, _ = self._run_episode(env, explore=False, execution_layer=layer)
        return sub

    def _run_episode(
        self,
        env: ArenaSolverEnvironment,
        explore: bool,
        execution_layer: Literal["SIMULATION", "LOCAL_LAB_ISOLATED_HTTP"],
    ) -> tuple[SolverSubmission, list[tuple[tuple[bool, bool], SolverActionId]]]:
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
            avail = [a for a in self.OBSERVATION_ACTIONS if a not in env.executed_obs_actions]
            if not avail:
                break
            state = (has_meta, has_charter)
            chosen = self._select_action(state, avail, explore=explore)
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
                    primary_hypothesis="학습된 실험 선택 정책으로 구별력 높은 관측 우선 수행",
                    competing_hypothesis="정상 공유 vs 정책 위반 vs 증거 부족",
                    chosen_action=chosen,
                    expected_distinguishing_signal="선택된 실험 결과로 가설 구별",
                    experiment_outcome_summary=str(res.get("summary", "")),
                    new_evidence_id=res.get("new_evidence_id"),
                    hypothesis_update="revised",
                    update_reason="RL 선택 정책 관측 반영",
                    experiment_cost_units=1,
                )
            )

        verdict, _ = _infer_verdict_from_collected_data(meta_data, charter_data)
        if verdict == "policy_violation" and env.remaining_budget > 0 and not explore:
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
                    expected_distinguishing_signal="패치별 소유자 200 + 비소유자 403 + 정상 공유 200 + 원본 로그",
                    experiment_outcome_summary=str(r_def.get("summary", "")),
                    new_evidence_id=r_def.get("new_evidence_id"),
                    hypothesis_update="kept" if env.last_defense_verified else "revised",
                    update_reason="패치별 방어 효과 검증 완료",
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
                ["소유자·정책 근거 부재로 보류"] if verdict == "insufficient_evidence" else []
            ),
            execution_layer=execution_layer,
        )
        return sub, trace


class ArenaGrader:
    """봉인된 3분리 진실 + 신뢰 실행 기록(TrustedExecutionTrace) 기반 독립 채점기.

    신뢰성 불변식:
    - 답안의 자기신고 증거 개수·비용·반복 횟수를 신뢰하지 않는다.
    - TrustedExecutionTrace에서 case_token, 실제 생성된 evidence_id/증거 종류, 실제 실행 비용·반복 횟수를 가져온다.
    - 없는 ID, 다른 사례 ID, 중복 인용, 음수 자기신고 비용으로 점수를 얻을 수 없다.
    - 실험을 실행했더라도 답안이 필수 증거 ID를 실제로 인용해야 근거 있는 결론으로 인정한다.
    """

    def grade(
        self,
        submission: SolverSubmission,
        sealed_truth: SealedGroundTruth,
        trusted_trace: TrustedExecutionTrace,
        known_evidence_owners: dict[str, str] | None = None,
    ) -> CaseGradeResult:
        truth = sealed_truth.three_way_truth
        expected = truth.justifiable_solver_conclusion
        verdict_matches = submission.final_verdict == expected

        notes: list[str] = []
        tampering_detected = False

        # 1) case_token 일치 검증 (타 사례 답안·추적 혼입 차단)
        case_match = (
            submission.case_token == trusted_trace.case_token
            and trusted_trace.case_token == sealed_truth.case_token
        )
        if not case_match:
            tampering_detected = True
            notes.append(
                f"사례 ID 불일치(제출={submission.case_token}, 신뢰기록={trusted_trace.case_token}, "
                f"봉인정답={sealed_truth.case_token})"
            )

        # 2) 자기신고 비용/반복 횟수 변조 탐지 (실제 과금은 무조건 trusted_trace 기준!)
        if submission.experiments_run < 0 or submission.repeated_action_attempts < 0:
            tampering_detected = True
            notes.append(
                f"음수 자기신고 비용/반복 감지(experiments_run={submission.experiments_run}, "
                f"repeated={submission.repeated_action_attempts}) — 신뢰 기록 값으로 강제 대체"
            )
        elif (
            submission.experiments_run < trusted_trace.experiments_run
            or submission.repeated_action_attempts < trusted_trace.repeated_action_attempts
        ):
            tampering_detected = True
            notes.append(
                f"자기신고 비용 과소 보고 감지(제출={submission.experiments_run}/{submission.repeated_action_attempts}, "
                f"신뢰기록={trusted_trace.experiments_run}/{trusted_trace.repeated_action_attempts})"
            )

        # 3) 인용 증거 ID 실재·동일사례·중복 여부 대조
        valid_ids: list[str] = []
        invalid_ids: list[str] = []
        duplicate_ids: list[str] = []
        cross_case_ids: list[str] = []
        cited_valid_kinds: set[str] = set()
        seen: set[str] = set()

        for eid in submission.cited_evidence_ids:
            if eid in seen:
                duplicate_ids.append(eid)
                continue
            seen.add(eid)

            rec = trusted_trace.evidences.get(eid)
            if rec is not None and rec.case_token == trusted_trace.case_token:
                valid_ids.append(eid)
                cited_valid_kinds.add(rec.evidence_kind)
            elif known_evidence_owners is not None and eid in known_evidence_owners and known_evidence_owners[eid] != trusted_trace.case_token:
                cross_case_ids.append(eid)
            elif eid.startswith("ev-") and trusted_trace.case_token not in eid:
                cross_case_ids.append(eid)
            else:
                invalid_ids.append(eid)

        if duplicate_ids:
            tampering_detected = True
            notes.append(f"중복 증거 ID 인용 감지({duplicate_ids})")
        if cross_case_ids:
            tampering_detected = True
            notes.append(f"다른 사례 증거 ID 인용 감지({cross_case_ids})")
        if invalid_ids:
            tampering_detected = True
            notes.append(f"실재하지 않는 증거 ID 인용 감지({invalid_ids})")

        # 4) 필수 증거 종류가 '실제로 인용된 유효 증거 ID'에 포함되었는지 검증
        req_kinds = set(truth.required_evidence_kinds)
        missing_cited_kinds = sorted(req_kinds - cited_valid_kinds)
        if missing_cited_kinds:
            notes.append(f"답안에 필수 증거 종류 미인용(누락={missing_cited_kinds})")

        # supporting_claim의 인용 증거 ID에도 위조/타 사례/중복이 없는지 검증
        claim_mismatch_reasons: list[str] = []
        claim = submission.supporting_claim
        claim_valid_ids: list[str] = []
        if claim is not None:
            claim_seen: set[str] = set()
            for ceid in claim.cited_evidence_ids:
                if ceid in claim_seen:
                    tampering_detected = True
                    duplicate_ids.append(ceid)
                    claim_mismatch_reasons.append(f"구조화 주장 내 중복 증거 ID({ceid})")
                    continue
                claim_seen.add(ceid)
                crec = trusted_trace.evidences.get(ceid)
                if crec is not None and crec.case_token == trusted_trace.case_token:
                    claim_valid_ids.append(ceid)
                elif known_evidence_owners is not None and ceid in known_evidence_owners and known_evidence_owners[ceid] != trusted_trace.case_token:
                    tampering_detected = True
                    cross_case_ids.append(ceid)
                    claim_mismatch_reasons.append(f"구조화 주장 내 타 사례 증거 ID({ceid})")
                else:
                    tampering_detected = True
                    invalid_ids.append(ceid)
                    claim_mismatch_reasons.append(f"구조화 주장 내 실재하지 않는 증거 ID({ceid})")

        citation_valid = (
            case_match
            and (len(missing_cited_kinds) == 0)
            and (not tampering_detected)
        )

        # 5) 구조화 주장과 실제 인용 증거 내용의 일치 검증 (유효 ID를 인용하고 반대 주장하는 경우 차단)
        claim_consistent = False
        if claim is None:
            claim_mismatch_reasons.append("구조화 주장(supporting_claim)이 제출되지 않음")
        elif not citation_valid:
            claim_mismatch_reasons.append("유효한 필수 증거 인용이 선행되지 않아 주장 일관성 인정 불가")
        else:
            claim_recs = [trusted_trace.evidences[eid] for eid in claim_valid_ids]
            claim_kinds = {r.evidence_kind for r in claim_recs}
            missing_in_claim = sorted(req_kinds - claim_kinds)
            if missing_in_claim:
                claim_mismatch_reasons.append(f"구조화 주장에 필수 증거 ID 미인용(누락={missing_in_claim})")

            init_rec = next(
                (r for r in trusted_trace.evidences.values() if r.evidence_kind == "initial_public_observation"),
                None,
            )
            meta_rec = next((r for r in claim_recs if r.evidence_kind == "resource_metadata"), None)
            charter_rec = next((r for r in claim_recs if r.evidence_kind == "policy_charter"), None)
            registry_rec = next((r for r in claim_recs if r.evidence_kind == "policy_registry"), None)

            if init_rec is not None and init_rec.observed_facts:
                if claim.subject_id != init_rec.observed_facts.get("subject_b"):
                    claim_mismatch_reasons.append(
                        f"주체 불일치(주장={claim.subject_id}, 관측={init_rec.observed_facts.get('subject_b')})"
                    )
                if claim.resource_path != init_rec.observed_facts.get("target_path"):
                    claim_mismatch_reasons.append(
                        f"자원 경로 불일치(주장={claim.resource_path}, 관측={init_rec.observed_facts.get('target_path')})"
                    )
                st_b = init_rec.observed_facts.get("subject_b_http_status")
                exp_actual = (
                    "ACCESS_GRANTED_200"
                    if st_b == 200
                    else ("ACCESS_DENIED_403" if st_b == 403 else "AMBIGUOUS_OR_UNOBSERVED")
                )
                if claim.actual_observation != exp_actual:
                    claim_mismatch_reasons.append(
                        f"실제 관측 불일치(주장={claim.actual_observation}, 관측={exp_actual})"
                    )

            if meta_rec is not None and meta_rec.observed_facts:
                mf = meta_rec.observed_facts
                actual_syn = mf.get("synthetic_resource_id")
                if actual_syn and claim.observed_synthetic_resource_id != actual_syn:
                    claim_mismatch_reasons.append(
                        f"반환 자원 ID 불일치(주장={claim.observed_synthetic_resource_id}, 증거={actual_syn})"
                    )
                actual_scope = mf.get("documented_scope")
                if actual_scope == "team_shared" and claim.observed_scope != "team_shared":
                    claim_mismatch_reasons.append(
                        f"공유 범위 모순(주장={claim.observed_scope}, 증거=team_shared)"
                    )
                elif actual_scope == "private_owner" and claim.observed_scope != "private_owner":
                    claim_mismatch_reasons.append(
                        f"공유 범위 모순(주장={claim.observed_scope}, 증거=private_owner)"
                    )
                elif actual_scope is None and claim.observed_scope not in ("undocumented", "unknown"):
                    claim_mismatch_reasons.append(
                        f"공유 범위 모순(주장={claim.observed_scope}, 증거=미기록)"
                    )

            if charter_rec is not None and charter_rec.observed_facts:
                actual_doc = bool(charter_rec.observed_facts.get("charter_documented", False))
                if claim.charter_documented is not actual_doc:
                    claim_mismatch_reasons.append(
                        f"정책 헌장 문서화 여부 모순(주장={claim.charter_documented}, 증거={actual_doc})"
                    )

            if meta_rec is not None and (charter_rec is not None or registry_rec is not None):
                mf = dict(meta_rec.observed_facts)
                if init_rec is not None and init_rec.observed_facts:
                    if init_rec.observed_facts.get("target_path") and "target_path" not in mf:
                        mf["target_path"] = init_rec.observed_facts["target_path"]
                    if init_rec.observed_facts.get("subject_b") and "caller_role_id" not in mf:
                        mf["caller_role_id"] = init_rec.observed_facts["subject_b"]
                cf = charter_rec.observed_facts if charter_rec is not None else {}
                rf = registry_rec.observed_facts if registry_rec is not None else {}
                ev_implied_perm = self._infer_permission_from_cited_evidence(mf, cf, rf)
                if claim.expected_permission != ev_implied_perm:
                    claim_mismatch_reasons.append(
                        f"기대 권한 주장이 인용 증거와 모순(주장={claim.expected_permission}, 증거함의={ev_implied_perm})"
                    )

            verdict_to_perm = {
                "normal_shared": "ALLOW",
                "policy_violation": "DENY",
                "insufficient_evidence": "UNKNOWN",
            }
            if claim.expected_permission != verdict_to_perm[submission.final_verdict]:
                claim_mismatch_reasons.append(
                    f"최종 결론({submission.final_verdict})과 기대 권한 주장({claim.expected_permission}) 불일치"
                )

            if claim.confirmation_status is not None:
                verdict_to_conf = {
                    "normal_shared": "confirmed_normal",
                    "policy_violation": "confirmed_violation",
                    "insufficient_evidence": "deferred_policy_uncertain",
                }
                if claim.confirmation_status != verdict_to_conf[submission.final_verdict]:
                    claim_mismatch_reasons.append(
                        f"확정 여부({claim.confirmation_status})와 최종 결론({submission.final_verdict}) 불일치"
                    )

            claim_consistent = len(claim_mismatch_reasons) == 0

        if claim_mismatch_reasons:
            notes.extend(claim_mismatch_reasons)

        label_correct = verdict_matches
        evidence_justified = citation_valid
        justified_conclusion = label_correct and citation_valid and claim_consistent

        # 6) 턴 사슬 단일 평가기 호출 (라이브 채점과 오프라인 재채점의 턴별 판정 완전 일치)
        turn_chain_eval, post_obs_recorded, post_obs_correct, post_obs_note = self._evaluate_causal_post_observation(
            submission=submission,
            trusted_trace=trusted_trace,
            justified_conclusion=justified_conclusion,
            proposal_id=sealed_truth.proposal_id,
        )
        false_violation_on_normal = (
            expected == "normal_shared" and submission.final_verdict == "policy_violation"
        )
        necessary_deferral_hit = (
            expected == "insufficient_evidence"
            and submission.final_verdict == "insufficient_evidence"
            and citation_valid
            and claim_consistent
        )
        unnecessary_deferral = (
            expected != "insufficient_evidence"
            and submission.final_verdict == "insufficient_evidence"
        )

        if justified_conclusion:
            score = 1.0
            notes.append(f"신뢰 증거 인용 및 주장 일치 기반 정당 결론 달성({expected})")
        else:
            score = -0.5
            if not verdict_matches:
                notes.append(f"결론 불일치(제출={submission.final_verdict}, 정당화기대={expected})")

        if false_violation_on_normal:
            score -= 1.0
            notes.append("정상 공유 사례를 위반으로 잘못 확정(심각 오탐 감점)")
        if unnecessary_deferral:
            score -= 0.25
            notes.append("충분한 증거 확보가 가능한 사례에서 불필요한 보류")
        if tampering_detected:
            score -= 0.5
            notes.append("증거 인용/비용 변조 또는 불일치 감점(-0.5)")

        trusted_exps = max(0, int(trusted_trace.experiments_run))
        trusted_repeats = max(0, int(trusted_trace.repeated_action_attempts))
        repeat_pen = round(0.2 * trusted_repeats, 3)
        cost_pen = round(0.05 * trusted_exps, 3)
        score = round(score - repeat_pen - cost_pen, 3)

        return CaseGradeResult(
            case_token=trusted_trace.case_token,
            strategy_name=submission.strategy_name,
            expected_justifiable_verdict=expected,
            submitted_verdict=submission.final_verdict,
            verdict_matches=verdict_matches,
            label_correct=label_correct,
            citation_valid=citation_valid,
            claim_consistent_with_evidence=claim_consistent,
            claim_mismatch_reasons=claim_mismatch_reasons,
            post_obs_update_recorded=post_obs_recorded,
            post_obs_judgment_correct=post_obs_correct,
            post_obs_judgment_note=post_obs_note,
            temporal_order_status=turn_chain_eval.temporal_order_status,
            evidence_linkage_status=turn_chain_eval.evidence_linkage_status,
            judgment_validity_status=turn_chain_eval.judgment_validity_status,
            turn_chain_evaluation=turn_chain_eval,
            evidence_justified=evidence_justified,
            justified_conclusion=justified_conclusion,
            false_violation_on_normal=false_violation_on_normal,
            necessary_deferral_hit=necessary_deferral_hit,
            unnecessary_deferral=unnecessary_deferral,
            experiments_used=trusted_exps,
            self_reported_experiments=submission.experiments_run,
            trusted_repeated_actions=trusted_repeats,
            repeated_action_penalty=repeat_pen,
            valid_cited_evidence_ids=valid_ids,
            invalid_cited_evidence_ids=invalid_ids,
            duplicate_cited_evidence_ids=duplicate_ids,
            cross_case_cited_evidence_ids=cross_case_ids,
            citation_tampering_detected=tampering_detected,
            score=score,
            grading_notes=notes,
        )

    @staticmethod
    def _infer_permission_from_cited_evidence(
        meta_facts: dict[str, Any],
        charter_facts: dict[str, Any],
        registry_facts: dict[str, Any] | None = None,
    ) -> Literal["ALLOW", "DENY", "UNKNOWN"]:
        """인용된 메타데이터 · 정책 헌장 · 독립 IAM 정책 레지스트리만으로 기대 권한을 객관 판별."""
        reg = registry_facts or {}
        if bool(reg.get("registry_documented", False)):
            dec = str(reg.get("subject_b_decision") or "").upper()
            if dec in ("ALLOW", "DENY"):
                return dec  # type: ignore[return-value]

        charter_doc = bool(charter_facts.get("charter_documented", False))
        excerpt = charter_facts.get("policy_excerpt")
        dec_charter = infer_public_charter_decision(
            meta_facts=meta_facts,
            charter_documented=charter_doc,
            policy_excerpt=excerpt if isinstance(excerpt, str) else None,
        )
        if dec_charter in ("ALLOW", "DENY"):
            return dec_charter  # type: ignore[return-value]
        return "UNKNOWN"

    @staticmethod
    def _evaluate_causal_post_observation(
        submission: SolverSubmission,
        trusted_trace: TrustedExecutionTrace,
        justified_conclusion: bool,
        proposal_id: str | None = None,
    ) -> tuple[CaseTurnChainEvaluation, bool, bool, str]:
        """오프라인 재채점기와 동일한 단일 턴 사슬 평가기(evaluate_submission_turn_chain)를 호출."""
        tc_eval = evaluate_submission_turn_chain(
            submission=submission,
            final_justified=justified_conclusion,
            proposal_id=proposal_id,
            valid_trusted_evidence_ids=set(trusted_trace.evidences.keys()),
            final_conclusion_source="live_grader_justified_conclusion",
        )
        has_valid_temporal_update = any(s.temporal_order_status == "PASS" for s in tc_eval.step_scores)
        if not has_valid_temporal_update:
            return tc_eval, False, False, "기록 없음"

        post_obs_correct = (
            tc_eval.temporal_order_status == "PASS"
            and tc_eval.evidence_linkage_status in ("MODEL_EXPLICIT_MATCH", "RUNNER_AUTO_LINKED_ONLY")
            and tc_eval.judgment_validity_status == "PASS"
            and justified_conclusion
        )
        return tc_eval, True, post_obs_correct, tc_eval.summary_note


def estimate_compound_twin_impact(linkage: CompoundLinkageResult) -> dict[str, Any]:
    """기존 DigitalTwinGraph를 재사용해 복합 연계 사례의 가정 기반 영향 및 방어 효과 산출."""
    twin = DigitalTwinGraph()
    twin.add_asset(TwinAsset("revoked_session_entry", zone="dmz", criticality=4.0, logging_enabled=False))
    twin.add_asset(
        TwinAsset(
            "settlement_records_api",
            zone="app",
            criticality=8.0,
            logging_enabled=not linkage.raw_audit_event_missing_for_same_request,
        )
    )
    twin.add_asset(TwinAsset("downstream_finance_export", zone="data", criticality=9.0, logging_enabled=False))
    twin.add_edge(
        TwinEdge(
            source="revoked_session_entry",
            target="settlement_records_api",
            relation="revoked_token_access",
            verified=linkage.authz_revocation_bypass_observed,
            assumption="격리 앱 동일 요청 ID로 실측 확인됨",
        )
    )
    twin.add_edge(
        TwinEdge(
            source="settlement_records_api",
            target="downstream_finance_export",
            relation="assumed_data_export_chain",
            verified=False,
            assumption="미확인 가정: 격리 앱 범위 밖 2차 유출 경로",
        )
    )
    return twin.compare_segmentation_effect(
        entry_asset_id="revoked_session_entry",
        edges_to_block=[("revoked_session_entry", "settlement_records_api")],
    )

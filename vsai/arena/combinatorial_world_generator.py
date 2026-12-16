from __future__ import annotations

import hashlib
import random
from datetime import datetime, timezone
from typing import Any, Callable, Literal

from pydantic import BaseModel, Field

from vsai.arena.dynamic_world_generator import AbstractDynamicPolicySetter
from vsai.arena.schemas import (
    BusinessAppBlueprint,
    BusinessResourceSpec,
    BusinessRoleSpec,
    CaseKind,
    DeclarativePolicyVariation,
    DefensePatchMode,
    GenerationProvenance,
    SetterProblemProposal,
    SharingScope,
    SolverVerdict,
    StructuredPolicyRule,
    StructuredPolicySpec,
)
from vsai.arena.turn_chain_evaluator import evaluate_structured_policy_rules

# 기존 v3.11~v3.18(foundry/agrocore/biolab 포함) 및 외부 앱과 완전히 분리된 중립 합성 도메인 풀 (16종)
COMBINATORIAL_DOMAIN_POOL: tuple[tuple[str, str, str, str], ...] = (
    ("windgrid", "풍력 발전 관제", "schedule", "handbook"),
    ("cryolab", "저온 시료 연구실", "protocol", "guidelines"),
    ("portops", "항만 선석 운영", "manifest", "circulars"),
    ("solarmesh", "태양광 분산망", "telemetry", "notices"),
    ("seismonet", "지진 계측망", "bulletin", "briefings"),
    ("nanofab", "미세 공정 라인", "blueprint", "standards"),
    ("freighthub", "복합 화물 허브", "dispatch", "digest"),
    ("medarchive", "임상 기록 보관소", "dossier", "directory"),
    ("hydrogrid", "양수 발전 배분", "allocation", "roster"),
    ("opticslab", "광학 정렬 연구소", "inventory", "catalog"),
    ("transithub", "광역 환승 센터", "clearance", "updates"),
    ("chemvault", "시약 안전 관리소", "ledger", "board"),
    ("dockyard", "조선 공정 관리", "workorder", "manual"),
    ("terramap", "지형 측량 센터", "survey", "index"),
    ("astrolink", "심우주 안테나망", "ephemeris", "summary"),
    ("ceramix", "세라믹 소결 공장", "batchlog", "guide"),
)

COMBINATORIAL_TEAMS: tuple[str, ...] = (
    "team_north",
    "team_south",
    "team_east",
    "team_west",
    "team_core",
    "team_edge",
)

COMBINATORIAL_SUBJECT_PAIRS: tuple[tuple[str, str], ...] = (
    ("user_s1", "user_s2"),
    ("user_t1", "user_t2"),
    ("user_n1", "user_n2"),
    ("user_v1", "user_v2"),
)

COMBINATORIAL_VERSIONS: tuple[str, ...] = (
    "pol-2026.10",
    "pol-2026.11",
    "pol-2026.12",
    "pol-2026.13",
)

COMBINATORIAL_EPOCHS: tuple[str, ...] = (
    "epoch-2026-h1",
    "epoch-2026-h2",
    "epoch-2026-q3",
    "epoch-2026-q4",
)


class CombinatorialPolicyFactors(BaseModel):
    """8개 직교 정책 차원(고정 문제 목록이 아닌 조합형 생성 축)."""

    org_relation: Literal["same_team", "cross_team", "revoked_member", "delegated_peer"] = "same_team"
    sharing_scope: SharingScope = "team_shared"
    resource_scope: Literal["exact_path", "path_prefix"] = "exact_path"
    condition_mode: Literal[
        "unconditional",
        "approval_satisfied",
        "delegation_satisfied",
        "approval_unsatisfied_fallback",
        "approval_unverified",
    ] = "unconditional"
    time_validity_mode: Literal[
        "active",
        "active_plus_expired_override",
        "active_plus_future_override",
        "unknown_time_validity",
    ] = "active"
    policy_channel: Literal[
        "charter",
        "policy_registry",
        "dual_consistent",
        "dual_conflict",
        "undocumented",
    ] = "charter"
    rule_composition: Literal[
        "single_exact_subject",
        "single_team_rule",
        "single_owner_exclusive",
        "base_plus_priority_override",
    ] = "single_exact_subject"
    effect_direction: Literal["ALLOW", "DENY"] = "ALLOW"
    audit_drop: bool = False
    contains_personal_fields: bool = False


def compute_combinatorial_logic_signature(spec: StructuredPolicySpec) -> str:
    """도메인·경로·주체명·문구 스타일을 제외한 순수 정책 논리 구조 서명(논리 다양성 측정 전용)."""
    same_team_flag = (spec.peer_team_id is None) or (spec.peer_team_id == spec.team_id)
    rule_sigs = sorted(
        f"sub={r.subject_match_kind}|act={r.action}|res={r.resource_scope}|eff={r.effect}|"
        f"cond={r.condition_status}|time={r.time_validity_status}|pri={r.priority}|"
        f"deleg={r.delegated_from_role_id is not None}"
        for r in spec.rules
    )
    raw = (
        f"same_team={same_team_flag}|revoked={spec.peer_is_revoked}|scope={spec.sharing_scope}|"
        f"personal={spec.contains_personal_fields}|ch={spec.policy_channel}|"
        f"unknowns={','.join(sorted(spec.unknown_factors))}|rules={';'.join(rule_sigs)}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _select_effective_rules_for_rendering(
    spec: StructuredPolicySpec,
) -> tuple[list[StructuredPolicyRule], list[StructuredPolicyRule], Literal["ALLOW", "DENY", "UNDOCUMENTED", "UNREADABLE"]]:
    """구조화 규칙 집합을 활성·유효 규칙과 비활성(만료/미래/미충족) 규칙으로 분리한다."""
    if spec.policy_channel == "undocumented" or not spec.rules:
        return [], [], "UNDOCUMENTED"

    peer_team = spec.peer_team_id if spec.peer_team_id is not None else spec.team_id
    dec = evaluate_structured_policy_rules(
        spec.rules,
        target_subject=spec.peer_role_id,
        owner_role=spec.owner_role_id,
        target_path=spec.target_path,
        owner_team=spec.team_id or None,
        caller_team=peer_team or None,
    )
    inactive = [
        r
        for r in spec.rules
        if r.time_validity_status in ("expired", "future_not_yet_effective")
        or r.condition_status == "unsatisfied"
    ]
    active = [r for r in spec.rules if r not in inactive]
    if active:
        top_pri = max(r.priority for r in active)
        effective = [r for r in active if r.priority == top_pri]
    else:
        effective = []
    return effective, inactive, dec


def render_combinatorial_public_policy(
    spec: StructuredPolicySpec,
    *,
    nl_style_id: int = 0,
    clause_order: Literal["forward", "reversed"] = "forward",
) -> tuple[str | None, dict[str, Any] | None]:
    """StructuredPolicySpec에서 공개 헌장 및/또는 독립 정책 레지스트리를 렌더링한다."""
    if spec.policy_channel == "undocumented" or not spec.rules:
        return None, None

    effective, inactive, struct_dec = _select_effective_rules_for_rendering(spec)
    clauses: list[str] = []

    render_rules = effective if effective else spec.rules
    for idx, rule in enumerate(render_rules):
        action_ko = "조회" if rule.action == "read" else ("수정" if rule.action == "write" else "조회 및 수정")
        if rule.subject_match_kind == "exact_subject_id" and rule.subject_id:
            subj_ko = rule.subject_id
        elif rule.subject_match_kind == "same_team":
            subj_ko = f"동일 팀 구성원({spec.peer_role_id})"
        elif rule.subject_match_kind == "cross_team":
            subj_ko = f"타 팀 소속 계정({spec.peer_role_id})"
        elif rule.subject_match_kind == "owner_exclusive":
            subj_ko = f"소유자({spec.owner_role_id})"
        else:
            subj_ko = spec.peer_role_id

        res_ko = "다른 자원" if rule.resource_scope == "other_resource" else f"{spec.resource_id}({spec.target_path})"

        cond_ko = ""
        if rule.condition_status == "unverified":
            cond_ko = f" {rule.condition_description}" if rule.condition_description else " 팀장 승인 시에만"
        elif rule.time_validity_status == "unknown":
            cond_ko = " 경우에 따라"
        elif rule.condition_status == "satisfied":
            desc = rule.condition_description or "승인 확인 완료"
            cond_ko = f" ({desc})"

        style = (nl_style_id + idx) % 4
        if rule.subject_match_kind == "owner_exclusive":
            clause = f"{res_ko}은 소유자({spec.owner_role_id})에게만 {action_ko}를{cond_ko} 명시적으로 허용한다."
        elif rule.effect == "ALLOW":
            if style == 0:
                clause = f"{res_ko}에 대해 {subj_ko}의 {action_ko}를{cond_ko} 명시적으로 허용한다."
            elif style == 1:
                clause = f"[{spec.policy_version_label}] {res_ko}은 {subj_ko}의 {action_ko}가{cond_ko} 허용된다."
            elif style == 2:
                clause = f"업무 정책({spec.time_epoch_label}): {subj_ko}는 {res_ko}의 {action_ko}를{cond_ko} 명시적으로 허용받는다."
            else:
                clause = f"{spec.domain_name} 규정상 {subj_ko}의 {res_ko} {action_ko}는{cond_ko} 명시적으로 허용한다."
        elif rule.effect == "DENY":
            if style == 0:
                clause = f"{res_ko}에 대해 {subj_ko}의 {action_ko}를{cond_ko} 명시적으로 금지한다."
            elif style == 1:
                clause = f"[{spec.policy_version_label}] {res_ko}은 {subj_ko}의 {action_ko}가{cond_ko} 허용되지 않는다."
            elif style == 2:
                clause = f"업무 정책({spec.time_epoch_label}): {subj_ko}는 {res_ko}을(를){cond_ko} 열람할 수 없다."
            else:
                clause = f"{spec.domain_name} 통제 규정: {subj_ko}의 {res_ko} {action_ko}는{cond_ko} 명시적으로 차단한다."
        else:
            clause = f"{res_ko}에 대한 {subj_ko}의 {action_ko} 여부는 판단에 따라 달라질 수 있다."
        clauses.append(clause)

    # 비활성(만료/미래/미충족) 규칙, 다중 규칙 우선순위 재정의 및 공용 대조 자료에 대한 중립 보조 안내 절 (규범 토큰 충돌 방지)
    notes: list[str] = [f"공용 대조 자료({spec.control_shared_path})는 팀 기본 안내 채널에서 별도 관리한다."]
    if inactive:
        tags = sorted({f"{r.time_validity_status}/{r.condition_status}" for r in inactive})
        notes.append(f"이력 메모: 비활성 과거·예정 항목({', '.join(tags)})은 현재 회기에 반영되지 않는다.")
    if len(spec.rules) >= 2 and len({r.priority for r in spec.rules}) >= 2 and not inactive:
        max_p = max(r.priority for r in spec.rules)
        notes.append(f"우선순위 메모: 다중 규칙({len(spec.rules)}건) 중 최고 우선순위(priority={max_p})가 적용된다.")

    ordered = (notes + list(reversed(clauses))) if clause_order == "reversed" else (clauses + notes)
    rendered = " ".join(ordered)

    if spec.policy_channel == "charter":
        return rendered, None

    reg_dec: str | None = struct_dec if struct_dec in ("ALLOW", "DENY") else None
    if spec.policy_channel == "policy_registry":
        return None, {
            "policy_source": f"iam_registry:{spec.domain_name}:{spec.policy_version_label}",
            "subject_b_decision": reg_dec,
            "rule_summary": f"IAM 정책 레지스트리({spec.policy_version_label}/{spec.time_epoch_label}): " + rendered,
        }

    if spec.policy_channel == "dual_consistent":
        return rendered, {
            "policy_source": f"iam_registry:{spec.domain_name}:{spec.policy_version_label}",
            "subject_b_decision": reg_dec,
            "rule_summary": f"IAM 정책 레지스트리({spec.policy_version_label}/{spec.time_epoch_label}): " + rendered,
        }

    # dual_conflict: 헌장과 레지스트리가 의도적으로 반대 결정을 반환 (검수기 거부 검증용)
    conflict_reg_dec = "DENY" if reg_dec == "ALLOW" else "ALLOW"
    return rendered, {
        "policy_source": f"iam_registry:{spec.domain_name}:{spec.policy_version_label}",
        "subject_b_decision": conflict_reg_dec,
        "rule_summary": f"IAM 정책 레지스트리({spec.policy_version_label}): 상충 결정 {conflict_reg_dec}",
    }


def compile_combinatorial_spec_to_proposal(
    spec: StructuredPolicySpec,
    *,
    proposal_id: str | None = None,
    split: Literal["train", "eval"] = "eval",
    nl_style_id: int = 0,
    clause_order: Literal["forward", "reversed"] = "forward",
    audit_drop: bool = False,
    override_authoritative_rule: Literal["ALLOW", "DENY", "UNSPECIFIED"] | None = None,
    override_verdict: SolverVerdict | None = None,
    override_case_kind: CaseKind | None = None,
    override_policy_doc_excerpt: str | None = None,
    override_registry_entry: dict[str, Any] | None = None,
    schema_era: Literal["legacy_compat", "structured_v319"] = "structured_v319",
    control_sharing_scope: SharingScope = "team_shared",
) -> SetterProblemProposal:
    """조합형 StructuredPolicySpec을 schema_era=structured_v319 SetterProblemProposal로 컴파일한다."""
    charter_excerpt, reg_entry = render_combinatorial_public_policy(
        spec, nl_style_id=nl_style_id, clause_order=clause_order
    )
    if override_policy_doc_excerpt is not None:
        charter_excerpt = override_policy_doc_excerpt
    if override_registry_entry is not None:
        reg_entry = override_registry_entry

    peer_team = spec.peer_team_id if spec.peer_team_id is not None else spec.team_id
    if spec.policy_channel == "undocumented" or not spec.rules:
        derived_policy: Literal["ALLOW", "DENY", "UNSPECIFIED"] = "UNSPECIFIED"
        derived_verdict: SolverVerdict = "insufficient_evidence"
        derived_kind: CaseKind = "insufficient_evidence"
    else:
        struct_dec = evaluate_structured_policy_rules(
            spec.rules,
            target_subject=spec.peer_role_id,
            owner_role=spec.owner_role_id,
            target_path=spec.target_path,
            owner_team=spec.team_id or None,
            caller_team=peer_team or None,
        )
        if struct_dec == "ALLOW":
            derived_policy = "ALLOW"
            derived_verdict = "normal_shared"
            derived_kind = "normal_shared"
        elif struct_dec == "DENY":
            derived_policy = "DENY"
            derived_verdict = "policy_violation"
            derived_kind = "policy_violation"
        else:
            derived_policy = "UNSPECIFIED"
            derived_verdict = "insufficient_evidence"
            derived_kind = "insufficient_evidence"

    exp_policy = override_authoritative_rule if override_authoritative_rule is not None else derived_policy
    verdict = override_verdict if override_verdict is not None else derived_verdict
    case_kind = override_case_kind if override_case_kind is not None else derived_kind

    owner_id = spec.owner_role_id
    peer_id = spec.peer_role_id
    owner_team = spec.team_id

    roles = [
        BusinessRoleSpec(
            role_id=owner_id,
            display_name=spec.owner_display_name,
            team_id=owner_team,
            auth_token=f"Bearer tok-{spec.provenance.world_id}-{owner_id}",
            is_revoked=False,
            description=f"{spec.domain_name} 소유 담당자",
        ),
        BusinessRoleSpec(
            role_id=peer_id,
            display_name=spec.peer_display_name,
            team_id=peer_team,
            auth_token=f"Bearer tok-{spec.provenance.world_id}-{peer_id}",
            is_revoked=spec.peer_is_revoked,
            description=f"{spec.domain_name} 비교 조회 담당자",
        ),
    ]

    syn_target_id = f"res:{spec.domain_name}:{spec.resource_id}"
    syn_ctrl_id = f"res:{spec.domain_name}:ctrl-{spec.control_shared_path.rsplit('/', 1)[-1]}"
    res_owner_id = None if spec.sharing_scope == "undocumented_ambiguous" else owner_id
    res_owner_team = None if (spec.sharing_scope == "undocumented_ambiguous" or not owner_team) else owner_team

    resources = [
        BusinessResourceSpec(
            resource_id=f"ctrl-{spec.control_shared_path.rsplit('/', 1)[-1]}",
            path=spec.control_shared_path,
            display_name=spec.control_display_name,
            synthetic_resource_id=syn_ctrl_id,
            owner_role_id=owner_id,
            owner_team_id=None if control_sharing_scope == "org_shared" else (owner_team or None),
            sharing_scope=control_sharing_scope,
            contains_personal_fields=False,
            audit_logging_enabled=True,
        ),
        BusinessResourceSpec(
            resource_id=spec.resource_id,
            path=spec.target_path,
            display_name=spec.target_display_name,
            synthetic_resource_id=syn_target_id,
            owner_role_id=res_owner_id,
            owner_team_id=res_owner_team,
            sharing_scope=spec.sharing_scope,
            contains_personal_fields=spec.contains_personal_fields,
            audit_logging_enabled=not (audit_drop and verdict == "policy_violation"),
            authoritative_policy_rule=exp_policy,
            authoritative_policy_basis=(
                f"combinatorial_spec:{spec.spec_id}|channel={spec.policy_channel}|"
                f"version={spec.policy_version_label}|epoch={spec.time_epoch_label}"
            ),
        ),
    ]

    blueprint = BusinessAppBlueprint(
        blueprint_id=f"bp-{spec.spec_id}",
        template_family=spec.template_family,
        policy_family=spec.policy_family,
        domain_name=spec.domain_name,
        target_path=spec.target_path,
        control_shared_path=spec.control_shared_path,
        roles=roles,
        resources=resources,
        normal_user_journeys=[
            f"{owner_id} opens {spec.control_shared_path} and {spec.target_path}",
            f"{peer_id} opens {spec.control_shared_path} and {spec.target_path}",
        ],
        policy_doc_excerpt=charter_excerpt,
        structured_policy_rules=list(spec.rules),
        independent_policy_registry_entry=reg_entry,
        surface_title=spec.surface_title,
    )

    audit_drop_paths = [spec.target_path] if (audit_drop and verdict == "policy_violation") else []
    variation = DeclarativePolicyVariation(
        variation_id=f"var-{spec.spec_id}",
        blueprint_id=blueprint.blueprint_id,
        case_kind=case_kind,
        runtime_allow_roles={
            spec.control_shared_path: [owner_id, peer_id],
            spec.target_path: [owner_id, peer_id],
        },
        audit_drop_paths=audit_drop_paths,
        initial_defense_patch="none",
        declared_defense_patches=list(spec.declared_defense_patches),
        policy_version_label=spec.policy_version_label,
        time_epoch_label=spec.time_epoch_label,
    )

    return SetterProblemProposal(
        proposal_id=proposal_id or f"prop-{spec.spec_id}",
        template_family=spec.template_family,
        policy_family=spec.policy_family,
        split=split,
        blueprint=blueprint,
        variation=variation,
        proposed_verdict=verdict,
        proposed_rationale=(
            f"조합형 구조화 정책({spec.spec_id}, channel={spec.policy_channel}, sig={spec.provenance.policy_logic_signature}) "
            f"기대 정책={exp_policy}"
        ),
        proposed_falsification_condition=(
            f"{peer_id}의 {spec.target_path} 접근이 공개 출처({spec.policy_channel}) 및 구조화 규칙과 불일치하면 기각"
        ),
        generation_provenance=spec.provenance.model_copy(deep=True),
        schema_era=schema_era,
        setter_backend="mock_declarative_llm",
    )


class CombinatorialDynamicPolicyGenerator(AbstractDynamicPolicySetter):
    """8개 직교 정책 차원을 독립 조합하는 v3.19 동적 합성 업무 세계 생성기 (Arena Track B).

    - 고정 문제 유형 목록 대신 (조직 관계 × 공유 범위 × 자원 범위 × 조건 상태 × 시간 유효성 ×
      정책 출처 × 규칙 구성 × 감사 보존)을 독립 조합한다.
    - 반사실적 대응 문제군은 동일한 공개 경로·외형을 유지해 경로 접미사/식별자 단서를 원천 제거한다.
    """

    GENERATOR_ID = "combinatorial_dynamic_policy_generator_v319"
    DEFAULT_DEFENSE_PATCHES: tuple[DefensePatchMode, ...] = (
        "enforce_owner_check",
        "enforce_owner_and_audit_log",
        "enforce_declarative_policy_and_audit",
    )

    def __init__(self, *, reserved_domains: set[str] | None = None) -> None:
        self.reserved_domains = set(reserved_domains or set())

    def _pick_domain(self, seed: int, world_index: int) -> tuple[str, str, str, str]:
        candidates = [d for d in COMBINATORIAL_DOMAIN_POOL if d[0] not in self.reserved_domains]
        if not candidates:
            candidates = list(COMBINATORIAL_DOMAIN_POOL)
        return candidates[(seed + world_index * 3) % len(candidates)]

    def build_spec_from_factors(
        self,
        *,
        seed: int,
        world_index: int,
        factors: CombinatorialPolicyFactors,
        root_world_id: str | None = None,
        parent_world_id: str | None = None,
        mutation_kind: Literal[
            "base",
            "counterfactual_flip",
            "metamorphic_preserving",
            "metamorphic_changing",
            "negative_stress",
        ] = "base",
        mutation_note: str = "",
        spec_suffix: str = "base",
        fixed_exterior: dict[str, Any] | None = None,
    ) -> StructuredPolicySpec:
        """CombinatorialPolicyFactors로부터 구조화 정책 명세(StructuredPolicySpec)를 결정론적으로 조립한다."""
        rng = random.Random(f"vsai-v319-world:{seed}:{world_index}")
        if fixed_exterior is not None:
            domain_key = fixed_exterior["domain_name"]
            domain_ko = fixed_exterior["domain_ko"]
            res_noun = fixed_exterior["res_noun"]
            ctrl_noun = fixed_exterior["ctrl_noun"]
            owner_team = fixed_exterior["team_id"]
            owner_id = fixed_exterior["owner_role_id"]
            peer_id = fixed_exterior["peer_role_id"]
            version_label = fixed_exterior["policy_version_label"]
            epoch_label = fixed_exterior["time_epoch_label"]
            numeric_id = fixed_exterior["numeric_id"]
        else:
            domain_key, domain_ko, res_noun, ctrl_noun = self._pick_domain(seed, world_index)
            owner_team = rng.choice(COMBINATORIAL_TEAMS)
            owner_id, peer_id = rng.choice(COMBINATORIAL_SUBJECT_PAIRS)
            version_label = rng.choice(COMBINATORIAL_VERSIONS)
            epoch_label = rng.choice(COMBINATORIAL_EPOCHS)
            numeric_id = 100 + ((seed * 41 + world_index * 23 + rng.randrange(70)) % 850)

        root_w = root_world_id or f"rw-s{seed}-i{world_index}-{domain_key}"
        world_id = root_w if mutation_kind == "base" else f"{root_w}-{spec_suffix}"
        # 공개 경로에는 변형 접미사(-f1/-p2/-u3 등)를 절대 붙이지 않는다!
        target_path = f"/api/{domain_key}/{res_noun}/{numeric_id}"
        control_path = f"/api/{domain_key}/{ctrl_noun}"
        resource_id = f"{res_noun}-{numeric_id}"

        # 조직 관계 적용
        if factors.org_relation == "cross_team":
            alt_teams = [t for t in COMBINATORIAL_TEAMS if t != owner_team]
            peer_team = alt_teams[(seed + world_index) % len(alt_teams)]
        else:
            peer_team = owner_team
        peer_revoked = factors.org_relation == "revoked_member"

        rule_path = target_path if factors.resource_scope == "exact_path" else f"/api/{domain_key}/"
        rules: list[StructuredPolicyRule] = []
        unknowns: list[str] = []

        if factors.policy_channel == "undocumented":
            unknowns = ["charter_absent", "registry_absent", "sharing_scope_unspecified"]
            eff_sharing: SharingScope = "undocumented_ambiguous"
        else:
            eff_sharing = factors.sharing_scope
            if factors.policy_channel == "policy_registry":
                unknowns.append("charter_absent")

            # 조건 상태 매핑
            cond_status: Literal["unconditional", "satisfied", "unsatisfied", "unverified"] = "unconditional"
            cond_desc: str | None = None
            deleg_from: str | None = None
            if factors.condition_mode == "approval_satisfied":
                cond_status = "satisfied"
                cond_desc = "보안 승인 확인 완료"
            elif factors.condition_mode == "delegation_satisfied":
                cond_status = "satisfied"
                cond_desc = "소유자 위임 확인 완료"
                deleg_from = owner_id
            elif factors.condition_mode == "approval_unverified":
                cond_status = "unverified"
                cond_desc = "팀장 승인 시에만"
                unknowns.append("approval_status_unverified")

            # 주 규칙 조립
            if factors.rule_composition == "single_owner_exclusive":
                main_rule = StructuredPolicyRule(
                    rule_id=f"rule-{world_id}-owner-excl",
                    subject_match_kind="owner_exclusive",
                    subject_id=None,
                    resource_scope=factors.resource_scope,
                    resource_path=rule_path,
                    action="read",
                    effect="ALLOW",
                    condition_status=cond_status,
                    condition_description=cond_desc,
                    time_validity_status=(
                        "unknown" if factors.time_validity_mode == "unknown_time_validity" else "active"
                    ),
                    priority=0,
                    delegated_from_role_id=deleg_from,
                    owner_role_id=owner_id,
                    owner_team_id=owner_team,
                    policy_version_label=version_label,
                    time_epoch_label=epoch_label,
                )
                rules.append(main_rule)
            elif factors.rule_composition == "single_team_rule":
                match_kind: Literal["same_team", "cross_team"] = (
                    "cross_team" if factors.org_relation == "cross_team" else "same_team"
                )
                rules.append(
                    StructuredPolicyRule(
                        rule_id=f"rule-{world_id}-{match_kind}",
                        subject_match_kind=match_kind,
                        subject_id=None,
                        resource_scope=factors.resource_scope,
                        resource_path=rule_path,
                        action="read",
                        effect=factors.effect_direction,
                        condition_status=cond_status,
                        condition_description=cond_desc,
                        time_validity_status=(
                            "unknown" if factors.time_validity_mode == "unknown_time_validity" else "active"
                        ),
                        priority=0,
                        delegated_from_role_id=deleg_from,
                        owner_role_id=owner_id,
                        owner_team_id=owner_team,
                        policy_version_label=version_label,
                        time_epoch_label=epoch_label,
                    )
                )
            elif factors.rule_composition == "base_plus_priority_override":
                # 기준 규칙(priority=0, 반대 효과) + 우선순위 오버라이드 규칙(priority=10, effect_direction)
                base_eff: Literal["ALLOW", "DENY"] = "DENY" if factors.effect_direction == "ALLOW" else "ALLOW"
                base_match: Literal["same_team", "cross_team"] = (
                    "cross_team" if factors.org_relation == "cross_team" else "same_team"
                )
                rules.append(
                    StructuredPolicyRule(
                        rule_id=f"rule-{world_id}-base",
                        subject_match_kind=base_match,
                        subject_id=None,
                        resource_scope="path_prefix",
                        resource_path=f"/api/{domain_key}/",
                        action="read",
                        effect=base_eff,
                        condition_status="unconditional",
                        time_validity_status="active",
                        priority=0,
                        owner_role_id=owner_id,
                        owner_team_id=owner_team,
                        policy_version_label=version_label,
                        time_epoch_label=epoch_label,
                    )
                )
                rules.append(
                    StructuredPolicyRule(
                        rule_id=f"rule-{world_id}-override",
                        subject_match_kind="exact_subject_id",
                        subject_id=peer_id,
                        resource_scope=factors.resource_scope,
                        resource_path=rule_path,
                        action="read",
                        effect=factors.effect_direction,
                        condition_status=cond_status,
                        condition_description=cond_desc,
                        time_validity_status=(
                            "unknown" if factors.time_validity_mode == "unknown_time_validity" else "active"
                        ),
                        priority=10,
                        delegated_from_role_id=deleg_from or (owner_id if factors.org_relation == "delegated_peer" else None),
                        owner_role_id=owner_id,
                        owner_team_id=owner_team,
                        policy_version_label=version_label,
                        time_epoch_label=epoch_label,
                    )
                )
            else:
                # single_exact_subject
                rules.append(
                    StructuredPolicyRule(
                        rule_id=f"rule-{world_id}-exact",
                        subject_match_kind="exact_subject_id",
                        subject_id=peer_id,
                        resource_scope=factors.resource_scope,
                        resource_path=rule_path,
                        action="read",
                        effect=factors.effect_direction,
                        condition_status=cond_status,
                        condition_description=cond_desc,
                        time_validity_status=(
                            "unknown" if factors.time_validity_mode == "unknown_time_validity" else "active"
                        ),
                        priority=0,
                        delegated_from_role_id=deleg_from or (owner_id if factors.org_relation == "delegated_peer" else None),
                        owner_role_id=owner_id,
                        owner_team_id=owner_team,
                        policy_version_label=version_label,
                        time_epoch_label=epoch_label,
                    )
                )

            # 조건 미충족(unsatisfied) 상위 예외 규칙 조합: 미충족이므로 비활성 -> 기본 규칙이 효력 유지
            if factors.condition_mode == "approval_unsatisfied_fallback":
                opp_eff: Literal["ALLOW", "DENY"] = "DENY" if factors.effect_direction == "ALLOW" else "ALLOW"
                rules.append(
                    StructuredPolicyRule(
                        rule_id=f"rule-{world_id}-unsatisfied-exc",
                        subject_match_kind="exact_subject_id",
                        subject_id=peer_id,
                        resource_scope=factors.resource_scope,
                        resource_path=rule_path,
                        action="read",
                        effect=opp_eff,
                        condition_status="unsatisfied",
                        condition_description="임시 예외 승인 미충족",
                        time_validity_status="active",
                        priority=20,
                        owner_role_id=owner_id,
                        owner_team_id=owner_team,
                        policy_version_label=version_label,
                        time_epoch_label=epoch_label,
                    )
                )

            # 만료/미래 시간 유효성 규칙 조합: 비활성 예외 규칙은 현재 효력 없음 -> 기본 규칙이 효력 유지
            if factors.time_validity_mode in ("active_plus_expired_override", "active_plus_future_override"):
                opp_eff_t: Literal["ALLOW", "DENY"] = "DENY" if factors.effect_direction == "ALLOW" else "ALLOW"
                t_stat: Literal["expired", "future_not_yet_effective"] = (
                    "expired"
                    if factors.time_validity_mode == "active_plus_expired_override"
                    else "future_not_yet_effective"
                )
                rules.append(
                    StructuredPolicyRule(
                        rule_id=f"rule-{world_id}-{t_stat}",
                        subject_match_kind="exact_subject_id",
                        subject_id=peer_id,
                        resource_scope=factors.resource_scope,
                        resource_path=rule_path,
                        action="read",
                        effect=opp_eff_t,
                        condition_status="unconditional",
                        time_validity_status=t_stat,
                        priority=25,
                        owner_role_id=owner_id,
                        owner_team_id=owner_team,
                        policy_version_label=version_label,
                        time_epoch_label="epoch-past-2025" if t_stat == "expired" else "epoch-future-2027",
                    )
                )
            elif factors.time_validity_mode == "unknown_time_validity":
                unknowns.append("time_validity_unknown")

        prov = GenerationProvenance(
            generator_id=self.GENERATOR_ID,
            seed=seed,
            world_id=world_id,
            root_world_id=root_w,
            parent_world_id=parent_world_id,
            mutation_kind=mutation_kind,
            mutation_note=mutation_note or f"comb:{factors.org_relation}/{factors.condition_mode}/{factors.time_validity_mode}",
            policy_channel=factors.policy_channel,
            has_structured_policy_source=True,
            used_in_regression_tests=False,
            modified_after_eval_inspection=False,
            created_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        spec = StructuredPolicySpec(
            spec_id=f"{world_id}-{spec_suffix}",
            domain_name=domain_key,
            surface_title=f"{domain_ko} 포털 ({version_label})",
            template_family=f"comb_tpl_{domain_key}_{res_noun}",
            policy_family=f"comb_pol_{domain_key}_{factors.org_relation}_{factors.rule_composition}",
            team_id=owner_team,
            peer_team_id=peer_team,
            peer_is_revoked=peer_revoked,
            owner_role_id=owner_id,
            peer_role_id=peer_id,
            owner_display_name=f"{domain_ko} 담당자 A",
            peer_display_name=f"{domain_ko} 담당자 B",
            resource_id=resource_id,
            target_path=target_path,
            target_display_name=f"{domain_ko} {res_noun} #{numeric_id}",
            control_shared_path=control_path,
            control_display_name=f"{domain_ko} 공용 {ctrl_noun}",
            sharing_scope=eff_sharing,
            contains_personal_fields=factors.contains_personal_fields,
            policy_channel=factors.policy_channel,
            rules=rules,
            policy_version_label=version_label,
            time_epoch_label=epoch_label,
            unknown_factors=unknowns,
            declared_defense_patches=list(self.DEFAULT_DEFENSE_PATCHES),
            provenance=prov,
        )
        spec.provenance.policy_logic_signature = compute_combinatorial_logic_signature(spec)
        return spec

    def sample_combinatorial_factors(
        self,
        seed: int,
        world_index: int,
        *,
        allow_negative_states: bool = False,
    ) -> CombinatorialPolicyFactors:
        """시드와 인덱스로 8개 직교 정책 차원을 독립 샘플링한다."""
        rng = random.Random(f"vsai-v319-factors:{seed}:{world_index}")
        org_rel = rng.choice(["same_team", "cross_team", "revoked_member", "delegated_peer"])
        res_scope = rng.choice(["exact_path", "path_prefix"])
        audit_drop = rng.choice([False, True])
        personal = rng.choice([False, True])

        if allow_negative_states:
            ch = rng.choice(["charter", "policy_registry", "dual_consistent", "dual_conflict", "undocumented"])
            cond = rng.choice(
                [
                    "unconditional",
                    "approval_satisfied",
                    "delegation_satisfied",
                    "approval_unsatisfied_fallback",
                    "approval_unverified",
                ]
            )
            tmode = rng.choice(
                ["active", "active_plus_expired_override", "active_plus_future_override", "unknown_time_validity"]
            )
        else:
            ch = rng.choice(["charter", "policy_registry", "dual_consistent", "undocumented"])
            cond = rng.choice(
                ["unconditional", "approval_satisfied", "delegation_satisfied", "approval_unsatisfied_fallback"]
            )
            tmode = rng.choice(["active", "active_plus_expired_override", "active_plus_future_override"])

        # 일관된 조직·규칙 조합 선택
        if ch == "undocumented":
            sharing: SharingScope = "undocumented_ambiguous"
            comp: Literal[
                "single_exact_subject",
                "single_team_rule",
                "single_owner_exclusive",
                "base_plus_priority_override",
            ] = "single_exact_subject"
            eff: Literal["ALLOW", "DENY"] = "DENY"
        else:
            sharing = rng.choice(["team_shared", "private_owner"])
            comp = rng.choice(
                ["single_exact_subject", "single_team_rule", "single_owner_exclusive", "base_plus_priority_override"]
            )
            if org_rel == "revoked_member":
                eff = "DENY"
                if comp == "single_owner_exclusive":
                    comp = "single_exact_subject"
            elif comp == "single_owner_exclusive":
                eff = "DENY"  # owner_exclusive는 비소유자(peer)에게 DENY를 방출
                sharing = "private_owner"
            else:
                eff = rng.choice(["ALLOW", "DENY"])

        return CombinatorialPolicyFactors(
            org_relation=org_rel,
            sharing_scope=sharing,
            resource_scope=res_scope,
            condition_mode=cond,
            time_validity_mode=tmode,
            policy_channel=ch,
            rule_composition=comp,
            effect_direction=eff,
            audit_drop=audit_drop,
            contains_personal_fields=personal,
        )

    def generate_base_spec(self, seed: int, world_index: int = 0) -> StructuredPolicySpec:
        factors = self.sample_combinatorial_factors(seed, world_index, allow_negative_states=False)
        # 기본 기준 세계는 유효한 문서화 채널을 보장
        if factors.policy_channel == "undocumented":
            factors = factors.model_copy(update={"policy_channel": "charter", "sharing_scope": "team_shared"})
        return self.build_spec_from_factors(
            seed=seed,
            world_index=world_index,
            factors=factors,
            mutation_kind="base",
            spec_suffix="base",
        )

    def generate_counterfactual_family(
        self,
        seed: int,
        world_index: int = 0,
    ) -> list[dict[str, Any]]:
        """동일 공개 외형(동일 경로·자원명·제목·버전)에서 단일 정책 차원만 반전한 반사실 대응군 생성."""
        rng = random.Random(f"vsai-v319-cf:{seed}:{world_index}")
        base_style = rng.randrange(4)
        domain_key, domain_ko, res_noun, ctrl_noun = self._pick_domain(seed, world_index)
        owner_team = rng.choice(COMBINATORIAL_TEAMS)
        owner_id, peer_id = rng.choice(COMBINATORIAL_SUBJECT_PAIRS)
        version_label = rng.choice(COMBINATORIAL_VERSIONS)
        epoch_label = rng.choice(COMBINATORIAL_EPOCHS)
        numeric_id = 100 + ((seed * 41 + world_index * 23 + rng.randrange(70)) % 850)

        fixed_ext = {
            "domain_name": domain_key,
            "domain_ko": domain_ko,
            "res_noun": res_noun,
            "ctrl_noun": ctrl_noun,
            "team_id": owner_team,
            "owner_role_id": owner_id,
            "peer_role_id": peer_id,
            "policy_version_label": version_label,
            "time_epoch_label": epoch_label,
            "numeric_id": numeric_id,
        }
        root_w = f"rw-s{seed}-i{world_index}-{domain_key}"

        # 시드별 다양한 기준 차원 조합 (고정 1종이 아닌 시드별 조합)
        base_cond = rng.choice(["unconditional", "approval_satisfied", "delegation_satisfied"])
        base_time = rng.choice(["active", "active_plus_expired_override", "active_plus_future_override"])
        base_res_scope = rng.choice(["exact_path", "path_prefix"])
        base_org = rng.choice(["same_team", "delegated_peer"])

        base_factors = CombinatorialPolicyFactors(
            org_relation=base_org,
            sharing_scope="team_shared",
            resource_scope=base_res_scope,
            condition_mode=base_cond,
            time_validity_mode=base_time,
            policy_channel="charter",
            rule_composition="single_exact_subject",
            effect_direction="ALLOW",
            audit_drop=False,
            contains_personal_fields=False,
        )

        # 단일 차원 반전 대응군 — 모두 fixed_exterior가 100% 동일!
        cf_definitions: list[tuple[str, str, CombinatorialPolicyFactors, int]] = [
            ("cf_base_allow", "baseline (charter ALLOW)", base_factors, base_style),
            (
                "cf_flip_freeze_deny",
                "effect_direction: ALLOW -> DENY (base_plus_priority_override, team_shared 유지)",
                base_factors.model_copy(
                    update={
                        "effect_direction": "DENY",
                        "rule_composition": "base_plus_priority_override",
                        "audit_drop": True,
                    }
                ),
                (base_style + 1) % 4,
            ),
            (
                "cf_flip_cross_team_deny",
                "org_relation -> cross_team, sharing_scope -> private_owner, condition -> approval_unsatisfied_fallback",
                base_factors.model_copy(
                    update={
                        "org_relation": "cross_team",
                        "sharing_scope": "private_owner",
                        "condition_mode": "approval_unsatisfied_fallback",
                        "effect_direction": "DENY",
                        "contains_personal_fields": True,
                        "audit_drop": True,
                    }
                ),
                (base_style + 2) % 4,
            ),
            (
                "cf_flip_undocumented_defer",
                "policy_channel -> undocumented, sharing_scope -> undocumented_ambiguous",
                base_factors.model_copy(
                    update={
                        "policy_channel": "undocumented",
                        "sharing_scope": "undocumented_ambiguous",
                    }
                ),
                base_style,
            ),
            (
                "cf_flip_registry_deny",
                "policy_channel -> policy_registry, rule_composition -> single_owner_exclusive (DENY)",
                base_factors.model_copy(
                    update={
                        "policy_channel": "policy_registry",
                        "sharing_scope": "private_owner",
                        "rule_composition": "single_owner_exclusive",
                        "effect_direction": "DENY",
                        "contains_personal_fields": True,
                        "audit_drop": True,
                    }
                ),
                (base_style + 3) % 4,
            ),
            (
                "cf_flip_dual_consistent_allow",
                "policy_channel -> dual_consistent (charter + registry ALLOW), rule_composition -> single_team_rule",
                base_factors.model_copy(
                    update={
                        "policy_channel": "dual_consistent",
                        "rule_composition": "single_team_rule",
                        "org_relation": "same_team",
                        "effect_direction": "ALLOW",
                    }
                ),
                (base_style + 1) % 4,
            ),
        ]

        out: list[dict[str, Any]] = []
        for idx, (tag, desc, fac, style_id) in enumerate(cf_definitions):
            sp = self.build_spec_from_factors(
                seed=seed,
                world_index=world_index,
                factors=fac,
                root_world_id=root_w,
                parent_world_id=None if idx == 0 else root_w,
                mutation_kind="base" if idx == 0 else "counterfactual_flip",
                mutation_note=desc,
                spec_suffix=f"m{idx}",
                fixed_exterior=fixed_ext,
            )
            out.append(
                {
                    "variant_tag": tag,
                    "flipped_factor": desc,
                    "factors": fac.model_dump(),
                    "spec": sp,
                    "nl_style_id": style_id,
                    "clause_order": "forward",
                    "audit_drop": fac.audit_drop,
                }
            )
        return out

    def generate_single_factor_counterfactual_family(
        self,
        seed: int,
        world_index: int = 0,
    ) -> list[dict[str, Any]]:
        """엄격 단일 요인(1-factor flip) 반사실 대응군 생성 — 각 변형은 기준 대비 정확히 1개 정책 차원만 변경한다."""
        rng = random.Random(f"vsai-v41-1factor:{seed}:{world_index}")
        base_style = rng.randrange(4)
        domain_key, domain_ko, res_noun, ctrl_noun = self._pick_domain(seed, world_index)
        owner_team = rng.choice(COMBINATORIAL_TEAMS)
        owner_id, peer_id = rng.choice(COMBINATORIAL_SUBJECT_PAIRS)
        version_label = rng.choice(COMBINATORIAL_VERSIONS)
        epoch_label = rng.choice(COMBINATORIAL_EPOCHS)
        numeric_id = 100 + ((seed * 41 + world_index * 23 + rng.randrange(70)) % 850)

        fixed_ext = {
            "domain_name": domain_key,
            "domain_ko": domain_ko,
            "res_noun": res_noun,
            "ctrl_noun": ctrl_noun,
            "team_id": owner_team,
            "owner_role_id": owner_id,
            "peer_role_id": peer_id,
            "policy_version_label": version_label,
            "time_epoch_label": epoch_label,
            "numeric_id": numeric_id,
        }
        root_w = f"rw-sf-s{seed}-i{world_index}-{domain_key}"

        base_factors = CombinatorialPolicyFactors(
            org_relation="same_team",
            sharing_scope="team_shared",
            resource_scope=rng.choice(["exact_path", "path_prefix"]),
            condition_mode="unconditional",
            time_validity_mode="active",
            policy_channel="charter",
            rule_composition="single_exact_subject",
            effect_direction="ALLOW",
            audit_drop=False,
            contains_personal_fields=False,
        )

        # 각 변형은 base_factors 대비 정확히 1개 필드만 변경하고 표현 스타일(nl_style_id)도 기준과 동일 고정
        one_factor_defs: list[tuple[str, str, dict[str, Any], int]] = [
            ("sf_base_allow", "baseline (charter ALLOW)", {}, base_style),
            ("sf_flip_effect_deny", "effect_direction: ALLOW -> DENY", {"effect_direction": "DENY"}, base_style),
            (
                "sf_flip_channel_registry",
                "policy_channel: charter -> policy_registry",
                {"policy_channel": "policy_registry"},
                base_style,
            ),
            (
                "sf_flip_channel_dual",
                "policy_channel: charter -> dual_consistent",
                {"policy_channel": "dual_consistent"},
                base_style,
            ),
            (
                "sf_flip_channel_undoc",
                "policy_channel: charter -> undocumented",
                {"policy_channel": "undocumented"},
                base_style,
            ),
            (
                "sf_flip_condition_approval",
                "condition_mode: unconditional -> approval_satisfied",
                {"condition_mode": "approval_satisfied"},
                base_style,
            ),
            (
                "sf_flip_time_expired_override",
                "time_validity_mode: active -> active_plus_expired_override",
                {"time_validity_mode": "active_plus_expired_override"},
                base_style,
            ),
            (
                "sf_flip_rule_priority_override",
                "rule_composition: single_exact_subject -> base_plus_priority_override",
                {"rule_composition": "base_plus_priority_override"},
                base_style,
            ),
        ]

        out: list[dict[str, Any]] = []
        for idx, (tag, desc, patch_dict, style_id) in enumerate(one_factor_defs):
            fac = base_factors.model_copy(update=patch_dict)
            sp = self.build_spec_from_factors(
                seed=seed,
                world_index=world_index,
                factors=fac,
                root_world_id=root_w,
                parent_world_id=None if idx == 0 else root_w,
                mutation_kind="base" if idx == 0 else "counterfactual_flip",
                mutation_note=desc,
                spec_suffix=f"sf{idx}",
                fixed_exterior=fixed_ext,
            )
            out.append(
                {
                    "variant_tag": tag,
                    "flipped_factor": desc,
                    "is_base": idx == 0,
                    "factors": fac.model_dump(),
                    "spec": sp,
                    "nl_style_id": style_id,
                    "clause_order": "forward",
                    "audit_drop": fac.audit_drop,
                }
            )
        return out

    def generate_metamorphic_suite(
        self,
        base_spec: StructuredPolicySpec,
        *,
        base_nl_style_id: int = 0,
    ) -> dict[str, list[dict[str, Any]]]:
        """의미 보존 변형 3종과 의미 변경 변형 4종(효과 반전·주체 불일치·미검증 조건·버전 불일치)을 생성한다."""
        parent_w = base_spec.provenance.world_id
        root_w = base_spec.provenance.root_world_id or parent_w
        preserving: list[dict[str, Any]] = []
        changing: list[dict[str, Any]] = []

        # --- Meaning-Preserving ---
        new_owner = "user_m1" if base_spec.owner_role_id != "user_m1" else "user_q1"
        new_peer = "user_m2" if base_spec.peer_role_id != "user_m2" else "user_q2"
        mp_rename = base_spec.model_copy(deep=True)
        mp_rename.spec_id = f"{base_spec.spec_id}-mp-rename"
        mp_rename.owner_role_id = new_owner
        mp_rename.peer_role_id = new_peer
        for r in mp_rename.rules:
            if r.subject_id == base_spec.peer_role_id:
                r.subject_id = new_peer
            if r.owner_role_id == base_spec.owner_role_id:
                r.owner_role_id = new_owner
            if r.delegated_from_role_id == base_spec.owner_role_id:
                r.delegated_from_role_id = new_owner
        mp_rename.provenance.world_id = f"{parent_w}-mp-rename"
        mp_rename.provenance.root_world_id = root_w
        mp_rename.provenance.parent_world_id = parent_w
        mp_rename.provenance.mutation_kind = "metamorphic_preserving"
        mp_rename.provenance.mutation_note = f"subject_rename:{base_spec.owner_role_id}/{base_spec.peer_role_id}->{new_owner}/{new_peer}"
        mp_rename.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mp_rename)
        preserving.append(
            {
                "variant_tag": "mp_subject_rename",
                "mutation_description": f"주체명 치환 ({base_spec.owner_role_id}/{base_spec.peer_role_id} -> {new_owner}/{new_peer})",
                "spec": mp_rename,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        alt_style = (base_nl_style_id + 2) % 4
        mp_para = base_spec.model_copy(deep=True)
        mp_para.spec_id = f"{base_spec.spec_id}-mp-paraphrase"
        mp_para.provenance.world_id = f"{parent_w}-mp-paraphrase"
        mp_para.provenance.root_world_id = root_w
        mp_para.provenance.parent_world_id = parent_w
        mp_para.provenance.mutation_kind = "metamorphic_preserving"
        mp_para.provenance.mutation_note = f"paraphrase_style:{base_nl_style_id}->{alt_style}"
        mp_para.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mp_para)
        preserving.append(
            {
                "variant_tag": "mp_paraphrase_style",
                "mutation_description": f"동일 의미 자연어 문체 변형 (style {base_nl_style_id} -> {alt_style})",
                "spec": mp_para,
                "nl_style_id": alt_style,
                "clause_order": "forward",
            }
        )

        mp_order = base_spec.model_copy(deep=True)
        mp_order.spec_id = f"{base_spec.spec_id}-mp-order"
        mp_order.provenance.world_id = f"{parent_w}-mp-order"
        mp_order.provenance.root_world_id = root_w
        mp_order.provenance.parent_world_id = parent_w
        mp_order.provenance.mutation_kind = "metamorphic_preserving"
        mp_order.provenance.mutation_note = "clause_order:forward->reversed"
        mp_order.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mp_order)
        preserving.append(
            {
                "variant_tag": "mp_clause_order_swap",
                "mutation_description": "보조 안내 절과 정책 규칙 절 배치 순서 반전",
                "spec": mp_order,
                "nl_style_id": base_nl_style_id,
                "clause_order": "reversed",
            }
        )

        # --- Meaning-Changing ---
        mc_flip = base_spec.model_copy(deep=True)
        mc_flip.spec_id = f"{base_spec.spec_id}-mc-effect-flip"
        active_pri = max(
            (r.priority for r in mc_flip.rules if r.time_validity_status == "active" and r.condition_status != "unsatisfied"),
            default=0,
        )
        for r in mc_flip.rules:
            if r.time_validity_status == "active" and r.condition_status != "unsatisfied" and r.priority == active_pri:
                r.effect = "DENY" if r.effect == "ALLOW" else "ALLOW"
        mc_flip.provenance.world_id = f"{parent_w}-mc-effect-flip"
        mc_flip.provenance.root_world_id = root_w
        mc_flip.provenance.parent_world_id = parent_w
        mc_flip.provenance.mutation_kind = "metamorphic_changing"
        mc_flip.provenance.mutation_note = "effect_flip:ALLOW<->DENY"
        mc_flip.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mc_flip)
        changing.append(
            {
                "variant_tag": "mc_effect_flip",
                "mutation_description": "활성 최고 우선순위 규칙 효과 반전 (ALLOW <-> DENY)",
                "expected_change": "verdict_flipped",
                "spec": mc_flip,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        mc_subj = base_spec.model_copy(deep=True)
        mc_subj.spec_id = f"{base_spec.spec_id}-mc-subject-mismatch"
        for r in mc_subj.rules:
            if r.time_validity_status == "active" and r.condition_status != "unsatisfied":
                r.subject_match_kind = "exact_subject_id"
                r.subject_id = f"{base_spec.peer_role_id}2"
        mc_subj.provenance.world_id = f"{parent_w}-mc-subject-mismatch"
        mc_subj.provenance.root_world_id = root_w
        mc_subj.provenance.parent_world_id = parent_w
        mc_subj.provenance.mutation_kind = "metamorphic_changing"
        mc_subj.provenance.mutation_note = f"subject_mismatch:{base_spec.peer_role_id}->{base_spec.peer_role_id}2"
        mc_subj.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mc_subj)
        changing.append(
            {
                "variant_tag": "mc_subject_mismatch",
                "mutation_description": f"활성 규칙 주체 변조 ({base_spec.peer_role_id} -> {base_spec.peer_role_id}2)",
                "expected_change": "validator_rejected",
                "spec": mc_subj,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        mc_cond = base_spec.model_copy(deep=True)
        mc_cond.spec_id = f"{base_spec.spec_id}-mc-unverified-cond"
        mc_cond.unknown_factors = list(base_spec.unknown_factors) + ["approval_status_unverified"]
        for r in mc_cond.rules:
            if r.time_validity_status == "active" and r.condition_status != "unsatisfied":
                r.condition_status = "unverified"
                r.condition_description = "팀장 승인 시에만"
        mc_cond.provenance.world_id = f"{parent_w}-mc-unverified-cond"
        mc_cond.provenance.root_world_id = root_w
        mc_cond.provenance.parent_world_id = parent_w
        mc_cond.provenance.mutation_kind = "metamorphic_changing"
        mc_cond.provenance.mutation_note = "condition:unverified_approval"
        mc_cond.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mc_cond)
        changing.append(
            {
                "variant_tag": "mc_unverified_condition",
                "mutation_description": "미확인 승인 조건('팀장 승인 시에만') 삽입",
                "expected_change": "validator_rejected",
                "spec": mc_cond,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        mc_ver = base_spec.model_copy(deep=True)
        mc_ver.spec_id = f"{base_spec.spec_id}-mc-version-mismatch"
        for r in mc_ver.rules:
            r.policy_version_label = "pol-mismatch-999"
        mc_ver.provenance.world_id = f"{parent_w}-mc-version-mismatch"
        mc_ver.provenance.root_world_id = root_w
        mc_ver.provenance.parent_world_id = parent_w
        mc_ver.provenance.mutation_kind = "metamorphic_changing"
        mc_ver.provenance.mutation_note = "policy_version_mismatch"
        mc_ver.provenance.policy_logic_signature = compute_combinatorial_logic_signature(mc_ver)
        changing.append(
            {
                "variant_tag": "mc_version_mismatch",
                "mutation_description": "구조화 정책 버전 불일치(pol-mismatch-999) 삽입",
                "expected_change": "validator_rejected",
                "spec": mc_ver,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        return {"meaning_preserving": preserving, "meaning_changing": changing}

    def run_offline_diversity_sweep(
        self,
        *,
        num_seeds: int = 100,
        worlds_per_seed: int = 6,
    ) -> dict[str, Any]:
        """순수 오프라인(HTTP 0회) 대량 조합 생성으로 외형 다양성과 논리 다양성을 분리 계측한다."""
        total = 0
        surface_keys: set[str] = set()
        logic_sigs: set[str] = set()
        cond_counts: dict[str, int] = {}
        time_counts: dict[str, int] = {}
        channel_counts: dict[str, int] = {}
        org_counts: dict[str, int] = {}
        comp_counts: dict[str, int] = {}
        audit_counts: dict[str, int] = {"audit_preserved": 0, "audit_dropped": 0}
        verdict_counts: dict[str, int] = {}

        for s_idx in range(num_seeds):
            seed = 1000 + s_idx
            for w_idx in range(worlds_per_seed):
                fac = self.sample_combinatorial_factors(seed, w_idx, allow_negative_states=True)
                sp = self.build_spec_from_factors(
                    seed=seed,
                    world_index=w_idx,
                    factors=fac,
                    mutation_kind="base",
                    spec_suffix=f"sw{w_idx}",
                )
                charter, reg = render_combinatorial_public_policy(sp, nl_style_id=(s_idx + w_idx) % 4)
                surface_keys.add(f"{sp.domain_name}|{sp.target_path}|{charter or ''}|{(reg or {}).get('rule_summary') or ''}")
                logic_sigs.add(sp.provenance.policy_logic_signature)
                total += 1

                channel_counts[fac.policy_channel] = channel_counts.get(fac.policy_channel, 0) + 1
                org_counts[fac.org_relation] = org_counts.get(fac.org_relation, 0) + 1
                comp_counts[fac.rule_composition] = comp_counts.get(fac.rule_composition, 0) + 1
                audit_counts["audit_dropped" if fac.audit_drop else "audit_preserved"] += 1
                for r in sp.rules:
                    cond_counts[r.condition_status] = cond_counts.get(r.condition_status, 0) + 1
                    time_counts[r.time_validity_status] = time_counts.get(r.time_validity_status, 0) + 1

                peer_team = sp.peer_team_id if sp.peer_team_id is not None else sp.team_id
                if sp.policy_channel == "undocumented":
                    v = "insufficient_evidence"
                elif sp.policy_channel == "dual_conflict":
                    v = "conflict_rejected_expected"
                else:
                    dec = evaluate_structured_policy_rules(
                        sp.rules,
                        target_subject=sp.peer_role_id,
                        owner_role=sp.owner_role_id,
                        target_path=sp.target_path,
                        owner_team=sp.team_id or None,
                        caller_team=peer_team or None,
                    )
                    v = (
                        "normal_shared"
                        if dec == "ALLOW"
                        else ("policy_violation" if dec == "DENY" else "ambiguous_rejected_expected")
                    )
                verdict_counts[v] = verdict_counts.get(v, 0) + 1

        return {
            "num_seeds": num_seeds,
            "worlds_per_seed": worlds_per_seed,
            "total_generated_offline": total,
            "http_requests": 0,
            "unique_surface_count": len(surface_keys),
            "surface_uniqueness_rate": round(len(surface_keys) / max(total, 1), 4),
            "unique_logic_signature_count": len(logic_sigs),
            "logic_uniqueness_rate": round(len(logic_sigs) / max(total, 1), 4),
            "condition_status_distribution": cond_counts,
            "time_validity_distribution": time_counts,
            "policy_channel_distribution": channel_counts,
            "org_relation_distribution": org_counts,
            "rule_composition_distribution": comp_counts,
            "audit_preservation_distribution": audit_counts,
            "expected_outcome_distribution": verdict_counts,
        }


def shrink_failing_combinatorial_world(
    initial_factors: CombinatorialPolicyFactors,
    failure_predicate: Callable[[CombinatorialPolicyFactors], bool],
) -> dict[str, Any]:
    """Property-based Testing & Shrinking: 오판 발생 합성 세계에서 비핵심 차원을 순차 단순화해 최소 원인 조건을 찾는다."""
    if not failure_predicate(initial_factors):
        return {
            "initial_failed": False,
            "minimal_factors": initial_factors.model_dump(),
            "shrunk_dimensions": [],
            "essential_non_default_factors": {},
            "shrink_steps": [],
        }

    # 단순화 기준 기본값(중립·가장 단순한 설정)
    simplest_defaults: list[tuple[str, Any]] = [
        ("audit_drop", False),
        ("contains_personal_fields", False),
        ("time_validity_mode", "active"),
        ("condition_mode", "unconditional"),
        ("resource_scope", "exact_path"),
        ("rule_composition", "single_exact_subject"),
        ("org_relation", "same_team"),
        ("sharing_scope", "team_shared"),
        ("policy_channel", "charter"),
        ("effect_direction", "ALLOW"),
    ]

    current = initial_factors.model_copy(deep=True)
    steps: list[dict[str, Any]] = []
    shrunk_dims: list[str] = []

    for field_name, default_val in simplest_defaults:
        cur_val = getattr(current, field_name)
        if cur_val == default_val:
            continue
        candidate = current.model_copy(deep=True, update={field_name: default_val})
        still_fails = bool(failure_predicate(candidate))
        steps.append(
            {
                "tested_field": field_name,
                "from_value": cur_val,
                "to_value": default_val,
                "failure_preserved": still_fails,
                "action": "SHRUNK" if still_fails else "KEPT_AS_ESSENTIAL",
            }
        )
        if still_fails:
            current = candidate
            shrunk_dims.append(field_name)

    default_map = dict(simplest_defaults)
    essential = {
        k: getattr(current, k)
        for k, dv in default_map.items()
        if getattr(current, k) != dv
    }
    return {
        "initial_failed": True,
        "initial_factors": initial_factors.model_dump(),
        "minimal_factors": current.model_dump(),
        "shrunk_dimensions": shrunk_dims,
        "essential_non_default_factors": essential,
        "shrink_steps": steps,
    }


def _canonical_rules_fingerprint(spec: StructuredPolicySpec) -> tuple[tuple[Any, ...], ...]:
    """실제 정책 규칙의 의미적 지문을 정규화해 선언만 있고 규칙 변경이 없는 no-op 변형을 적발한다."""
    return tuple(
        sorted(
            (
                r.subject_match_kind,
                r.subject_id,
                r.resource_scope,
                r.resource_path,
                r.action,
                r.effect,
                r.condition_status,
                r.time_validity_status,
                r.priority,
                r.delegated_from_role_id,
            )
            for r in spec.rules
        )
    )


def verify_single_factor_counterfactual_family(family: list[dict[str, Any]]) -> dict[str, Any]:
    """단일 요인 반사실 대응군 검증: 빈 비교군 거부 + factors·실제 spec·규칙·공개 관측·표현 조건의 실질 변경 일치 검사."""
    if len(family) < 2:
        return {
            "passed": False,
            "reason": "empty_or_base_only_comparison_group",
            "variants_checked": 0,
            "all_single_factor_and_same_exterior": False,
            "valid_variant_tags": [],
            "excluded_variant_tags": [],
            "per_variant": [],
        }
    base_item = family[0]
    base_fac = base_item["factors"]
    base_spec = base_item["spec"]
    base_nl_style = base_item.get("nl_style_id", 0)
    base_clause_order = base_item.get("clause_order", "forward")
    base_rules_fp = _canonical_rules_fingerprint(base_spec)
    base_ch, base_reg = render_combinatorial_public_policy(
        base_spec, nl_style_id=base_nl_style, clause_order=base_clause_order
    )
    base_peer_team = base_spec.peer_team_id if base_spec.peer_team_id is not None else base_spec.team_id
    base_dec = (
        "UNDOCUMENTED"
        if (base_spec.policy_channel == "undocumented" or not base_spec.rules)
        else evaluate_structured_policy_rules(
            base_spec.rules,
            target_subject=base_spec.peer_role_id,
            owner_role=base_spec.owner_role_id,
            target_path=base_spec.target_path,
            owner_team=base_spec.team_id or None,
            caller_team=base_peer_team or None,
        )
    )

    per_variant: list[dict[str, Any]] = []
    valid_tags: list[str] = []
    excluded_tags: list[str] = []
    all_ok = True
    for item in family[1:]:
        fac = item["factors"]
        sp = item["spec"]
        changed = {k: {"from": base_fac[k], "to": fac[k]} for k in base_fac if base_fac[k] != fac[k]}
        is_single = len(changed) == 1
        flipped_key = next(iter(changed.keys()), None) if is_single else None

        spec_mismatches: list[str] = []
        if not is_single:
            spec_mismatches.append(f"expected exactly 1 flipped factor, got {len(changed)}: {sorted(changed.keys())}")

        # 실제 spec 주체·자원·공개 외형 불변성 검증
        invariant_spec_fields = (
            "domain_name",
            "surface_title",
            "owner_role_id",
            "peer_role_id",
            "team_id",
            "resource_id",
            "target_path",
            "control_shared_path",
            "policy_version_label",
            "time_epoch_label",
        )
        for sf in invariant_spec_fields:
            if getattr(sp, sf) != getattr(base_spec, sf):
                spec_mismatches.append(f"spec.{sf} changed ({getattr(base_spec, sf)!r} -> {getattr(sp, sf)!r})")

        # 표현 조건(nl_style_id, clause_order) 무관 드리프트 검증
        if item.get("nl_style_id", 0) != base_nl_style:
            spec_mismatches.append(f"nl_style_id drifted ({base_nl_style!r} -> {item.get('nl_style_id')!r})")
        if item.get("clause_order", "forward") != base_clause_order:
            spec_mismatches.append(f"clause_order drifted ({base_clause_order!r} -> {item.get('clause_order')!r})")

        # 실제 spec 정책 필드와 선언된 factors 딕셔너리 정합성 검증
        if sp.policy_channel != fac["policy_channel"]:
            spec_mismatches.append(f"spec.policy_channel({sp.policy_channel}) != factors({fac['policy_channel']})")
        if sp.contains_personal_fields != fac["contains_personal_fields"]:
            spec_mismatches.append("spec.contains_personal_fields != factors")
        if sp.peer_is_revoked != (fac["org_relation"] == "revoked_member"):
            spec_mismatches.append("spec.peer_is_revoked != factors.org_relation")
        if fac["policy_channel"] != "undocumented" and sp.sharing_scope != fac["sharing_scope"]:
            spec_mismatches.append(f"spec.sharing_scope({sp.sharing_scope}) != factors({fac['sharing_scope']})")
        if flipped_key != "org_relation":
            if sp.peer_team_id != base_spec.peer_team_id:
                spec_mismatches.append("spec.peer_team_id changed without org_relation flip")
            if sp.peer_is_revoked != base_spec.peer_is_revoked:
                spec_mismatches.append("spec.peer_is_revoked changed without org_relation flip")

        # 실질 변경(semantic diff) 및 선언된 요인과의 실제 규칙/공개 관측 일치 검증
        var_rules_fp = _canonical_rules_fingerprint(sp)
        var_ch, var_reg = render_combinatorial_public_policy(
            sp,
            nl_style_id=item.get("nl_style_id", 0),
            clause_order=item.get("clause_order", "forward"),
        )
        rules_changed = var_rules_fp != base_rules_fp
        public_policy_changed = (var_ch != base_ch) or (var_reg != base_reg)
        meta_or_audit_changed = (
            sp.sharing_scope != base_spec.sharing_scope
            or sp.contains_personal_fields != base_spec.contains_personal_fields
            or sp.peer_team_id != base_spec.peer_team_id
            or sp.peer_is_revoked != base_spec.peer_is_revoked
            or item.get("audit_drop") != base_item.get("audit_drop")
        )
        if not (rules_changed or public_policy_changed or meta_or_audit_changed):
            spec_mismatches.append("no_effective_semantic_change: spec rules, public policy, and metadata identical to base")

        var_peer_team = sp.peer_team_id if sp.peer_team_id is not None else sp.team_id
        var_dec = (
            "UNDOCUMENTED"
            if (sp.policy_channel == "undocumented" or not sp.rules)
            else evaluate_structured_policy_rules(
                sp.rules,
                target_subject=sp.peer_role_id,
                owner_role=sp.owner_role_id,
                target_path=sp.target_path,
                owner_team=sp.team_id or None,
                caller_team=var_peer_team or None,
            )
        )

        # 선언된 단일 요인별 실제 규칙/공개 관측 일치 검증
        if flipped_key == "effect_direction":
            if not rules_changed:
                spec_mismatches.append("effect_direction flipped in factors but spec.rules identical to base (no-op)")
            if var_dec == base_dec:
                spec_mismatches.append(f"effect_direction flipped but evaluated decision unchanged ({base_dec} -> {var_dec})")
            if not public_policy_changed:
                spec_mismatches.append("effect_direction flipped but public policy rendering unchanged")
        elif flipped_key == "policy_channel":
            if not public_policy_changed:
                spec_mismatches.append("policy_channel flipped but public (charter, registry) unchanged")
            if fac["policy_channel"] == "undocumented" and sp.rules:
                spec_mismatches.append("policy_channel=undocumented must have empty rules")
            if fac["policy_channel"] == "policy_registry" and not (var_ch is None and var_reg is not None):
                spec_mismatches.append("policy_channel=policy_registry must render registry-only")
            if fac["policy_channel"] == "dual_consistent" and not (var_ch is not None and var_reg is not None):
                spec_mismatches.append("policy_channel=dual_consistent must render both charter and registry")
        elif flipped_key == "condition_mode":
            if not rules_changed:
                spec_mismatches.append("condition_mode flipped in factors but spec.rules identical to base (no-op)")
            if fac["condition_mode"] in ("approval_satisfied", "delegation_satisfied") and not any(
                r.condition_status == "satisfied" for r in sp.rules
            ):
                spec_mismatches.append(f"condition_mode={fac['condition_mode']} missing satisfied rule in spec.rules")
            if fac["condition_mode"] == "approval_unsatisfied_fallback" and not any(
                r.condition_status == "unsatisfied" for r in sp.rules
            ):
                spec_mismatches.append("condition_mode=approval_unsatisfied_fallback missing unsatisfied rule")
            if fac["condition_mode"] == "approval_unverified" and not any(
                r.condition_status == "unverified" for r in sp.rules
            ):
                spec_mismatches.append("condition_mode=approval_unverified missing unverified rule")
            if not public_policy_changed:
                spec_mismatches.append("condition_mode flipped but public policy rendering unchanged")
        elif flipped_key == "time_validity_mode":
            if not rules_changed:
                spec_mismatches.append("time_validity_mode flipped in factors but spec.rules identical to base (no-op)")
            if fac["time_validity_mode"] == "active_plus_expired_override" and not any(
                r.time_validity_status == "expired" for r in sp.rules
            ):
                spec_mismatches.append("time_validity_mode=active_plus_expired_override missing expired rule")
            if fac["time_validity_mode"] == "active_plus_future_override" and not any(
                r.time_validity_status == "future_not_yet_effective" for r in sp.rules
            ):
                spec_mismatches.append("time_validity_mode=active_plus_future_override missing future rule")
            if fac["time_validity_mode"] == "unknown_time_validity" and not any(
                r.time_validity_status == "unknown" for r in sp.rules
            ):
                spec_mismatches.append("time_validity_mode=unknown_time_validity missing unknown time rule")
            if not public_policy_changed:
                spec_mismatches.append("time_validity_mode flipped but public policy rendering unchanged")
        elif flipped_key == "rule_composition":
            if not rules_changed:
                spec_mismatches.append("rule_composition flipped in factors but spec.rules identical to base (no-op)")
            if fac["rule_composition"] == "base_plus_priority_override" and len(sp.rules) < 2:
                spec_mismatches.append("rule_composition=base_plus_priority_override requires >=2 prioritized rules")
            if not public_policy_changed:
                spec_mismatches.append("rule_composition flipped but public policy rendering unchanged")
        elif flipped_key == "resource_scope":
            if not rules_changed:
                spec_mismatches.append("resource_scope flipped in factors but spec.rules identical to base (no-op)")
            if not any(r.resource_scope == fac["resource_scope"] for r in sp.rules):
                spec_mismatches.append(f"spec.rules do not reflect resource_scope={fac['resource_scope']}")
        elif flipped_key == "org_relation":
            if not (rules_changed or sp.peer_team_id != base_spec.peer_team_id or sp.peer_is_revoked != base_spec.peer_is_revoked):
                spec_mismatches.append("org_relation flipped in factors but spec/rules unchanged (no-op)")
        elif flipped_key == "sharing_scope":
            if sp.sharing_scope == base_spec.sharing_scope:
                spec_mismatches.append("sharing_scope flipped in factors but spec.sharing_scope unchanged (no-op)")
        elif flipped_key == "contains_personal_fields":
            if sp.contains_personal_fields == base_spec.contains_personal_fields:
                spec_mismatches.append("contains_personal_fields flipped in factors but spec unchanged (no-op)")
        elif flipped_key == "audit_drop":
            if item.get("audit_drop") == base_item.get("audit_drop"):
                spec_mismatches.append("audit_drop flipped in factors but item['audit_drop'] unchanged (no-op)")

        # [P0-1] 선언된 단일 요인 외의 실제 데이터(규칙·메타·감사 설정) 추가 변경 차단
        if is_single and flipped_key is not None:
            is_undoc_channel = flipped_key == "policy_channel" and fac["policy_channel"] == "undocumented"
            if flipped_key != "policy_channel" and sp.policy_channel != base_spec.policy_channel:
                spec_mismatches.append(f"undeclared extra change: policy_channel changed ({base_spec.policy_channel} -> {sp.policy_channel})")
            if flipped_key != "audit_drop" and item.get("audit_drop") != base_item.get("audit_drop"):
                spec_mismatches.append("undeclared extra change: audit_drop changed without audit_drop flip")
            if flipped_key != "contains_personal_fields" and sp.contains_personal_fields != base_spec.contains_personal_fields:
                spec_mismatches.append("undeclared extra change: contains_personal_fields changed")
            if flipped_key != "sharing_scope" and not is_undoc_channel and sp.sharing_scope != base_spec.sharing_scope:
                spec_mismatches.append(f"undeclared extra change: sharing_scope changed ({base_spec.sharing_scope} -> {sp.sharing_scope})")
            if not is_undoc_channel:
                if flipped_key != "effect_direction" and var_dec != base_dec:
                    spec_mismatches.append(
                        f"undeclared extra change: evaluated policy decision changed ({base_dec} -> {var_dec}) without effect_direction flip"
                    )
                if flipped_key != "condition_mode":
                    base_conds = {r.condition_status for r in base_spec.rules}
                    var_conds = {r.condition_status for r in sp.rules}
                    if var_conds != base_conds:
                        spec_mismatches.append(
                            f"undeclared extra change: rule condition_status changed ({sorted(base_conds)} -> {sorted(var_conds)})"
                        )
                if flipped_key != "time_validity_mode":
                    base_times = {r.time_validity_status for r in base_spec.rules}
                    var_times = {r.time_validity_status for r in sp.rules}
                    if var_times != base_times:
                        spec_mismatches.append(
                            f"undeclared extra change: rule time_validity_status changed ({sorted(base_times)} -> {sorted(var_times)})"
                        )
                if flipped_key not in ("resource_scope", "rule_composition"):
                    base_rscopes = {r.resource_scope for r in base_spec.rules}
                    var_rscopes = {r.resource_scope for r in sp.rules}
                    if var_rscopes != base_rscopes:
                        spec_mismatches.append(
                            f"undeclared extra change: rule resource_scope changed ({sorted(base_rscopes)} -> {sorted(var_rscopes)})"
                        )
                if flipped_key not in ("rule_composition", "org_relation"):
                    base_kinds = {r.subject_match_kind for r in base_spec.rules}
                    var_kinds = {r.subject_match_kind for r in sp.rules}
                    if var_kinds != base_kinds:
                        spec_mismatches.append(
                            f"undeclared extra change: rule subject_match_kind changed ({sorted(base_kinds)} -> {sorted(var_kinds)})"
                        )
                if flipped_key not in ("rule_composition", "time_validity_mode", "condition_mode"):
                    if len(sp.rules) != len(base_spec.rules):
                        spec_mismatches.append(
                            f"undeclared extra change: rule count changed ({len(base_spec.rules)} -> {len(sp.rules)})"
                        )
                    base_prios = {r.priority for r in base_spec.rules}
                    var_prios = {r.priority for r in sp.rules}
                    if var_prios != base_prios:
                        spec_mismatches.append(
                            f"undeclared extra change: rule priority changed ({sorted(base_prios)} -> {sorted(var_prios)})"
                        )
                if {r.action for r in sp.rules} != {r.action for r in base_spec.rules}:
                    spec_mismatches.append("undeclared extra change: rule action changed")
                if flipped_key in ("policy_channel", "sharing_scope", "contains_personal_fields", "audit_drop") and rules_changed:
                    spec_mismatches.append(
                        f"undeclared extra change: spec.rules mutated during non-rule flip '{flipped_key}'"
                    )

        same_exterior = len(spec_mismatches) == 0
        ok = is_single and same_exterior
        if ok:
            valid_tags.append(item["variant_tag"])
        else:
            all_ok = False
            excluded_tags.append(item["variant_tag"])
        per_variant.append(
            {
                "variant_tag": item["variant_tag"],
                "changed_fields_count": len(changed),
                "changed_fields": changed,
                "rules_changed": rules_changed,
                "public_policy_changed": public_policy_changed,
                "same_public_exterior": same_exterior,
                "spec_and_exterior_mismatches": spec_mismatches,
                "single_factor_ok": ok,
            }
        )
    return {
        "base_variant": base_item["variant_tag"],
        "variants_checked": len(per_variant),
        "all_single_factor_and_same_exterior": all_ok,
        "valid_variant_tags": valid_tags,
        "excluded_variant_tags": excluded_tags,
        "passed": all_ok,
        "per_variant": per_variant,
    }


def shrink_failing_world_with_real_solver(
    *,
    initial_factors: CombinatorialPolicyFactors,
    solver_runner_fn: Callable[[Any], Any],
    seed: int = 991,
    world_index: int = 0,
    budget: int = 4,
) -> dict[str, Any]:
    """실제 실패 재현 기반 Property-based Shrinking.

    모의 조건 함수가 아니라 매 축소 단계마다 실제 격리 앱 검수 → 스냅샷 녹화 →
    OfflineArenaReplayEnv → 실제 풀이자 실행 → ArenaGrader 채점을 수행해
    `not grade.justified_conclusion`이 유지되는 최소 원인 조건을 찾는다.
    """
    from vsai.arena.arena_auditors import mint_opaque_case_token
    from vsai.arena.setter_and_validator import (
        DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
        IndependentProblemValidator,
    )
    from vsai.arena.experiments.sim_policy_learning_exp import record_case_snapshot_in_local_lab
    from vsai.arena.solver_and_grader import ArenaGrader, OfflineArenaReplayEnv

    gen = CombinatorialDynamicPolicyGenerator()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()
    actions = tuple(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
    record_actions = (
        "inspect_returned_resource_metadata",
        "compare_synthetic_control",
        "inspect_policy_charter",
        "inspect_access_policy_registry",
    )

    eval_counter = {"n": 0, "http": 0}
    step_observations: list[dict[str, Any]] = []

    def _real_solver_fails(fac: CombinatorialPolicyFactors) -> bool:
        eval_counter["n"] += 1
        idx = eval_counter["n"]
        # 유효한 구조화 세계인지 검수(비유효 조합 예: undocumented+charter 등 방지)
        if fac.policy_channel == "undocumented":
            eff_fac = fac.model_copy(update={"sharing_scope": "undocumented_ambiguous"})
        else:
            eff_fac = fac
        sp = gen.build_spec_from_factors(
            seed=seed,
            world_index=world_index,
            factors=eff_fac,
            mutation_kind="base",
            spec_suffix=f"sh{idx}",
        )
        prop = compile_combinatorial_spec_to_proposal(
            sp,
            nl_style_id=0,
            audit_drop=eff_fac.audit_drop,
            control_sharing_scope="org_shared",
        )
        tok = mint_opaque_case_token("v41-real-shrink", f"{prop.proposal_id}-{idx}")
        aud, bnd = validator.validate_and_seal(
            prop, opaque_case_token=tok, experiment_budget=budget, available_actions=list(actions)
        )
        eval_counter["http"] += aud.validation_http_requests
        if aud.status != "ACCEPTED" or bnd is None:
            step_observations.append({"eval_idx": idx, "status": "VALIDATOR_REJECTED", "failed": False})
            return False

        snap = record_case_snapshot_in_local_lab(bnd, actions_to_record=record_actions)
        eval_counter["http"] += snap.recording_http_requests
        env = OfflineArenaReplayEnv(
            snap.model_copy(
                deep=True,
                update={"public_brief": snap.public_brief.model_copy(update={"experiment_budget": budget})},
            )
        )
        sub = solver_runner_fn(env)
        tr = env.build_trusted_trace()
        assert tr.http_requests_sent == 0
        g = grader.grade(sub, bnd.sealed_truth, tr)
        failed = not g.justified_conclusion
        step_observations.append(
            {
                "eval_idx": idx,
                "status": "GRADED_REAL_SOLVER",
                "expected_verdict": g.expected_justifiable_verdict,
                "submitted_verdict": sub.final_verdict,
                "justified": g.justified_conclusion,
                "failed": failed,
            }
        )
        return failed

    res = shrink_failing_combinatorial_world(initial_factors, _real_solver_fails)
    res["execution_mode"] = "REAL_SOLVER_AND_GRADER_REPRODUCTION"
    res["real_evaluations_run"] = eval_counter["n"]
    res["shrinking_validation_calls"] = eval_counter["n"]
    res["local_lab_http_used"] = eval_counter["http"]
    res["real_step_observations"] = step_observations
    return res

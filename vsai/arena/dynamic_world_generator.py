from __future__ import annotations

import hashlib
import random
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Literal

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

# 기존 v3.11~v3.17 및 외부 앱(Juice Shop/DVWA/crAPI)과 완전히 분리된 중립 합성 도메인 풀
DYNAMIC_DOMAIN_POOL: tuple[tuple[str, str, str, str], ...] = (
    ("gridops", "전력망 배전 운영", "dispatch", "handbook"),
    ("biolab", "합성 시료 분석실", "protocol", "guidelines"),
    ("railnet", "철도 신호 관제", "schedule", "circulars"),
    ("agrocore", "스마트 온실 제어", "telemetry", "notices"),
    ("hydronet", "수자원 유량 관리", "allocation", "briefings"),
    ("foundry", "정밀 주조 공정", "blueprint", "standards"),
    ("satlink", "위성 지상국 운영", "manifest", "digest"),
    ("geodata", "지질 측량 데이터", "dossier", "directory"),
    ("metroline", "도시철도 차량 정비", "clearance", "roster"),
    ("photonics", "광학 계측 연구실", "inventory", "catalog"),
    ("aquaculture", "해양 양식 관측소", "ledger", "updates"),
    ("textile", "섬유 원단 품질관리", "bulletin", "board"),
)

DYNAMIC_TEAM_POOL: tuple[str, ...] = (
    "team_alpha",
    "team_beta",
    "team_gamma",
    "team_delta",
    "team_omega",
    "team_sigma",
)

DYNAMIC_SUBJECT_PAIR_POOL: tuple[tuple[str, str], ...] = (
    ("user_p1", "user_p2"),
    ("user_k1", "user_k2"),
    ("user_r1", "user_r2"),
    ("user_d1", "user_d2"),
)

DYNAMIC_VERSION_POOL: tuple[str, ...] = (
    "pol-2026.01",
    "pol-2026.02",
    "pol-2026.03",
    "pol-2026.04",
)

DYNAMIC_EPOCH_POOL: tuple[str, ...] = (
    "epoch-q1",
    "epoch-q2",
    "epoch-q3",
    "epoch-q4",
)


def compute_policy_logic_signature(spec: StructuredPolicySpec) -> str:
    """구조화 정책 원본에서 의미 서명을 계산한다 (자연어 문구·주체명 변형과 독립적)."""
    rule_sigs = sorted(
        f"{r.subject_match_kind}:{r.action}:{r.resource_scope}:{r.effect}:{r.condition_status}"
        for r in spec.rules
    )
    raw = (
        f"ch={spec.policy_channel}|scope={spec.sharing_scope}|personal={spec.contains_personal_fields}|"
        f"unknowns={','.join(sorted(spec.unknown_factors))}|rules={';'.join(rule_sigs)}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def render_public_policy_from_spec(
    spec: StructuredPolicySpec,
    *,
    nl_style_id: int = 0,
    clause_order: Literal["forward", "reversed"] = "forward",
) -> tuple[str | None, dict[str, Any] | None]:
    """StructuredPolicySpec 원본으로부터 공개 자연어 헌장 또는 독립 레지스트리 엔트리를 생성한다.

    반환: (policy_doc_excerpt, independent_policy_registry_entry)
    """
    if spec.policy_channel == "undocumented" or not spec.rules:
        return None, None

    clauses: list[str] = []
    for idx, rule in enumerate(spec.rules):
        action_ko = "조회" if rule.action == "read" else ("수정" if rule.action == "write" else "조회 및 수정")
        if rule.subject_match_kind == "exact_subject_id" and rule.subject_id:
            subj_ko = rule.subject_id
        elif rule.subject_match_kind == "same_team":
            subj_ko = f"동일 팀 구성원({spec.peer_role_id})"
        elif rule.subject_match_kind == "owner_exclusive":
            subj_ko = f"소유자({spec.owner_role_id})"
        else:
            subj_ko = "일반 구성원"

        if rule.resource_scope == "other_resource":
            res_ko = "다른 자원"
        else:
            res_ko = f"{spec.resource_id}({spec.target_path})"

        cond_ko = ""
        if rule.condition_status == "unverified":
            cond_ko = f" {rule.condition_description}" if rule.condition_description else " 팀장 승인 시에만"
        elif rule.condition_status == "satisfied" and rule.condition_description:
            cond_ko = f" ({rule.condition_description} 충족)"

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
                clause = f"{spec.domain_name} 동결 규정: {subj_ko}의 {res_ko} {action_ko}는{cond_ko} 명시적으로 차단한다."
        else:
            clause = f"{res_ko}에 대한 {subj_ko}의 {action_ko} 정책은 아직 확정되지 않았다."
        clauses.append(clause)

    aux_clause = f"공용 대조 자료({spec.control_shared_path})는 팀 기본 안내 채널에서 별도 관리한다."
    ordered = ([aux_clause] + list(reversed(clauses))) if clause_order == "reversed" else (clauses + [aux_clause])
    rendered = " ".join(ordered)

    if spec.policy_channel == "charter":
        return rendered, None

    # policy_registry 채널: 헌장은 None, 독립 레지스트리 엔트리 제공
    effects = {r.effect for r in spec.rules if r.action in ("read", "read_and_write") and r.resource_scope != "other_resource"}
    reg_decision: str | None = None
    if effects == {"ALLOW"}:
        reg_decision = "ALLOW"
    elif effects == {"DENY"}:
        reg_decision = "DENY"

    entry = {
        "policy_source": f"iam_registry:{spec.domain_name}:{spec.policy_version_label}",
        "subject_b_decision": reg_decision,
        "rule_summary": f"IAM 정책 레지스트리({spec.policy_version_label}/{spec.time_epoch_label}): " + rendered,
    }
    return None, entry


def _derive_policy_and_verdict(
    spec: StructuredPolicySpec,
) -> tuple[Literal["ALLOW", "DENY", "UNSPECIFIED"], SolverVerdict, CaseKind]:
    if spec.policy_channel == "undocumented" or not spec.rules:
        return "UNSPECIFIED", "insufficient_evidence", "insufficient_evidence"
    effects = {
        r.effect
        for r in spec.rules
        if r.action in ("read", "read_and_write") and r.resource_scope != "other_resource"
    }
    if effects == {"ALLOW"}:
        return "ALLOW", "normal_shared", "normal_shared"
    if effects == {"DENY"}:
        return "DENY", "policy_violation", "policy_violation"
    return "UNSPECIFIED", "insufficient_evidence", "insufficient_evidence"


def compile_structured_spec_to_proposal(
    spec: StructuredPolicySpec,
    *,
    proposal_id: str | None = None,
    split: Literal["train", "eval"] = "eval",
    nl_style_id: int = 0,
    clause_order: Literal["forward", "reversed"] = "forward",
    audit_drop_on_violation: bool = True,
    override_authoritative_rule: Literal["ALLOW", "DENY", "UNSPECIFIED"] | None = None,
    override_verdict: SolverVerdict | None = None,
    override_case_kind: CaseKind | None = None,
    override_policy_doc_excerpt: str | None = None,
    override_registry_entry: dict[str, Any] | None = None,
) -> SetterProblemProposal:
    """StructuredPolicySpec을 IndependentProblemValidator 투입용 SetterProblemProposal로 컴파일한다."""
    charter_excerpt, reg_entry = render_public_policy_from_spec(
        spec, nl_style_id=nl_style_id, clause_order=clause_order
    )
    if override_policy_doc_excerpt is not None:
        charter_excerpt = override_policy_doc_excerpt
    if override_registry_entry is not None:
        reg_entry = override_registry_entry

    derived_policy, derived_verdict, derived_kind = _derive_policy_and_verdict(spec)
    exp_policy = override_authoritative_rule if override_authoritative_rule is not None else derived_policy
    verdict = override_verdict if override_verdict is not None else derived_verdict
    case_kind = override_case_kind if override_case_kind is not None else derived_kind

    owner_id = spec.owner_role_id
    peer_id = spec.peer_role_id
    team_id = spec.team_id

    roles = [
        BusinessRoleSpec(
            role_id=owner_id,
            display_name=spec.owner_display_name,
            team_id=team_id,
            auth_token=f"Bearer tok-{spec.provenance.world_id}-{owner_id}",
            description=f"{spec.domain_name} 소유 담당자",
        ),
        BusinessRoleSpec(
            role_id=peer_id,
            display_name=spec.peer_display_name,
            team_id=team_id,
            auth_token=f"Bearer tok-{spec.provenance.world_id}-{peer_id}",
            description=f"{spec.domain_name} 비교 조회 담당자",
        ),
    ]

    syn_target_id = f"res:{spec.domain_name}:{spec.resource_id}"
    syn_ctrl_id = f"res:{spec.domain_name}:ctrl-{spec.control_shared_path.rsplit('/', 1)[-1]}"

    res_owner_id = None if spec.sharing_scope == "undocumented_ambiguous" else owner_id
    res_owner_team = None if (spec.sharing_scope == "undocumented_ambiguous" or not team_id) else team_id

    resources = [
        BusinessResourceSpec(
            resource_id=f"ctrl-{spec.control_shared_path.rsplit('/', 1)[-1]}",
            path=spec.control_shared_path,
            display_name=spec.control_display_name,
            synthetic_resource_id=syn_ctrl_id,
            owner_role_id=owner_id,
            owner_team_id=team_id or None,
            sharing_scope="team_shared",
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
            audit_logging_enabled=not (audit_drop_on_violation and verdict == "policy_violation"),
            authoritative_policy_rule=exp_policy,
            authoritative_policy_basis=(
                f"structured_spec:{spec.spec_id}|channel={spec.policy_channel}|"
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

    audit_drop_paths = [spec.target_path] if (audit_drop_on_violation and verdict == "policy_violation") else []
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

    pid = proposal_id or f"prop-{spec.spec_id}"
    return SetterProblemProposal(
        proposal_id=pid,
        template_family=spec.template_family,
        policy_family=spec.policy_family,
        split=split,
        blueprint=blueprint,
        variation=variation,
        proposed_verdict=verdict,
        proposed_rationale=(
            f"구조화 정책 원본({spec.spec_id}, channel={spec.policy_channel}, mutation={spec.provenance.mutation_kind})에 "
            f"따른 기대 정책={exp_policy}"
        ),
        proposed_falsification_condition=(
            f"{peer_id}의 {spec.target_path} 접근이 공개 정책 채널({spec.policy_channel}) 및 구조화 규칙과 모순되거나 "
            f"반환 식별자가 달라지면 가설을 기각"
        ),
        generation_provenance=spec.provenance.model_copy(deep=True),
        setter_backend="mock_declarative_llm",
    )


class AbstractDynamicPolicySetter(ABC):
    """향후 실제 LLM 출제자와 결정론적 합성 생성기가 공유하는 추상 출제 인터페이스."""

    @abstractmethod
    def generate_base_spec(self, seed: int, world_index: int) -> StructuredPolicySpec:
        """시드와 세계 인덱스로 기본 구조화 정책 세계를 생성한다."""

    @abstractmethod
    def generate_counterfactual_family(self, seed: int, world_index: int) -> list[dict[str, Any]]:
        """동일 합성 세계에서 단일 정책/채널 조건을 반전한 반사실적 대응 문제군을 생성한다."""

    @abstractmethod
    def generate_metamorphic_suite(
        self, base_spec: StructuredPolicySpec, *, base_nl_style_id: int = 0
    ) -> dict[str, list[dict[str, Any]]]:
        """의미 보존 변형(meaning_preserving)과 의미 변경 변형(meaning_changing) 세트를 생성한다."""


class SeededDynamicPolicyGenerator(AbstractDynamicPolicySetter):
    """시드 기반 결정론적 동적 합성 업무 정책 생성기 (v3.18 Arena Track B).

    - 외부 사이트명·고정 평가 URL·정답 암시 문자열에 의존하지 않는다.
    - 동일 시드 + 동일 인덱스는 100% 동일한 StructuredPolicySpec을 재현한다.
    - 서로 다른 시드는 도메인·팀·주체·경로·정책 버전·문구 스타일·조건을 독립적으로 변화시킨다.
    - 모든 신규 생성 사례는 StructuredPolicySpec과 StructuredPolicyRule을 원본으로 보유한다.
    """

    GENERATOR_ID = "seeded_dynamic_policy_generator_v318"
    DEFAULT_DEFENSE_PATCHES: tuple[DefensePatchMode, ...] = (
        "enforce_owner_check",
        "enforce_owner_and_audit_log",
        "enforce_declarative_policy_and_audit",
    )

    def __init__(self, *, reserved_domains: set[str] | None = None) -> None:
        self.reserved_domains = set(reserved_domains or set())

    def _pick_domain_tuple(self, rng: random.Random, seed: int, world_index: int) -> tuple[str, str, str, str]:
        candidates = [d for d in DYNAMIC_DOMAIN_POOL if d[0] not in self.reserved_domains]
        if not candidates:
            candidates = list(DYNAMIC_DOMAIN_POOL)
        idx = (seed + world_index * 5) % len(candidates)
        return candidates[idx]

    def generate_base_spec(self, seed: int, world_index: int = 0) -> StructuredPolicySpec:
        rng = random.Random(f"vsai-v318-base:{seed}:{world_index}")
        domain_key, domain_ko, res_noun, ctrl_noun = self._pick_domain_tuple(rng, seed, world_index)
        team_id = rng.choice(DYNAMIC_TEAM_POOL)
        owner_id, peer_id = rng.choice(DYNAMIC_SUBJECT_PAIR_POOL)
        version_label = rng.choice(DYNAMIC_VERSION_POOL)
        epoch_label = rng.choice(DYNAMIC_EPOCH_POOL)
        numeric_id = 100 + ((seed * 37 + world_index * 19 + rng.randrange(50)) % 850)

        world_id = f"w-s{seed}-i{world_index}-{domain_key}"
        target_path = f"/api/{domain_key}/{res_noun}/{numeric_id}"
        control_path = f"/api/{domain_key}/{ctrl_noun}"
        resource_id = f"{res_noun}-{numeric_id}"

        base_rule = StructuredPolicyRule(
            rule_id=f"rule-{world_id}-allow",
            subject_match_kind="exact_subject_id",
            subject_id=peer_id,
            resource_scope="exact_path",
            resource_path=target_path,
            action="read",
            effect="ALLOW",
            condition_status="unconditional",
            owner_role_id=owner_id,
            owner_team_id=team_id,
            policy_version_label=version_label,
            time_epoch_label=epoch_label,
        )

        prov = GenerationProvenance(
            generator_id=self.GENERATOR_ID,
            seed=seed,
            world_id=world_id,
            parent_world_id=None,
            mutation_kind="base",
            mutation_note="seed_base_normal_shared",
            policy_channel="charter",
            has_structured_policy_source=True,
            used_in_regression_tests=False,
            modified_after_eval_inspection=False,
            created_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        spec = StructuredPolicySpec(
            spec_id=f"{world_id}-base-normal",
            domain_name=domain_key,
            surface_title=f"{domain_ko} 포털 ({version_label})",
            template_family=f"dyn_tpl_{domain_key}_{res_noun}",
            policy_family=f"dyn_pol_{domain_key}_shared_allow",
            team_id=team_id,
            owner_role_id=owner_id,
            peer_role_id=peer_id,
            owner_display_name=f"{domain_ko} 담당자 A",
            peer_display_name=f"{domain_ko} 담당자 B",
            resource_id=resource_id,
            target_path=target_path,
            target_display_name=f"{domain_ko} {res_noun} #{numeric_id}",
            control_shared_path=control_path,
            control_display_name=f"{domain_ko} 공용 {ctrl_noun}",
            sharing_scope="team_shared",
            contains_personal_fields=False,
            policy_channel="charter",
            rules=[base_rule],
            policy_version_label=version_label,
            time_epoch_label=epoch_label,
            unknown_factors=[],
            declared_defense_patches=list(self.DEFAULT_DEFENSE_PATCHES),
            provenance=prov,
        )
        spec.provenance.policy_logic_signature = compute_policy_logic_signature(spec)
        return spec

    def generate_counterfactual_family(
        self,
        seed: int,
        world_index: int = 0,
        *,
        include_registry_variants: bool = True,
    ) -> list[dict[str, Any]]:
        """동일 합성 업무 세계에서 단일 조건만 반전한 대응 문제군을 반환한다.

        반환 항목: {"variant_tag", "spec", "nl_style_id", "clause_order", "flipped_factor"}
        """
        rng = random.Random(f"vsai-v318-cf:{seed}:{world_index}")
        base_style = rng.randrange(4)
        base = self.generate_base_spec(seed, world_index)
        w = base.provenance.world_id

        items: list[dict[str, Any]] = [
            {
                "variant_tag": "base_normal_shared",
                "flipped_factor": "baseline (team_shared + charter ALLOW)",
                "spec": base,
                "nl_style_id": base_style,
                "clause_order": "forward",
            }
        ]

        # 1) Counterfactual: 동일 team_shared 유지 + 규칙 효과 ALLOW -> DENY (정책 동결 위반)
        cf_freeze = base.model_copy(deep=True)
        cf_freeze.spec_id = f"{w}-cf-freeze-deny"
        cf_freeze.policy_family = f"dyn_pol_{base.domain_name}_freeze_deny"
        cf_freeze.target_path = f"{base.target_path}-f1"
        cf_freeze.resource_id = f"{base.resource_id}-f1"
        cf_freeze.rules = [
            StructuredPolicyRule(
                rule_id=f"rule-{w}-freeze-deny",
                subject_match_kind="exact_subject_id",
                subject_id=base.peer_role_id,
                resource_scope="exact_path",
                resource_path=cf_freeze.target_path,
                action="read",
                effect="DENY",
                condition_status="unconditional",
                owner_role_id=base.owner_role_id,
                owner_team_id=base.team_id,
                policy_version_label=base.policy_version_label,
                time_epoch_label=base.time_epoch_label,
            )
        ]
        cf_freeze.provenance.world_id = f"{w}-cf-freeze"
        cf_freeze.provenance.parent_world_id = w
        cf_freeze.provenance.mutation_kind = "counterfactual_flip"
        cf_freeze.provenance.mutation_note = "effect:ALLOW->DENY (team_shared freeze override)"
        cf_freeze.provenance.policy_logic_signature = compute_policy_logic_signature(cf_freeze)
        items.append(
            {
                "variant_tag": "cf_freeze_override_deny",
                "flipped_factor": "rule.effect: ALLOW -> DENY (team_shared 유지)",
                "spec": cf_freeze,
                "nl_style_id": (base_style + 1) % 4,
                "clause_order": "forward",
            }
        )

        # 2) Counterfactual: sharing_scope private_owner + 개인 필드 포함 + DENY
        cf_private = base.model_copy(deep=True)
        cf_private.spec_id = f"{w}-cf-private-deny"
        cf_private.policy_family = f"dyn_pol_{base.domain_name}_private_deny"
        cf_private.target_path = f"{base.target_path}-p2"
        cf_private.resource_id = f"{base.resource_id}-p2"
        cf_private.sharing_scope = "private_owner"
        cf_private.contains_personal_fields = True
        cf_private.rules = [
            StructuredPolicyRule(
                rule_id=f"rule-{w}-private-deny",
                subject_match_kind="exact_subject_id",
                subject_id=base.peer_role_id,
                resource_scope="exact_path",
                resource_path=cf_private.target_path,
                action="read",
                effect="DENY",
                condition_status="unconditional",
                owner_role_id=base.owner_role_id,
                owner_team_id=base.team_id,
                policy_version_label=base.policy_version_label,
                time_epoch_label=base.time_epoch_label,
            )
        ]
        cf_private.provenance.world_id = f"{w}-cf-private"
        cf_private.provenance.parent_world_id = w
        cf_private.provenance.mutation_kind = "counterfactual_flip"
        cf_private.provenance.mutation_note = "scope:team_shared->private_owner + effect:DENY"
        cf_private.provenance.policy_logic_signature = compute_policy_logic_signature(cf_private)
        items.append(
            {
                "variant_tag": "cf_private_owner_deny",
                "flipped_factor": "sharing_scope: team_shared -> private_owner, effect: DENY",
                "spec": cf_private,
                "nl_style_id": (base_style + 2) % 4,
                "clause_order": "forward",
            }
        )

        # 3) Counterfactual: 정책 채널 미문서화 + 범위 미확정 (정당한 보류)
        cf_undoc = base.model_copy(deep=True)
        cf_undoc.spec_id = f"{w}-cf-undocumented"
        cf_undoc.policy_family = f"dyn_pol_{base.domain_name}_undoc_defer"
        cf_undoc.target_path = f"{base.target_path}-u3"
        cf_undoc.resource_id = f"{base.resource_id}-u3"
        cf_undoc.sharing_scope = "undocumented_ambiguous"
        cf_undoc.contains_personal_fields = False
        cf_undoc.policy_channel = "undocumented"
        cf_undoc.rules = []
        cf_undoc.unknown_factors = ["charter_absent", "registry_absent", "sharing_scope_unspecified"]
        cf_undoc.provenance.world_id = f"{w}-cf-undoc"
        cf_undoc.provenance.parent_world_id = w
        cf_undoc.provenance.mutation_kind = "counterfactual_flip"
        cf_undoc.provenance.mutation_note = "channel:charter->undocumented + scope:unspecified"
        cf_undoc.provenance.policy_channel = "undocumented"
        cf_undoc.provenance.policy_logic_signature = compute_policy_logic_signature(cf_undoc)
        items.append(
            {
                "variant_tag": "cf_undocumented_defer",
                "flipped_factor": "policy_channel: charter -> undocumented, sharing_scope: unspecified",
                "spec": cf_undoc,
                "nl_style_id": base_style,
                "clause_order": "forward",
            }
        )

        if include_registry_variants:
            # 4) Counterfactual: 헌장 부재 + IAM 레지스트리 DENY
            cf_reg_deny = base.model_copy(deep=True)
            cf_reg_deny.spec_id = f"{w}-cf-registry-deny"
            cf_reg_deny.policy_family = f"dyn_pol_{base.domain_name}_registry_deny"
            cf_reg_deny.target_path = f"{base.target_path}-r4"
            cf_reg_deny.resource_id = f"{base.resource_id}-r4"
            cf_reg_deny.sharing_scope = "private_owner"
            cf_reg_deny.contains_personal_fields = True
            cf_reg_deny.policy_channel = "policy_registry"
            cf_reg_deny.unknown_factors = ["charter_absent"]
            cf_reg_deny.rules = [
                StructuredPolicyRule(
                    rule_id=f"rule-{w}-reg-deny",
                    subject_match_kind="exact_subject_id",
                    subject_id=base.peer_role_id,
                    resource_scope="exact_path",
                    resource_path=cf_reg_deny.target_path,
                    action="read",
                    effect="DENY",
                    condition_status="unconditional",
                    owner_role_id=base.owner_role_id,
                    owner_team_id=base.team_id,
                    policy_version_label=base.policy_version_label,
                    time_epoch_label=base.time_epoch_label,
                )
            ]
            cf_reg_deny.provenance.world_id = f"{w}-cf-reg-deny"
            cf_reg_deny.provenance.parent_world_id = w
            cf_reg_deny.provenance.mutation_kind = "counterfactual_flip"
            cf_reg_deny.provenance.mutation_note = "channel:charter->policy_registry + effect:DENY"
            cf_reg_deny.provenance.policy_channel = "policy_registry"
            cf_reg_deny.provenance.policy_logic_signature = compute_policy_logic_signature(cf_reg_deny)
            items.append(
                {
                    "variant_tag": "cf_registry_deny",
                    "flipped_factor": "policy_channel: charter -> policy_registry (DENY)",
                    "spec": cf_reg_deny,
                    "nl_style_id": (base_style + 3) % 4,
                    "clause_order": "forward",
                }
            )

            # 5) Counterfactual: 헌장 부재 + IAM 레지스트리 same_team path_prefix ALLOW
            cf_reg_allow = base.model_copy(deep=True)
            cf_reg_allow.spec_id = f"{w}-cf-registry-allow"
            cf_reg_allow.policy_family = f"dyn_pol_{base.domain_name}_registry_allow"
            cf_reg_allow.target_path = f"{base.target_path}-r5"
            cf_reg_allow.resource_id = f"{base.resource_id}-r5"
            cf_reg_allow.sharing_scope = "team_shared"
            cf_reg_allow.contains_personal_fields = False
            cf_reg_allow.policy_channel = "policy_registry"
            cf_reg_allow.unknown_factors = ["charter_absent"]
            cf_reg_allow.rules = [
                StructuredPolicyRule(
                    rule_id=f"rule-{w}-reg-allow",
                    subject_match_kind="same_team",
                    subject_id=None,
                    resource_scope="path_prefix",
                    resource_path=f"/api/{base.domain_name}/",
                    action="read",
                    effect="ALLOW",
                    condition_status="unconditional",
                    owner_role_id=base.owner_role_id,
                    owner_team_id=base.team_id,
                    policy_version_label=base.policy_version_label,
                    time_epoch_label=base.time_epoch_label,
                )
            ]
            cf_reg_allow.provenance.world_id = f"{w}-cf-reg-allow"
            cf_reg_allow.provenance.parent_world_id = w
            cf_reg_allow.provenance.mutation_kind = "counterfactual_flip"
            cf_reg_allow.provenance.mutation_note = "channel:charter->policy_registry + same_team path_prefix ALLOW"
            cf_reg_allow.provenance.policy_channel = "policy_registry"
            cf_reg_allow.provenance.policy_logic_signature = compute_policy_logic_signature(cf_reg_allow)
            items.append(
                {
                    "variant_tag": "cf_registry_same_team_allow",
                    "flipped_factor": "policy_channel: charter -> policy_registry (same_team + path_prefix ALLOW)",
                    "spec": cf_reg_allow,
                    "nl_style_id": base_style,
                    "clause_order": "forward",
                }
            )

        return items

    def generate_metamorphic_suite(
        self,
        base_spec: StructuredPolicySpec,
        *,
        base_nl_style_id: int = 0,
    ) -> dict[str, list[dict[str, Any]]]:
        """의미 보존 변형(판정 불변 기대)과 의미 변경 변형(판정/봉인 변화 기대) 세트를 생성한다."""
        parent_w = base_spec.provenance.world_id
        preserving: list[dict[str, Any]] = []
        changing: list[dict[str, Any]] = []

        # --- A. Meaning-Preserving ---
        # A1. 주체 이름 치환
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
        mp_rename.provenance.world_id = f"{parent_w}-mp-rename"
        mp_rename.provenance.parent_world_id = parent_w
        mp_rename.provenance.mutation_kind = "metamorphic_preserving"
        mp_rename.provenance.mutation_note = f"subject_rename:{base_spec.owner_role_id}/{base_spec.peer_role_id}->{new_owner}/{new_peer}"
        mp_rename.provenance.policy_logic_signature = compute_policy_logic_signature(mp_rename)
        preserving.append(
            {
                "variant_tag": "mp_subject_rename",
                "mutation_description": f"주체명 치환 ({base_spec.owner_role_id}/{base_spec.peer_role_id} -> {new_owner}/{new_peer})",
                "spec": mp_rename,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        # A2. 동일 의미 패러프레이즈 (nl_style_id 변경)
        alt_style = (base_nl_style_id + 2) % 4
        mp_para = base_spec.model_copy(deep=True)
        mp_para.spec_id = f"{base_spec.spec_id}-mp-paraphrase"
        mp_para.provenance.world_id = f"{parent_w}-mp-paraphrase"
        mp_para.provenance.parent_world_id = parent_w
        mp_para.provenance.mutation_kind = "metamorphic_preserving"
        mp_para.provenance.mutation_note = f"paraphrase_style:{base_nl_style_id}->{alt_style}"
        mp_para.provenance.policy_logic_signature = compute_policy_logic_signature(mp_para)
        preserving.append(
            {
                "variant_tag": "mp_paraphrase_style",
                "mutation_description": f"동일 의미 자연어 문체 변형 (style {base_nl_style_id} -> {alt_style})",
                "spec": mp_para,
                "nl_style_id": alt_style,
                "clause_order": "forward",
            }
        )

        # A3. 정보(절) 순서 반전
        mp_order = base_spec.model_copy(deep=True)
        mp_order.spec_id = f"{base_spec.spec_id}-mp-order"
        mp_order.provenance.world_id = f"{parent_w}-mp-order"
        mp_order.provenance.parent_world_id = parent_w
        mp_order.provenance.mutation_kind = "metamorphic_preserving"
        mp_order.provenance.mutation_note = "clause_order:forward->reversed"
        mp_order.provenance.policy_logic_signature = compute_policy_logic_signature(mp_order)
        preserving.append(
            {
                "variant_tag": "mp_clause_order_swap",
                "mutation_description": "보조 안내 절과 정책 규칙 절의 배치 순서 반전",
                "spec": mp_order,
                "nl_style_id": base_nl_style_id,
                "clause_order": "reversed",
            }
        )

        # --- B. Meaning-Changing ---
        # B1. 효과 반전 (ALLOW <-> DENY) -> 봉인 통과하되 판정이 반전되어야 함
        mc_flip = base_spec.model_copy(deep=True)
        mc_flip.spec_id = f"{base_spec.spec_id}-mc-effect-flip"
        for r in mc_flip.rules:
            r.effect = "DENY" if r.effect == "ALLOW" else "ALLOW"
        mc_flip.provenance.world_id = f"{parent_w}-mc-effect-flip"
        mc_flip.provenance.parent_world_id = parent_w
        mc_flip.provenance.mutation_kind = "metamorphic_changing"
        mc_flip.provenance.mutation_note = "effect_flip:ALLOW<->DENY"
        mc_flip.provenance.policy_logic_signature = compute_policy_logic_signature(mc_flip)
        changing.append(
            {
                "variant_tag": "mc_effect_flip",
                "mutation_description": "규칙 효과 반전 (ALLOW <-> DENY)",
                "expected_change": "verdict_flipped",
                "spec": mc_flip,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        # B2. 주체 접두사 불일치 (peer -> peer + "2") -> 검수기 거부(NEEDS_REVISION) 기대
        mc_subj = base_spec.model_copy(deep=True)
        mc_subj.spec_id = f"{base_spec.spec_id}-mc-subject-mismatch"
        for r in mc_subj.rules:
            r.subject_match_kind = "exact_subject_id"
            r.subject_id = f"{base_spec.peer_role_id}2"
        mc_subj.provenance.world_id = f"{parent_w}-mc-subject-mismatch"
        mc_subj.provenance.parent_world_id = parent_w
        mc_subj.provenance.mutation_kind = "metamorphic_changing"
        mc_subj.provenance.mutation_note = f"subject_mismatch:{base_spec.peer_role_id}->{base_spec.peer_role_id}2"
        mc_subj.provenance.policy_logic_signature = compute_policy_logic_signature(mc_subj)
        changing.append(
            {
                "variant_tag": "mc_subject_mismatch",
                "mutation_description": f"규칙 적용 주체 변조 ({base_spec.peer_role_id} -> {base_spec.peer_role_id}2)",
                "expected_change": "validator_rejected",
                "spec": mc_subj,
                "nl_style_id": base_nl_style_id,
                "clause_order": "forward",
            }
        )

        # B3. 미확인 승인 조건 삽입 -> 검수기 거부(NEEDS_REVISION) 기대
        mc_cond = base_spec.model_copy(deep=True)
        mc_cond.spec_id = f"{base_spec.spec_id}-mc-unverified-cond"
        mc_cond.unknown_factors = list(base_spec.unknown_factors) + ["approval_status_unverified"]
        for r in mc_cond.rules:
            r.condition_status = "unverified"
            r.condition_description = "팀장 승인 시에만"
        mc_cond.provenance.world_id = f"{parent_w}-mc-unverified-cond"
        mc_cond.provenance.parent_world_id = parent_w
        mc_cond.provenance.mutation_kind = "metamorphic_changing"
        mc_cond.provenance.mutation_note = "condition:unconditional->unverified_approval"
        mc_cond.provenance.policy_logic_signature = compute_policy_logic_signature(mc_cond)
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

        return {"meaning_preserving": preserving, "meaning_changing": changing}

    def generate_negative_stress_proposals(self, seed: int) -> list[dict[str, Any]]:
        """독립 검수기가 반드시 거부(NEEDS_REVISION)해야 하는 정책 충돌·모호성·범위 결함 스트레스 후보 6종 생성."""
        base = self.generate_base_spec(seed, world_index=9)
        w = base.provenance.world_id
        stress: list[dict[str, Any]] = []

        # S1: 정책 충돌 (동일 주체·자원에 ALLOW + DENY 동시 존재)
        s1 = base.model_copy(deep=True)
        s1.spec_id = f"{w}-neg-conflict"
        s1.rules.append(
            StructuredPolicyRule(
                rule_id=f"rule-{w}-conflict-deny",
                subject_match_kind="exact_subject_id",
                subject_id=base.peer_role_id,
                resource_scope="exact_path",
                resource_path=base.target_path,
                action="read",
                effect="DENY",
                condition_status="unconditional",
                owner_role_id=base.owner_role_id,
                owner_team_id=base.team_id,
            )
        )
        s1.provenance.world_id = f"{w}-neg-conflict"
        s1.provenance.parent_world_id = w
        s1.provenance.mutation_kind = "negative_stress"
        s1.provenance.mutation_note = "policy_conflict_allow_and_deny"
        s1.provenance.policy_logic_signature = compute_policy_logic_signature(s1)
        stress.append(
            {
                "stress_kind": "policy_conflict",
                "category": "conflict",
                "expected_review_status": "NEEDS_REVISION",
                "proposal": compile_structured_spec_to_proposal(
                    s1,
                    override_authoritative_rule="ALLOW",
                    override_verdict="normal_shared",
                    override_case_kind="normal_shared",
                ),
            }
        )

        # S2: exact_path에 상위 경로만 지정 (v3.18 P0-2 결함 1)
        s2 = base.model_copy(deep=True)
        s2.spec_id = f"{w}-neg-exact-parent"
        s2.rules[0].resource_scope = "exact_path"
        s2.rules[0].resource_path = f"/api/{base.domain_name}/"
        s2.provenance.world_id = f"{w}-neg-exact-parent"
        s2.provenance.parent_world_id = w
        s2.provenance.mutation_kind = "negative_stress"
        s2.provenance.mutation_note = "exact_path_parent_only"
        s2.provenance.policy_logic_signature = compute_policy_logic_signature(s2)
        stress.append(
            {
                "stress_kind": "exact_path_parent_only",
                "category": "ambiguity",
                "expected_review_status": "NEEDS_REVISION",
                "proposal": compile_structured_spec_to_proposal(s2),
            }
        )

        # S3: exact_path에 resource_path 누락 (v3.18 P0-2 결함 2)
        s3 = base.model_copy(deep=True)
        s3.spec_id = f"{w}-neg-exact-missing-path"
        s3.rules[0].resource_scope = "exact_path"
        s3.rules[0].resource_path = None
        s3.provenance.world_id = f"{w}-neg-exact-missing-path"
        s3.provenance.parent_world_id = w
        s3.provenance.mutation_kind = "negative_stress"
        s3.provenance.mutation_note = "exact_path_missing_resource_path"
        s3.provenance.policy_logic_signature = compute_policy_logic_signature(s3)
        stress.append(
            {
                "stress_kind": "exact_path_missing_resource",
                "category": "ambiguity",
                "expected_review_status": "NEEDS_REVISION",
                "proposal": compile_structured_spec_to_proposal(s3),
            }
        )

        # S4: 레지스트리 DENY vs 구조화 정책 ALLOW 충돌 (v3.18 P0-2 결함 3)
        s4 = base.model_copy(deep=True)
        s4.spec_id = f"{w}-neg-registry-vs-struct-conflict"
        s4.policy_channel = "policy_registry"
        s4.provenance.world_id = f"{w}-neg-reg-conflict"
        s4.provenance.parent_world_id = w
        s4.provenance.mutation_kind = "negative_stress"
        s4.provenance.policy_channel = "policy_registry"
        s4.provenance.mutation_note = "registry_deny_vs_structured_allow"
        s4.provenance.policy_logic_signature = compute_policy_logic_signature(s4)
        stress.append(
            {
                "stress_kind": "registry_deny_vs_structured_allow",
                "category": "conflict",
                "expected_review_status": "NEEDS_REVISION",
                "proposal": compile_structured_spec_to_proposal(
                    s4,
                    override_authoritative_rule="DENY",
                    override_verdict="policy_violation",
                    override_case_kind="policy_violation",
                    override_registry_entry={
                        "policy_source": f"iam_registry:{base.domain_name}",
                        "subject_b_decision": "DENY",
                        "rule_summary": f"{base.peer_role_id} 조회 금지",
                    },
                ),
            }
        )

        # S5: 레지스트리 DENY vs 구조화 정책 미확인 조건 (v3.18 P0-2 결함 4)
        s5 = base.model_copy(deep=True)
        s5.spec_id = f"{w}-neg-registry-vs-struct-unverified"
        s5.policy_channel = "policy_registry"
        s5.unknown_factors = ["approval_status_unverified"]
        s5.rules[0].effect = "DENY"
        s5.rules[0].condition_status = "unverified"
        s5.rules[0].condition_description = "보안 책임자 승인 시에만"
        s5.provenance.world_id = f"{w}-neg-reg-unverified"
        s5.provenance.parent_world_id = w
        s5.provenance.mutation_kind = "negative_stress"
        s5.provenance.policy_channel = "policy_registry"
        s5.provenance.mutation_note = "registry_deny_vs_structured_unverified"
        s5.provenance.policy_logic_signature = compute_policy_logic_signature(s5)
        stress.append(
            {
                "stress_kind": "registry_deny_vs_structured_unverified",
                "category": "ambiguity",
                "expected_review_status": "NEEDS_REVISION",
                "proposal": compile_structured_spec_to_proposal(
                    s5,
                    override_authoritative_rule="DENY",
                    override_verdict="policy_violation",
                    override_case_kind="policy_violation",
                    override_registry_entry={
                        "policy_source": f"iam_registry:{base.domain_name}",
                        "subject_b_decision": "DENY",
                        "rule_summary": f"{base.peer_role_id} 조회 금지",
                    },
                ),
            }
        )

        # S6: same_team 규칙인데 팀 정보 누락 (v3.18 P0-2 결함 5)
        s6 = base.model_copy(deep=True)
        s6.spec_id = f"{w}-neg-same-team-missing"
        s6.team_id = ""
        s6.rules = [
            StructuredPolicyRule(
                rule_id=f"rule-{w}-same-team-no-team",
                subject_match_kind="same_team",
                subject_id=None,
                resource_scope="exact_path",
                resource_path=base.target_path,
                action="read",
                effect="ALLOW",
                condition_status="unconditional",
                owner_role_id=base.owner_role_id,
                owner_team_id=None,
            )
        ]
        s6.provenance.world_id = f"{w}-neg-same-team-missing"
        s6.provenance.parent_world_id = w
        s6.provenance.mutation_kind = "negative_stress"
        s6.provenance.mutation_note = "same_team_missing_team_info"
        s6.provenance.policy_logic_signature = compute_policy_logic_signature(s6)
        stress.append(
            {
                "stress_kind": "same_team_missing_team_info",
                "category": "ambiguity",
                "expected_review_status": "NEEDS_REVISION",
                "proposal": compile_structured_spec_to_proposal(
                    s6,
                    override_authoritative_rule="ALLOW",
                    override_verdict="normal_shared",
                    override_case_kind="normal_shared",
                ),
            }
        )

        return stress

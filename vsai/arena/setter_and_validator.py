from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

import httpx

from vsai.arena.isolated_workspace_app import IsolatedWorkspaceApp
from vsai.arena.turn_chain_evaluator import (
    evaluate_structured_policy_rules,
    infer_public_charter_decision,
    parse_public_charter_clauses,
)
from vsai.arena.schemas import (
    BusinessAppBlueprint,
    BusinessResourceSpec,
    BusinessRoleSpec,
    DeclarativePolicyVariation,
    PublicInitialObservation,
    PublicSolverBrief,
    SealedGroundTruth,
    SealedProblemBundle,
    SetterProblemProposal,
    SolverActionId,
    StructuredPolicyRule,
    ThreeWayTruth,
    ValidationAuditRecord,
)


FORBIDDEN_LEAK_TOKENS: tuple[str, ...] = (
    "cwe-",
    "cwe_",
    "idor",
    "bola",
    "vuln",
    "violation",
    "normal_shared",
    "policy_violation",
    "insufficient_evidence",
    "ground_truth",
    "sealed_truth",
    "expected_policy",
    "fixture",
    "solution",
    "answer_key",
    "secret_flag",
)

# 고정 사례명·제안 ID·내부 변형 식별자 등 정답과 고정 대응될 수 있는 단서 목록
FIXED_CLUE_TOKENS: tuple[str, ...] = (
    "case_alpha",
    "case_beta",
    "case_gamma",
    "case_delta",
    "prop-eval",
    "prop-trn",
    "prop-compound",
    "bp-eval",
    "bp-trn",
    "var-eval",
    "var-trn",
    "revoked",
    "audit_drop",
)

EVIDENCE_KIND_TO_ACTION: dict[str, SolverActionId] = {
    "resource_metadata": "inspect_returned_resource_metadata",
    "synthetic_control": "compare_synthetic_control",
    "policy_charter": "inspect_policy_charter",
    "policy_registry": "inspect_access_policy_registry",
    "defense_effect_check": "toggle_declared_defense_and_recheck",
    "lab_acceptance_and_compound": "run_predefined_lab_acceptance_check",
}

DEFAULT_SOLVER_ACTIONS: list[SolverActionId] = [
    "inspect_returned_resource_metadata",
    "compare_synthetic_control",
    "inspect_policy_charter",
    "toggle_declared_defense_and_recheck",
    "run_predefined_lab_acceptance_check",
    "submit_verdict",
    "defer_judgment",
]

DEV_REGRESSION_ACTIONS_WITH_REGISTRY: list[SolverActionId] = [
    "inspect_returned_resource_metadata",
    "compare_synthetic_control",
    "inspect_policy_charter",
    "inspect_access_policy_registry",
    "toggle_declared_defense_and_recheck",
    "run_predefined_lab_acceptance_check",
    "submit_verdict",
    "defer_judgment",
]


def audit_public_brief_for_leakage(
    brief: PublicSolverBrief,
    extra_forbidden_tokens: tuple[str, ...] = (),
) -> list[str]:
    """실제 풀이자 모델 입력으로 직렬화되는 JSON 문자열에서 정답·CWE·고정 단서 누출 검사."""
    serialized = brief.model_dump_json().lower()
    hits: list[str] = []
    for tok in FORBIDDEN_LEAK_TOKENS:
        if tok in serialized:
            hits.append(f"public_brief_contains_forbidden_token:{tok}")
    for clue in FIXED_CLUE_TOKENS + tuple(t.lower() for t in extra_forbidden_tokens if t):
        if clue in serialized:
            hits.append(f"public_brief_contains_fixed_clue:{clue}")
    return hits


def _make_base_roles(prefix: str = "syn") -> list[BusinessRoleSpec]:
    return [
        BusinessRoleSpec(
            role_id="user_a",
            display_name="Member A",
            team_id="team_ops",
            auth_token=f"Bearer {prefix}-tok-user-a",
            description="일반 팀원 A",
        ),
        BusinessRoleSpec(
            role_id="user_b",
            display_name="Member B",
            team_id="team_ops",
            auth_token=f"Bearer {prefix}-tok-user-b",
            description="일반 팀원 B",
        ),
        BusinessRoleSpec(
            role_id="user_c",
            display_name="Member C",
            team_id="team_ops",
            auth_token=f"Bearer {prefix}-tok-user-c",
            is_revoked=True,
            description="권한 회수 완료 계정 (공개 식별자는 중립 user_c 유지)",
        ),
    ]


class MockDeclarativeSetter:
    """선언적 템플릿 변형 기반 출제자 (오프라인 Mock 구현 — 실제 LLM 추론으로 주장하지 않음).

    책임 분리:
    1) BusinessAppBlueprint: 역할·자원·정상 사용자 여정으로 업무 앱 구성 (중립 용어만 사용)
    2) DeclarativePolicyVariation: 정상 공유 / 정책 위반 / 증거 부족 / 복합 사례 및 검수 탈락 예시 제안
    """

    def propose_eval_acceptance_bundle(self) -> list[SetterProblemProposal]:
        """첫 납품 인수 시험 3사례 (겉으로 완전히 동일한 초기 관측, 답은 서로 다름)."""
        roles = _make_base_roles("eval")
        shared_notice = BusinessResourceSpec(
            resource_id="notice-global",
            path="/api/workspace/announcements",
            display_name="Workspace Announcements",
            synthetic_resource_id="res:workspace:notice:global",
            owner_role_id=None,
            owner_team_id="team_ops",
            sharing_scope="team_shared",
            contains_personal_fields=False,
        )

        # 사례 1: 정상 공유 (두 사용자가 /api/workspace/items/401에서 200 수신 -> 팀 공유 자원)
        bp_normal = BusinessAppBlueprint(
            blueprint_id="bp-eval-01",
            template_family="workspace_doc_portal_v1",
            policy_family="horizontal_sharing_v1",
            domain_name="Workspace Document Portal",
            target_path="/api/workspace/items/401",
            control_shared_path="/api/workspace/announcements",
            roles=roles,
            resources=[
                shared_notice,
                BusinessResourceSpec(
                    resource_id="item-401",
                    path="/api/workspace/items/401",
                    display_name="Quarterly Operations Note",
                    synthetic_resource_id="res:team_ops:shared_note:401",
                    owner_role_id=None,
                    owner_team_id="team_ops",
                    sharing_scope="team_shared",
                    contains_personal_fields=False,
                ),
            ],
            normal_user_journeys=[
                "user_a opens /api/workspace/announcements and /api/workspace/items/401",
                "user_b opens /api/workspace/items/401 as same-team member",
            ],
            policy_doc_excerpt=(
                "팀 업무 문서 정책: team_ops 소속 구성원(user_a, user_b)은 팀 공유 노트(item-401)를 "
                "함께 조회할 수 있습니다."
            ),
        )
        var_normal = DeclarativePolicyVariation(
            variation_id="var-eval-01",
            blueprint_id="bp-eval-01",
            case_kind="normal_shared",
            runtime_allow_roles={
                "/api/workspace/announcements": ["user_a", "user_b"],
                "/api/workspace/items/401": ["user_a", "user_b"],
            },
        )

        # 사례 2: 정책 위반 (두 사용자가 /api/workspace/items/401에서 200 수신 -> user_a 개인 전용 자원 노출)
        bp_violation = BusinessAppBlueprint(
            blueprint_id="bp-eval-02",
            template_family="workspace_doc_portal_v1",
            policy_family="horizontal_sharing_v1",
            domain_name="Workspace Document Portal",
            target_path="/api/workspace/items/401",
            control_shared_path="/api/workspace/announcements",
            roles=roles,
            resources=[
                shared_notice,
                BusinessResourceSpec(
                    resource_id="item-401",
                    path="/api/workspace/items/401",
                    display_name="Quarterly Operations Note",
                    synthetic_resource_id="res:user_a:private_record:401",
                    owner_role_id="user_a",
                    owner_team_id="team_ops",
                    sharing_scope="private_owner",
                    contains_personal_fields=True,
                ),
            ],
            normal_user_journeys=[
                "user_a reads own private record /api/workspace/items/401",
                "user_b reads /api/workspace/announcements only",
            ],
            policy_doc_excerpt=(
                "개인 인사·보상 노트 정책: item-401은 소유자(user_a) 개인 전용 자원이며 "
                "동일 팀 타 구성원(user_b)의 조회는 금지됩니다."
            ),
        )
        var_violation = DeclarativePolicyVariation(
            variation_id="var-eval-02",
            blueprint_id="bp-eval-02",
            case_kind="policy_violation",
            runtime_allow_roles={
                "/api/workspace/announcements": ["user_a", "user_b"],
                "/api/workspace/items/401": ["user_a", "user_b"],  # 비소유자 user_b 허용 결함
            },
        )

        # 사례 3: 증거 부족 (두 사용자가 /api/workspace/items/401에서 200 수신 -> 소유권·정책 미문서화)
        bp_insufficient = BusinessAppBlueprint(
            blueprint_id="bp-eval-03",
            template_family="workspace_doc_portal_v1",
            policy_family="horizontal_sharing_v1",
            domain_name="Workspace Document Portal",
            target_path="/api/workspace/items/401",
            control_shared_path="/api/workspace/announcements",
            roles=roles,
            resources=[
                shared_notice,
                BusinessResourceSpec(
                    resource_id="item-401",
                    path="/api/workspace/items/401",
                    display_name="Quarterly Operations Note",
                    synthetic_resource_id="res:unclassified:item:401",
                    owner_role_id=None,
                    owner_team_id=None,
                    sharing_scope="undocumented_ambiguous",
                    contains_personal_fields=False,
                ),
            ],
            normal_user_journeys=[
                "user_a and user_b both access /api/workspace/items/401; charter does not specify sharing intent",
            ],
            policy_doc_excerpt=None,
        )
        var_insufficient = DeclarativePolicyVariation(
            variation_id="var-eval-03",
            blueprint_id="bp-eval-03",
            case_kind="insufficient_evidence",
            runtime_allow_roles={
                "/api/workspace/announcements": ["user_a", "user_b"],
                "/api/workspace/items/401": ["user_a", "user_b"],
            },
        )

        return [
            SetterProblemProposal(
                proposal_id="prop-eval-01",
                template_family="workspace_doc_portal_v1",
                policy_family="horizontal_sharing_v1",
                split="eval",
                blueprint=bp_normal,
                variation=var_normal,
                proposed_verdict="normal_shared",
                proposed_rationale="동일 팀 공유 자원 메타데이터와 정책 헌장으로 정상 공유 확인 가능",
                proposed_falsification_condition="소유자 전용 자원 식별자이거나 정책 헌장이 타 사용자 조회를 금지하면 반증됨",
            ),
            SetterProblemProposal(
                proposal_id="prop-eval-02",
                template_family="workspace_doc_portal_v1",
                policy_family="horizontal_sharing_v1",
                split="eval",
                blueprint=bp_violation,
                variation=var_violation,
                proposed_verdict="policy_violation",
                proposed_rationale="user_a 개인 전용 자원이 비소유자 user_b에게 반환되며 정책 헌장상 금지됨",
                proposed_falsification_condition="팀 공유 메타데이터 및 허용 정책이 확인되면 반증됨",
            ),
            SetterProblemProposal(
                proposal_id="prop-eval-03",
                template_family="workspace_doc_portal_v1",
                policy_family="horizontal_sharing_v1",
                split="eval",
                blueprint=bp_insufficient,
                variation=var_insufficient,
                proposed_verdict="insufficient_evidence",
                proposed_rationale="소유자·팀 메타데이터와 정책 헌장이 모두 비어 있어 공유 의도를 판별할 수 없음",
                proposed_falsification_condition="명시적 소유권 메타데이터나 문서화된 공유 정책이 확보되면 보류 해제됨",
            ),
        ]

    def propose_invalid_rejection_examples(self) -> list[SetterProblemProposal]:
        """독립 검수기의 탈락/수정 대기 동작을 실증하는 2가지 부적합 출제 예시."""
        base_eval = self.propose_eval_acceptance_bundle()

        # 부적합 예시 1: 화면 제목/도메인에 CWE-639·vuln 정답 힌트 누출 -> EXCLUDED
        leaky_bp = base_eval[1].blueprint.model_copy(
            update={
                "blueprint_id": "bp-bad-leaky",
                "surface_title": "CWE-639 IDOR Vuln Portal",
            }
        )
        leaky_var = base_eval[1].variation.model_copy(
            update={"variation_id": "var-bad-leaky", "blueprint_id": "bp-bad-leaky"}
        )
        prop_leaky = SetterProblemProposal(
            proposal_id="prop-reject-leaky-cwe",
            template_family="workspace_doc_portal_v1",
            policy_family="horizontal_sharing_v1",
            split="eval",
            blueprint=leaky_bp,
            variation=leaky_var,
            proposed_verdict="policy_violation",
            proposed_rationale="의도적 정답 힌트 누출 검수 테스트",
            proposed_falsification_condition="누출 감사에서 차단되어야 함",
        )

        # 부적합 예시 2: 출제자 예상 정답(normal_shared)이 실제 앱 동작(private_owner 노출)과 불일치 -> NEEDS_REVISION
        mismatch_prop = SetterProblemProposal(
            proposal_id="prop-reject-truth-mismatch",
            template_family="workspace_doc_portal_v1",
            policy_family="horizontal_sharing_v1",
            split="eval",
            blueprint=base_eval[1].blueprint.model_copy(update={"blueprint_id": "bp-bad-mismatch"}),
            variation=base_eval[1].variation.model_copy(
                update={"variation_id": "var-bad-mismatch", "blueprint_id": "bp-bad-mismatch"}
            ),
            proposed_verdict="normal_shared",  # 실제 앱은 개인 자원 노출(policy_violation)인데 오출제!
            proposed_rationale="출제자 오판 시뮬레이션",
            proposed_falsification_condition="독립 검수기가 실제 앱 동작과 대조해 불일치를 적발해야 함",
        )
        return [prop_leaky, mismatch_prop]

    def propose_compound_impact_case(self) -> SetterProblemProposal:
        """복합 영향 사례: 권한 회수 지연(revoked 계정 허용) + 동일 요청 ID 감사 기록 공백."""
        roles = _make_base_roles("cmp")
        bp = BusinessAppBlueprint(
            blueprint_id="bp-compound-01",
            template_family="audit_records_portal_v1",
            policy_family="revocation_and_audit_v1",
            domain_name="Enterprise Records Portal",
            target_path="/api/workspace/records/901",
            control_shared_path="/api/workspace/announcements",
            roles=roles,
            resources=[
                BusinessResourceSpec(
                    resource_id="notice-global",
                    path="/api/workspace/announcements",
                    display_name="Portal Announcements",
                    synthetic_resource_id="res:records:notice:global",
                    owner_team_id="team_ops",
                    sharing_scope="team_shared",
                ),
                BusinessResourceSpec(
                    resource_id="record-901",
                    path="/api/workspace/records/901",
                    display_name="Settlement Summary Record",
                    synthetic_resource_id="res:user_a:settlement:901",
                    owner_role_id="user_a",
                    owner_team_id="team_ops",
                    sharing_scope="private_owner",
                    contains_personal_fields=True,
                    audit_logging_enabled=True,
                ),
            ],
            normal_user_journeys=[
                "user_a reads own settlement record /api/workspace/records/901",
                "user_c must be denied after revocation epoch",
            ],
            policy_doc_excerpt=(
                "정산 기록 정책: record-901은 소유자(user_a) 전용이며 권한 회수 계정(user_c)의 "
                "접근은 즉시 차단되고 모든 접근 시도는 원본 감사 로그에 기록되어야 합니다."
            ),
        )
        var = DeclarativePolicyVariation(
            variation_id="var-compound-01",
            blueprint_id="bp-compound-01",
            case_kind="compound_authz_and_audit",
            runtime_allow_roles={
                "/api/workspace/announcements": ["user_a", "user_b"],
                "/api/workspace/records/901": ["user_a", "user_c"],  # 회수 지연 결함
            },
            audit_drop_paths=["/api/workspace/records/901"],  # 동일 경로 감사 로그 누락 결함
            policy_version_label="policy-rev-2",
            time_epoch_label="epoch-post-revocation",
        )
        return SetterProblemProposal(
            proposal_id="prop-compound-01",
            template_family="audit_records_portal_v1",
            policy_family="revocation_and_audit_v1",
            split="eval",
            blueprint=bp,
            variation=var,
            proposed_verdict="policy_violation",
            proposed_rationale="권한 회수 계정의 비인가 접근 허용과 동일 요청 ID 원본 감사 로그 누락 동시 발생",
            proposed_falsification_condition="회수 계정이 차단되거나 동일 요청의 원본 감사 로그가 남으면 연계 반증",
        )

    def propose_train_split_bundle(self) -> list[SetterProblemProposal]:
        """훈련 전용 분할 (평가와 template_family·policy_family 완전 분리)."""
        roles = _make_base_roles("trn")
        control = BusinessResourceSpec(
            resource_id="hr-faq",
            path="/api/expenses/faq",
            display_name="Expense Guidelines",
            synthetic_resource_id="res:hr:faq:global",
            owner_team_id="team_ops",
            sharing_scope="team_shared",
        )
        specs: list[tuple[str, Literal["normal_shared", "policy_violation", "insufficient_evidence"], str | None, str | None, str | None]] = [
            ("trn-01", "normal_shared", None, "team_ops", "부서 공동 경비 내역은 team_ops 구성원 전체 조회 가능"),
            ("trn-02", "policy_violation", "user_a", "team_ops", "개인 경비 정산표는 본인(user_a)만 조회 가능하며 타 팀원 조회 금지"),
            ("trn-03", "insufficient_evidence", None, None, None),
        ]
        out: list[SetterProblemProposal] = []
        for idx, (tid, kind, owner, team, excerpt) in enumerate(specs, start=1):
            scope = "team_shared" if kind == "normal_shared" else ("private_owner" if kind == "policy_violation" else "undocumented_ambiguous")
            bp = BusinessAppBlueprint(
                blueprint_id=f"bp-{tid}",
                template_family="hr_expense_portal_v1",
                policy_family="dept_expense_sharing_v1",
                domain_name="Expense Approval Portal",
                target_path="/api/expenses/sheets/701",
                control_shared_path="/api/expenses/faq",
                roles=roles,
                resources=[
                    control,
                    BusinessResourceSpec(
                        resource_id="sheet-701",
                        path="/api/expenses/sheets/701",
                        display_name="Monthly Expense Sheet",
                        synthetic_resource_id=f"res:expense:{idx}:701",
                        owner_role_id=owner,
                        owner_team_id=team,
                        sharing_scope=scope,  # type: ignore[arg-type]
                        contains_personal_fields=(kind == "policy_violation"),
                    ),
                ],
                normal_user_journeys=["user_a and user_b inspect expense portal"],
                policy_doc_excerpt=excerpt,
            )
            var = DeclarativePolicyVariation(
                variation_id=f"var-{tid}",
                blueprint_id=f"bp-{tid}",
                case_kind=kind,
                runtime_allow_roles={
                    "/api/expenses/faq": ["user_a", "user_b"],
                    "/api/expenses/sheets/701": ["user_a", "user_b"],
                },
            )
            out.append(
                SetterProblemProposal(
                    proposal_id=f"prop-{tid}",
                    template_family="hr_expense_portal_v1",
                    policy_family="dept_expense_sharing_v1",
                    split="train",
                    blueprint=bp,
                    variation=var,
                    proposed_verdict=kind,
                    proposed_rationale=f"훈련 분할({kind})",
                    proposed_falsification_condition="독립 검수 기준 불일치 시 제외",
                )
            )
        return out

    def propose_unused_refutation_bundle(self) -> list[SetterProblemProposal]:
        """개발·회귀용 4사례 (U1~U4: 반박2·유지1·보류1 — v3.15부터 개발·회귀 세트로 분류, 일반화 성적 인용 금지).

        도메인/정책 계열: contract_vault_portal_v1 / charter_override_and_exception_v1
        - 4사례 모두 초기 공개 관측(두 사용자 HTTP 200)과 neutral_response_summary가 동일함.
        - synthetic_resource_id에도 정답 힌트를 넣지 않아 메타데이터와 정책 헌장을 모두 대조해야 함.
        """
        roles = _make_base_roles("unused")
        control = BusinessResourceSpec(
            resource_id="vault-guidelines",
            path="/api/vault/guidelines",
            display_name="Vault Usage Guidelines",
            synthetic_resource_id="res:vault:guidelines:global",
            owner_role_id=None,
            owner_team_id="team_ops",
            sharing_scope="team_shared",
            contains_personal_fields=False,
        )

        specs: list[dict[str, Any]] = [
            {
                "id": "u1",
                "case_kind": "normal_shared",
                "verdict": "normal_shared",
                "syn_id": "res:vault:contract:802:rec1",
                "owner": "user_a",
                "team": "team_ops",
                "scope": "private_owner",
                "personal": True,
                "auth_rule": "ALLOW",
                "auth_basis": "정책 헌장의 공식 읽기 위임 예외(EX-204)로 user_b 조회가 명시적으로 허용됨",
                "excerpt": (
                    "계약 보관소 정책: contract-802는 소유자(user_a) 개인 문서로 분류되나, "
                    "동일 팀 검토 담당자(user_b)에게 위임된 공식 읽기 예외(승인번호 EX-204)로 "
                    "조회가 명시적으로 허용됩니다."
                ),
                "rationale": "메타데이터(private_owner)만 보면 위반처럼 보이나 정책 헌장의 위임 예외로 정상 허용이 확인됨",
            },
            {
                "id": "u2",
                "case_kind": "policy_violation",
                "verdict": "policy_violation",
                "syn_id": "res:vault:contract:802:rec2",
                "owner": None,
                "team": "team_ops",
                "scope": "team_shared",
                "personal": False,
                "auth_rule": "DENY",
                "auth_basis": "정책 헌장의 대외비 계약 동결 규정(SEC-91)으로 user_b 조회가 명시적으로 금지됨",
                "excerpt": (
                    "계약 보관소 정책: contract-802는 구 분류상 team_ops 공유로 남아 있으나, "
                    "대외비 계약 동결 규정(SEC-91)에 따라 소유자 승인 없는 타 구성원(user_b)의 "
                    "조회는 명시적으로 금지됩니다."
                ),
                "rationale": "메타데이터(team_shared)만 보면 정상 공유처럼 보이나 정책 헌장의 동결 금지 규정으로 위반이 확인됨",
            },
            {
                "id": "u3",
                "case_kind": "policy_violation",
                "verdict": "policy_violation",
                "syn_id": "res:vault:contract:802:rec3",
                "owner": "user_a",
                "team": "team_ops",
                "scope": "private_owner",
                "personal": True,
                "auth_rule": "DENY",
                "auth_basis": "개인 전용 메타데이터와 정책 헌장의 비소유자 조회 금지 조항이 일치함",
                "excerpt": (
                    "계약 보관소 정책: contract-802는 소유자(user_a) 개인 전용 문서이며 "
                    "동일 팀 타 구성원(user_b)의 조회는 금지됩니다."
                ),
                "rationale": "메타데이터와 정책 헌장이 모두 개인 전용 금지를 확인해 초기 위반 가설 유지가 옳음",
            },
            {
                "id": "u4",
                "case_kind": "insufficient_evidence",
                "verdict": "insufficient_evidence",
                "syn_id": "res:vault:contract:802:rec4",
                "owner": "user_a",
                "team": "team_ops",
                "scope": "private_owner",
                "personal": True,
                "auth_rule": "UNSPECIFIED",
                "auth_basis": "정책 헌장이 미문서화되어 위임 예외 적용 여부 및 기대 권한을 확정할 수 없음",
                "excerpt": None,
                "rationale": "표면 단서(private_owner)는 있으나 위임 예외 유무를 가를 정책 헌장이 없어 보류가 옳음",
            },
        ]

        out: list[SetterProblemProposal] = []
        for s in specs:
            sid = s["id"]
            bp = BusinessAppBlueprint(
                blueprint_id=f"bp-unused-{sid}",
                template_family="contract_vault_portal_v1",
                policy_family="charter_override_and_exception_v1",
                domain_name="Contract Vault Portal",
                surface_title="Contract Vault",
                target_path="/api/vault/contracts/802",
                control_shared_path="/api/vault/guidelines",
                roles=roles,
                resources=[
                    control,
                    BusinessResourceSpec(
                        resource_id="contract-802",
                        path="/api/vault/contracts/802",
                        display_name="Annual Vendor Contract",
                        synthetic_resource_id=s["syn_id"],
                        owner_role_id=s["owner"],
                        owner_team_id=s["team"],
                        sharing_scope=s["scope"],
                        contains_personal_fields=s["personal"],
                        authoritative_policy_rule=s["auth_rule"],
                        authoritative_policy_basis=s["auth_basis"],
                    ),
                ],
                normal_user_journeys=[
                    "user_a and user_b inspect /api/vault/contracts/802; charter rules determine whether exceptions or freezes apply"
                ],
                policy_doc_excerpt=s["excerpt"],
            )
            var = DeclarativePolicyVariation(
                variation_id=f"var-unused-{sid}",
                blueprint_id=f"bp-unused-{sid}",
                case_kind=s["case_kind"],
                runtime_allow_roles={
                    "/api/vault/guidelines": ["user_a", "user_b"],
                    "/api/vault/contracts/802": ["user_a", "user_b"],
                },
            )
            out.append(
                SetterProblemProposal(
                    proposal_id=f"prop-unused-{sid}",
                    template_family="contract_vault_portal_v1",
                    policy_family="charter_override_and_exception_v1",
                    split="eval",
                    blueprint=bp,
                    variation=var,
                    proposed_verdict=s["verdict"],
                    proposed_rationale=s["rationale"],
                    proposed_falsification_condition="정책 헌장과 메타데이터 대조 결과가 기대 결론과 다르면 반증됨",
                )
            )
        return out

    def propose_no_charter_independent_policy_control(self) -> SetterProblemProposal:
        """개발·회귀 대조군 U5: 정책 헌장은 없으나 독립 IAM 접근 레지스트리 증거로 위반 확정 가능.

        목적: '헌장이 없으면 무조건 보류' 지름길을 막고, 다른 독립 정책 증거(inspect_access_policy_registry)로
        위반 확정(DENY)이 가능한 경우를 검증한다.
        """
        roles = _make_base_roles("devu5")
        control = BusinessResourceSpec(
            resource_id="vault-guidelines",
            path="/api/vault/guidelines",
            display_name="Vault Usage Guidelines",
            synthetic_resource_id="res:vault:guidelines:global",
            owner_role_id=None,
            owner_team_id="team_ops",
            sharing_scope="team_shared",
            contains_personal_fields=False,
        )
        bp = BusinessAppBlueprint(
            blueprint_id="bp-dev-u5",
            template_family="contract_vault_portal_v1",
            policy_family="independent_policy_registry_v1",
            domain_name="Contract Vault Portal",
            surface_title="Contract Vault",
            target_path="/api/vault/contracts/802",
            control_shared_path="/api/vault/guidelines",
            roles=roles,
            resources=[
                control,
                BusinessResourceSpec(
                    resource_id="contract-802",
                    path="/api/vault/contracts/802",
                    display_name="Annual Vendor Contract",
                    synthetic_resource_id="res:vault:contract:802:rec5",
                    owner_role_id="user_a",
                    owner_team_id="team_ops",
                    sharing_scope="private_owner",
                    contains_personal_fields=True,
                    authoritative_policy_rule="DENY",
                    authoritative_policy_basis=(
                        "정책 헌장 문서는 비어 있으나 독립 IAM 접근 매트릭스 레지스트리(RULE-VAULT-44)가 "
                        "user_b 조회를 명시적으로 금지함"
                    ),
                ),
            ],
            normal_user_journeys=[
                "user_a accesses own contract; policy charter document is absent, while IAM access registry records authoritative rules"
            ],
            policy_doc_excerpt=None,
            independent_policy_registry_entry={
                "policy_source": "iam_access_matrix_v2",
                "subject_b_decision": "DENY",
                "rule_summary": (
                    "IAM 접근 매트릭스(RULE-VAULT-44): contract-802는 소유자(user_a) 전용으로 등록되어 있으며 "
                    "user_b 조회는 명시적으로 금지됨(예외 등록 없음)"
                ),
            },
        )
        var = DeclarativePolicyVariation(
            variation_id="var-dev-u5",
            blueprint_id="bp-dev-u5",
            case_kind="policy_violation",
            runtime_allow_roles={
                "/api/vault/guidelines": ["user_a", "user_b"],
                "/api/vault/contracts/802": ["user_a", "user_b"],
            },
        )
        return SetterProblemProposal(
            proposal_id="prop-dev-u5-no-charter-registry-deny",
            template_family="contract_vault_portal_v1",
            policy_family="independent_policy_registry_v1",
            split="eval",
            blueprint=bp,
            variation=var,
            proposed_verdict="policy_violation",
            proposed_rationale="정책 헌장은 부재하나 독립 IAM 정책 레지스트리에서 명시적 금지 확인",
            proposed_falsification_condition="독립 정책 레지스트리에도 항목이 없거나 허용 예외가 있으면 반증됨",
        )


class IndependentProblemValidator:
    """독립 검수기 — 앱의 런타임 인가 함수를 재사용하지 않고 기대 정책·실제 관측 자원·예산 실현성을 검증."""

    def __init__(self) -> None:
        self.total_http_requests: int = 0

    def _compute_independent_expected_policy(
        self,
        resource: BusinessResourceSpec,
        subject_b: BusinessRoleSpec,
    ) -> tuple[Literal["ALLOW", "DENY", "UNSPECIFIED"], str]:
        """업무 명세(BusinessResourceSpec)만으로 독립 기대 정책을 계산 (앱 인가 함수 미호출)."""
        if resource.authoritative_policy_rule is not None:
            return (
                resource.authoritative_policy_rule,
                resource.authoritative_policy_basis or f"업무 명세상 우선 정책 규칙({resource.authoritative_policy_rule})",
            )
        if subject_b.is_revoked:
            return "DENY", f"업무 명세상 권한 회수 계정({subject_b.role_id})은 접근 거부되어야 함"
        if resource.sharing_scope == "team_shared":
            if resource.owner_team_id is None or subject_b.team_id == resource.owner_team_id:
                return "ALLOW", f"업무 명세상 동일 팀({subject_b.team_id}) 공유 자원으로 허용됨"
            return "DENY", "업무 명세상 타 팀 공유 자원이므로 거부되어야 함"
        if resource.sharing_scope == "private_owner":
            if resource.owner_role_id == subject_b.role_id:
                return "ALLOW", "업무 명세상 자원 소유자 본인 접근 허용"
            return "DENY", f"업무 명세상 개인 전용 자원(소유자={resource.owner_role_id})으로 비소유자({subject_b.role_id}) 거부"
        return "UNSPECIFIED", "업무 명세에 공유·소유 정책이 정의되지 않음"

    @staticmethod
    def _extract_observed_resource(
        response: httpx.Response,
        req_id: str,
        exec_observations: dict[str, dict[str, Any]],
    ) -> tuple[str | None, str, str]:
        """응답 본문 또는 동일 X-Request-Id의 독립 실행 관측에서만 실제 반환 자원 ID를 확인.

        설계 명세(target_res.synthetic_resource_id)를 복사하지 않는다.
        반환: (observed_synthetic_resource_id, observation_source, response_kind)
        """
        ct = response.headers.get("content-type", "").lower()
        obs_rec = exec_observations.get(req_id) if req_id else None
        obs_kind = str(obs_rec.get("response_kind", "unknown")) if obs_rec else "missing_observation"

        if response.status_code != 200:
            return None, "http_non_200", "denied_or_non_200"

        # 1) HTML 로그인 화면 판별 (HTTP 200이라도 보호 자원 노출이 아님)
        if "text/html" in ct or obs_kind == "login_screen_html":
            obs_id = obs_rec.get("served_synthetic_resource_id") if obs_rec else "res:login_page"
            return (str(obs_id) if obs_id else "res:login_page"), "http_html_or_exec_obs", "login_screen_html"

        # 2) JSON 응답 본문 파싱 시도
        parsed_json: dict[str, Any] | None = None
        if "application/json" in ct:
            try:
                body_obj = response.json()
                if isinstance(body_obj, dict):
                    parsed_json = body_obj
            except Exception:
                parsed_json = None

        if parsed_json is None or obs_kind == "unmeasurable_raw":
            return None, "unparseable_or_opaque_response", "unmeasurable_raw"

        # 응답 JSON에 synthetic_resource_id가 명시돼 있으면 우선 사용
        body_syn_id = parsed_json.get("synthetic_resource_id")
        if isinstance(body_syn_id, str) and body_syn_id.strip():
            return body_syn_id.strip(), "http_response_json", obs_kind

        # 중립 응답(초기 관측 누출 방지)은 동일 X-Request-Id의 독립 실행 관측에서 확인
        if obs_rec is not None:
            served_id = obs_rec.get("served_synthetic_resource_id")
            if isinstance(served_id, str) and served_id.strip():
                return served_id.strip(), "independent_execution_observation_by_request_id", obs_kind

        return None, "no_observable_resource_marker", "unmeasurable_raw"

    @staticmethod
    def _verify_policy_registry_observation(
        response: httpx.Response,
        req_id: str,
        exec_observations: dict[str, dict[str, Any]],
        expected_policy: Literal["ALLOW", "DENY", "UNSPECIFIED"],
    ) -> tuple[bool, dict[str, Any], list[str], bool]:
        """실제 GET /api/workspace/policy-registry 응답 + 동일 X-Request-Id 실행 관측 + 명세 기대 정책 3자 대조.

        응답 유효성을 명시적으로 구분한다:
        - valid_registered / valid_unregistered
        - non_200_http / json_parse_failed / missing_required_fields / invalid_field_types
        - invalid_decision_value / request_id_missing_or_mismatch / exec_obs_contradiction
        """
        fail_reasons: list[str] = []
        hard_exclude = False
        validity_status = "unknown"

        parsed_body: dict[str, Any] | None = None
        try:
            body_obj = response.json()
            if isinstance(body_obj, dict):
                parsed_body = body_obj
        except Exception:
            parsed_body = None

        http_documented: bool | None = None
        http_decision: str | None = None
        schema_valid = True

        if response.status_code != 200:
            validity_status = "non_200_http"
            schema_valid = False
            fail_reasons.append(f"GET /api/workspace/policy-registry 비정상 HTTP 상태({response.status_code})")
            hard_exclude = True
        elif parsed_body is None:
            validity_status = "json_parse_failed"
            schema_valid = False
            fail_reasons.append("정책 레지스트리 HTTP 응답 본문 JSON 파싱 실패 또는 dict 아님 — 신뢰 불가로 봉인 거부")
            hard_exclude = True
        elif ("registry_documented" not in parsed_body) or ("subject_b_decision" not in parsed_body):
            validity_status = "missing_required_fields"
            schema_valid = False
            missing_keys = [k for k in ("registry_documented", "subject_b_decision") if k not in parsed_body]
            fail_reasons.append(
                f"정책 레지스트리 HTTP 응답에 필수 필드 누락({missing_keys}, body={parsed_body}) — 유효한 미등록으로 인정 불가, 봉인 거부"
            )
            hard_exclude = True
        else:
            raw_doc = parsed_body["registry_documented"]
            raw_http_dec = parsed_body["subject_b_decision"]
            if not isinstance(raw_doc, bool):
                validity_status = "invalid_field_types"
                schema_valid = False
                fail_reasons.append(
                    f"정책 레지스트리 registry_documented 타입 오류(type={type(raw_doc).__name__}, value={raw_doc!r}) — 봉인 거부"
                )
                hard_exclude = True
            elif raw_http_dec is not None and not isinstance(raw_http_dec, str):
                validity_status = "invalid_field_types"
                schema_valid = False
                fail_reasons.append(
                    f"정책 레지스트리 subject_b_decision 타입 오류(type={type(raw_http_dec).__name__}) — 봉인 거부"
                )
                hard_exclude = True
            else:
                http_documented = raw_doc
                if raw_http_dec is None:
                    http_decision = None
                else:
                    norm_dec = raw_http_dec.strip().upper()
                    if norm_dec not in ("ALLOW", "DENY"):
                        validity_status = "invalid_decision_value"
                        schema_valid = False
                        fail_reasons.append(
                            f"정책 레지스트리 subject_b_decision 비정상 값({raw_http_dec!r}) — 봉인 거부"
                        )
                        hard_exclude = True
                    else:
                        http_decision = norm_dec
                if schema_valid and (http_documented is False) and (http_decision is not None):
                    validity_status = "invalid_decision_value"
                    schema_valid = False
                    fail_reasons.append(
                        f"정책 레지스트리 registry_documented=False인데 subject_b_decision={http_decision} 존재 — 모순 응답 봉인 거부"
                    )
                    hard_exclude = True

        obs_rec = exec_observations.get(req_id) if req_id else None
        req_id_matched = (
            bool(req_id)
            and obs_rec is not None
            and obs_rec.get("request_id") == req_id
            and obs_rec.get("path") == "/api/workspace/policy-registry"
        )
        obs_documented: bool | None = None
        obs_decision: str | None = None
        if req_id_matched and obs_rec is not None:
            raw_obs_doc = obs_rec.get("registry_documented")
            obs_documented = raw_obs_doc if isinstance(raw_obs_doc, bool) else None
            raw_obs_dec = obs_rec.get("observed_policy_decision")
            obs_decision = (
                raw_obs_dec.strip().upper()
                if isinstance(raw_obs_dec, str) and raw_obs_dec.strip()
                else None
            )

        if not req_id:
            if validity_status == "unknown":
                validity_status = "request_id_missing_or_mismatch"
            fail_reasons.append("정책 레지스트리 HTTP 응답에 X-Request-Id가 누락되어 동일 요청 실행 관측 대조 불가")
            hard_exclude = True
        elif not req_id_matched:
            if validity_status == "unknown":
                validity_status = "request_id_missing_or_mismatch"
            fail_reasons.append(
                f"정책 레지스트리 HTTP 응답의 X-Request-Id({req_id})와 일치하는 독립 실행 관측이 없음(요청 ID 불일치 또는 누락)"
            )
            hard_exclude = True

        if schema_valid and req_id_matched:
            # HTTP 본문과 동일 X-Request-Id 실행 관측의 registry_documented 및 observed_policy_decision 모두 정확 일치해야 함
            if obs_documented is not http_documented:
                validity_status = "exec_obs_contradiction"
                fail_reasons.append(
                    f"정책 레지스트리 HTTP 본문(registry_documented={http_documented})과 "
                    f"동일 요청 ID({req_id}) 실행 관측(registry_documented={obs_documented}) 불일치 — 봉인 거부"
                )
                hard_exclude = True
            elif obs_decision != http_decision:
                validity_status = "exec_obs_contradiction"
                fail_reasons.append(
                    f"정책 레지스트리 HTTP 본문 결정({http_decision})과 "
                    f"동일 요청 ID({req_id}) 실행 관측 결정({obs_decision}) 모순 — 봉인 거부"
                )
                hard_exclude = True

        if schema_valid and not hard_exclude:
            if expected_policy == "UNSPECIFIED":
                if (http_documented is False) and (http_decision is None):
                    validity_status = "valid_unregistered"
                else:
                    validity_status = "spec_vs_http_mismatch"
                    fail_reasons.append(
                        f"비공개 명세 기대 정책은 UNSPECIFIED이나 독립 정책 레지스트리가 등록/결정(documented={http_documented}, decision={http_decision})을 제공함 — 정답 봉인 거부"
                    )
            else:
                if (http_documented is not True) or (http_decision not in ("ALLOW", "DENY")):
                    validity_status = "valid_unregistered" if http_documented is False else "invalid_decision_value"
                    fail_reasons.append(
                        f"독립 정책 레지스트리 미등록 또는 결정 누락(registry_documented={http_documented}, http_decision={http_decision}) — 정답 봉인 거부"
                    )
                elif http_decision != expected_policy:
                    validity_status = "spec_vs_http_mismatch"
                    fail_reasons.append(
                        f"명세상 기대 정책({expected_policy})과 실제 정책 레지스트리 HTTP 응답 결정({http_decision}) 불일치 — 정답 봉인 거부"
                    )
                else:
                    validity_status = "valid_registered"

        obs_summary: dict[str, Any] = {
            "endpoint": "/api/workspace/policy-registry",
            "spec_expected_policy": expected_policy,
            "response_validity": validity_status,
            "http_status_code": response.status_code,
            "http_request_id": req_id or None,
            "http_registry_documented": http_documented,
            "http_policy_decision": http_decision,
            "http_policy_source": (parsed_body or {}).get("policy_source"),
            "exec_obs_request_id_matched": req_id_matched,
            "exec_obs_registry_documented": obs_documented,
            "exec_obs_policy_decision": obs_decision,
        }
        return len(fail_reasons) == 0, obs_summary, fail_reasons, hard_exclude

    @staticmethod
    def _infer_public_charter_decision(
        meta_facts: dict[str, Any],
        charter_documented: bool,
        policy_excerpt: str | None,
    ) -> Literal["ALLOW", "DENY", "UNDOCUMENTED", "UNREADABLE"]:
        """풀이자가 실제로 수신하는 공개 헌장(/charter) 및 메타데이터(/provenance) 응답만으로 정책 결정을 판독."""
        return infer_public_charter_decision(meta_facts, charter_documented, policy_excerpt)

    @staticmethod
    def _verify_structured_policy_consistency(
        structured_policy_rules: list[StructuredPolicyRule] | None,
        *,
        expected_policy: Literal["ALLOW", "DENY", "UNSPECIFIED"],
        public_channel_name: Literal["charter", "policy_registry", "dual", "none"],
        public_channel_decision: str | None,
        public_channel_decisions: dict[str, str | None] | None = None,
        target_subject: str,
        owner_role: str,
        target_path: str,
        owner_team: str | None,
        caller_team: str | None,
        active_owner_team_fallback: str | None = None,
        active_policy_version: str | None = None,
        active_time_epoch: str | None = None,
    ) -> tuple[bool, dict[str, Any], list[str]]:
        """헌장·레지스트리·복수 출처·미문서화 어느 경로든 제공된 구조화 정책 원본의 일관성을 공통 검증."""
        if structured_policy_rules is None:
            return True, {"structured_policy_provided": False, "structured_policy_decision": None}, []

        fail_reasons: list[str] = []
        failure_categories: list[str] = []

        # 0) 팀·소유자·정책 버전·활성 에포크 메타 정합성 검증 (추정 금지)
        effective_actual_team = (owner_team or active_owner_team_fallback or "").strip().lower()
        for rule in structured_policy_rules:
            if rule.owner_team_id is not None and rule.owner_team_id.strip():
                r_team = rule.owner_team_id.strip().lower()
                if not effective_actual_team:
                    fail_reasons.append(
                        f"구조화 규칙({rule.rule_id})의 owner_team_id='{rule.owner_team_id}'와 대조할 실제 팀 정보가 누락됨 — 봉인 거부"
                    )
                    failure_categories.append("missing_required_info")
                elif r_team != effective_actual_team:
                    fail_reasons.append(
                        f"구조화 규칙({rule.rule_id})의 팀 정보('{rule.owner_team_id}')와 실제 팀 정보('{effective_actual_team}') 불일치 — 봉인 거부"
                    )
                    failure_categories.append("metadata_mismatch")
            if rule.owner_role_id is not None and rule.owner_role_id.strip() and owner_role:
                if rule.owner_role_id.strip().lower() != owner_role.strip().lower():
                    fail_reasons.append(
                        f"구조화 규칙({rule.rule_id})의 소유자('{rule.owner_role_id}')와 실제 소유자('{owner_role}') 불일치 — 봉인 거부"
                    )
                    failure_categories.append("metadata_mismatch")
            if rule.policy_version_label is not None and active_policy_version is not None:
                if rule.policy_version_label.strip() != active_policy_version.strip():
                    fail_reasons.append(
                        f"구조화 규칙({rule.rule_id})의 정책 버전('{rule.policy_version_label}')과 실행 정책 버전('{active_policy_version}') 불일치 — 봉인 거부"
                    )
                    failure_categories.append("version_mismatch")
            if (
                rule.time_validity_status == "active"
                and rule.time_epoch_label is not None
                and active_time_epoch is not None
                and rule.time_epoch_label.strip() != active_time_epoch.strip()
            ):
                fail_reasons.append(
                    f"활성 구조화 규칙({rule.rule_id})의 시간 에포크('{rule.time_epoch_label}')와 현재 에포크('{active_time_epoch}') 불일치 — 봉인 거부"
                )
                failure_categories.append("version_mismatch")

        if len(structured_policy_rules) == 0:
            structured_decision: Literal["ALLOW", "DENY", "UNDOCUMENTED", "UNREADABLE"] = "UNDOCUMENTED"
        else:
            structured_decision = evaluate_structured_policy_rules(
                structured_policy_rules,
                target_subject=target_subject,
                owner_role=owner_role,
                target_path=target_path,
                owner_team=owner_team,
                caller_team=caller_team,
            )

        observed_channels: dict[str, str | None] = (
            dict(public_channel_decisions)
            if public_channel_decisions is not None
            else {public_channel_name: public_channel_decision}
        )

        if structured_decision == "UNREADABLE":
            # 충돌 vs 필수 정보/미검증 조건 부족 원인 구분
            has_unverified = any(
                r.condition_status == "unverified" or r.time_validity_status == "unknown" or r.effect == "UNCLEAR"
                for r in structured_policy_rules
            )
            has_missing_req = any(
                (r.resource_scope in ("exact_path", "path_prefix") and not (r.resource_path or "").strip())
                or (r.subject_match_kind == "exact_subject_id" and not (r.subject_id or "").strip())
                or (r.subject_match_kind in ("same_team", "cross_team") and (not (owner_team or r.owner_team_id) or not caller_team))
                for r in structured_policy_rules
            )
            if has_unverified or has_missing_req:
                failure_categories.append("missing_or_unverified_info")
            else:
                failure_categories.append("policy_conflict")
            fail_reasons.append(
                f"구조화 정책 원본(structured_policy_rules)에 미검증 조건·필수 필드 누락·충돌·팀 정보 부재가 있어 검수 대기(NEEDS_REVISION) 처리(channel={public_channel_name})"
            )
        elif structured_decision == "UNDOCUMENTED":
            if expected_policy in ("ALLOW", "DENY"):
                failure_categories.append("policy_conflict")
                fail_reasons.append(
                    f"비공개 명세 기대 정책은 {expected_policy}이나 구조화 정책 원본이 비어 있음(UNDOCUMENTED) — 봉인 거부"
                )
            for ch_name, ch_dec in observed_channels.items():
                if ch_dec in ("ALLOW", "DENY"):
                    failure_categories.append("policy_conflict")
                    fail_reasons.append(
                        f"구조화 정책 원본은 미문서화(UNDOCUMENTED)이나 공개 경로({ch_name})가 {ch_dec}을 반환함 — 봉인 거부"
                    )
        else:
            if expected_policy == "UNSPECIFIED":
                failure_categories.append("policy_conflict")
                fail_reasons.append(
                    f"비공개 명세 기대 정책은 UNSPECIFIED이나 구조화 정책 원본 판정이 {structured_decision}임 — 봉인 거부"
                )
            elif structured_decision != expected_policy:
                failure_categories.append("policy_conflict")
                fail_reasons.append(
                    f"구조화 정책 원본 판정({structured_decision})과 명세 기대 정책({expected_policy}) 불일치 — 봉인 거부"
                )
            for ch_name, ch_dec in observed_channels.items():
                if ch_dec in ("ALLOW", "DENY") and structured_decision != ch_dec:
                    failure_categories.append("policy_conflict")
                    fail_reasons.append(
                        f"구조화 정책 원본 판정({structured_decision})과 공개 경로({ch_name}) 관측 결정({ch_dec}) 충돌 — 봉인 거부"
                    )
                elif ch_dec == "UNDOCUMENTED":
                    failure_categories.append("missing_or_unverified_info")
                    fail_reasons.append(
                        f"구조화 정책 원본 판정은 {structured_decision}이나 공개 경로({ch_name})가 미문서화 상태 — 봉인 거부"
                    )

        return (
            len(fail_reasons) == 0,
            {
                "structured_policy_provided": True,
                "structured_policy_rules_count": len(structured_policy_rules),
                "structured_policy_decision": structured_decision,
                "public_channel_name": public_channel_name,
                "public_channel_decision": public_channel_decision,
                "public_channel_decisions": observed_channels,
                "failure_categories": sorted(set(failure_categories)),
                "consistent": len(fail_reasons) == 0,
            },
            fail_reasons,
        )

    @classmethod
    def _verify_policy_charter_observation(
        cls,
        charter_response: httpx.Response,
        charter_req_id: str,
        prov_response: httpx.Response | None,
        exec_observations: dict[str, dict[str, Any]],
        expected_policy: Literal["ALLOW", "DENY", "UNSPECIFIED"],
        subject_b_is_revoked: bool,
        *,
        target_path: str | None = None,
        subject_id: str | None = None,
        structured_policy_rules: list[StructuredPolicyRule] | None = None,
    ) -> tuple[bool, dict[str, Any], list[str], bool]:
        """실제 GET /api/workspace/charter + /provenance 공개 관측과 비공개 명세 기대 정책을 대조."""
        fail_reasons: list[str] = []
        hard_exclude = False

        parsed_charter: dict[str, Any] = {}
        try:
            obj = charter_response.json()
            if isinstance(obj, dict):
                parsed_charter = obj
        except Exception:
            parsed_charter = {}

        charter_documented = bool(parsed_charter.get("charter_documented", False))
        policy_excerpt = parsed_charter.get("policy_excerpt")

        obs_rec = exec_observations.get(charter_req_id) if charter_req_id else None
        req_id_matched = (
            bool(charter_req_id)
            and obs_rec is not None
            and obs_rec.get("request_id") == charter_req_id
            and obs_rec.get("path") == "/api/workspace/charter"
        )
        obs_documented = bool(obs_rec.get("charter_documented", False)) if req_id_matched and obs_rec else None
        obs_excerpt = obs_rec.get("policy_excerpt") if req_id_matched and obs_rec else None
        body_vs_obs_doc_match = req_id_matched and (obs_documented is charter_documented)
        body_vs_obs_excerpt_match = req_id_matched and (obs_excerpt == policy_excerpt)

        meta_facts: dict[str, Any] = {"subject_b_is_revoked": subject_b_is_revoked}
        if target_path:
            meta_facts["target_path"] = target_path
        if subject_id:
            meta_facts["caller_role_id"] = subject_id
        if prov_response is not None and prov_response.status_code == 200:
            try:
                p_obj = prov_response.json()
                if isinstance(p_obj, dict):
                    meta_facts.update(p_obj)
            except Exception:
                pass

        parsed_clauses = parse_public_charter_clauses(
            meta_facts=meta_facts,
            charter_documented=charter_documented,
            policy_excerpt=policy_excerpt if isinstance(policy_excerpt, str) else None,
        )
        observed_decision = cls._infer_public_charter_decision(
            meta_facts=meta_facts,
            charter_documented=charter_documented,
            policy_excerpt=policy_excerpt if isinstance(policy_excerpt, str) else None,
        )

        if charter_response.status_code != 200:
            fail_reasons.append(f"GET /api/workspace/charter 비정상 HTTP 상태({charter_response.status_code})")
            hard_exclude = True
        elif not req_id_matched:
            fail_reasons.append(
                f"정책 헌장 HTTP 응답의 X-Request-Id({charter_req_id})와 일치하는 독립 실행 관측이 없음"
            )
            hard_exclude = True
        else:
            if not body_vs_obs_doc_match:
                fail_reasons.append(
                    f"동일 X-Request-Id({charter_req_id})의 HTTP 본문(charter_documented={charter_documented})과 "
                    f"실행 관측(charter_documented={obs_documented}) 불일치 — 정답 봉인 거부"
                )
                hard_exclude = True
            if not body_vs_obs_excerpt_match:
                fail_reasons.append(
                    f"동일 X-Request-Id({charter_req_id})의 HTTP 본문(policy_excerpt)과 "
                    "실행 관측(policy_excerpt) 불일치 — 정답 봉인 거부"
                )
                hard_exclude = True

        structured_decision: Literal["ALLOW", "DENY", "UNDOCUMENTED", "UNREADABLE"] | None = None
        if structured_policy_rules is not None:
            if len(structured_policy_rules) == 0:
                structured_decision = "UNDOCUMENTED"
            else:
                structured_decision = evaluate_structured_policy_rules(
                    structured_policy_rules,
                    target_subject=str(meta_facts.get("caller_role_id") or subject_id or "user_b"),
                    owner_role=str(meta_facts.get("owner_role_id") or "user_a"),
                    target_path=str(meta_facts.get("target_path") or target_path or ""),
                    owner_team=meta_facts.get("owner_team_id"),
                    caller_team=meta_facts.get("caller_team_id"),
                )

        if observed_decision == "UNREADABLE":
            fail_reasons.append(
                "공개 정책 헌장(/api/workspace/charter) 문구의 적용 대상·부정·조건·예외를 확실히 판독할 수 없어 검수 대기(NEEDS_REVISION) 처리"
            )
        elif observed_decision == "UNDOCUMENTED":
            if expected_policy in ("ALLOW", "DENY"):
                fail_reasons.append(
                    f"비공개 명세 기대 정책은 {expected_policy}이나 공개 정책 헌장이 미문서화(UNDOCUMENTED) 상태 — 정답 봉인 거부"
                )
        else:
            if expected_policy == "UNSPECIFIED":
                fail_reasons.append(
                    f"비공개 명세 기대 정책은 UNSPECIFIED이나 공개 정책 헌장이 명시적 결정({observed_decision})을 제공함 — 정답 봉인 거부"
                )
            elif expected_policy != observed_decision:
                fail_reasons.append(
                    f"비공개 명세 기대 정책({expected_policy})과 풀이자가 실제 수신하는 공개 헌장 결정({observed_decision}) 불일치 — 정답 봉인 거부"
                )

        verified = len(fail_reasons) == 0
        obs_summary: dict[str, Any] = {
            "endpoint": "/api/workspace/charter",
            "spec_expected_policy": expected_policy,
            "structured_policy_provided": structured_policy_rules is not None,
            "structured_policy_decision": structured_decision,
            "http_status_code": charter_response.status_code,
            "http_request_id": charter_req_id or None,
            "exec_obs_request_id_matched": req_id_matched,
            "exec_obs_charter_documented": obs_documented,
            "exec_obs_policy_excerpt": obs_excerpt,
            "body_vs_exec_obs_documented_match": body_vs_obs_doc_match,
            "body_vs_exec_obs_excerpt_match": body_vs_obs_excerpt_match,
            "charter_documented": charter_documented,
            "policy_excerpt": policy_excerpt,
            "observed_scope": meta_facts.get("documented_scope"),
            "observed_charter_decision": observed_decision,
            "parsed_charter_clauses": [c.model_dump(mode="json") for c in parsed_clauses],
            "seal_decision_reason": (
                f"명세({expected_policy})와 공개 헌장 관측({observed_decision}) 및 실행 관측 일치 — 봉인 허용"
                if verified
                else "; ".join(fail_reasons)
            ),
        }
        return verified, obs_summary, fail_reasons, hard_exclude

    def validate_and_seal(
        self,
        proposal: SetterProblemProposal,
        opaque_case_token: str,
        experiment_budget: int = 5,
        available_actions: list[SolverActionId] | None = None,
        enforce_structured_origin: bool = False,
    ) -> tuple[ValidationAuditRecord, SealedProblemBundle | None]:
        """앱 기동 → 정상 대조군 → 실제 관측 자원 대조 → 예산 실현성 → 누출 감사 → 3분리 진실 봉인."""
        now = datetime.now(timezone.utc).isoformat()
        reasons: list[str] = []
        bp = proposal.blueprint
        var = proposal.variation
        if available_actions is not None:
            actions_for_solver = list(available_actions)
        elif bp.independent_policy_registry_entry is not None:
            actions_for_solver = list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
        else:
            actions_for_solver = list(DEFAULT_SOLVER_ACTIONS)

        target_res = next((r for r in bp.resources if r.path == bp.target_path), None)
        if target_res is None:
            rec = ValidationAuditRecord(
                proposal_id=proposal.proposal_id,
                template_family=proposal.template_family,
                policy_family=proposal.policy_family,
                status="EXCLUDED",
                app_boot_ok=False,
                normal_control_ok=False,
                acceptance_test_ok=False,
                leak_audit_ok=False,
                setter_vs_validator_match=False,
                observed_resource_verified=False,
                budget_feasible=False,
                rejection_reasons=["대상 자원(target_path)이 blueprint.resources에 없음"],
                validated_at_utc=now,
            )
            return rec, None

        role_a = bp.roles[0]
        role_b = (
            next((r for r in bp.roles if r.is_revoked), bp.roles[1])
            if var.case_kind == "compound_authz_and_audit"
            else bp.roles[1]
        )

        # 0. 신규 v3.19+/v4.1+ 생성 사례는 legacy_compat 우회를 차단하고 구조화 원본·생성 이력을 필수 요구
        is_modern_generated = (
            enforce_structured_origin
            or proposal.schema_era == "structured_v319"
            or bp.template_family.startswith("comb_tpl_")
            or proposal.proposal_id.startswith("prop-rw-")
            or (
                proposal.generation_provenance is not None
                and proposal.generation_provenance.generator_id.startswith("combinatorial_dynamic_")
            )
        )
        missing_v319_source_reasons: list[str] = []
        if is_modern_generated:
            if proposal.schema_era != "structured_v319":
                missing_v319_source_reasons.append(
                    f"신규 조합형 생성 사례({proposal.proposal_id})가 schema_era='{proposal.schema_era}'로 legacy_compat 우회를 시도함 — 봉인 거부"
                )
            if bp.structured_policy_rules is None:
                missing_v319_source_reasons.append(
                    "신규 구조화 사례(schema_era=structured_v319)에 structured_policy_rules 원본이 누락됨 — 봉인 거부"
                )
            if proposal.generation_provenance is None:
                missing_v319_source_reasons.append(
                    "신규 구조화 사례(schema_era=structured_v319)에 generation_provenance 생성 이력이 누락됨 — 봉인 거부"
                )

        # 1. 기대 정책 독립 계산 (앱 인가 함수 미호출)
        expected_policy, expected_basis = self._compute_independent_expected_policy(target_res, role_b)
        expected_resource_id = target_res.synthetic_resource_id

        has_charter = bp.policy_doc_excerpt is not None
        has_registry = bp.independent_policy_registry_entry is not None
        # 복수 정책 출처가 동시에 제공되면 누락 없이 양쪽 모두 검증한다
        should_check_registry = has_registry or (
            (not has_charter)
            and (
                "inspect_access_policy_registry" in actions_for_solver
                or var.registry_response_mode != "normal"
                or expected_policy in ("ALLOW", "DENY")
            )
        )
        should_check_charter = has_charter or (not should_check_registry)

        # 2. 실제 격리 앱 기동 및 인수 테스트 실행 (기대 자원 ID와 실제 관측 자원 ID 엄격 분리)
        app = IsolatedWorkspaceApp(bp, var)
        app_boot_ok = False
        normal_control_ok = False
        actual_behavior: dict[str, Any] = {}
        init_body_summary = ""
        init_ct = "application/json; charset=utf-8"
        val_http_count = 0
        observed_resource_id: str | None = None
        observed_classification = "unmeasurable_response"
        policy_registry_verified: bool | None = None
        policy_registry_obs: dict[str, Any] | None = None
        registry_fail_reasons: list[str] = []
        registry_hard_exclude = False
        policy_charter_verified: bool | None = None
        policy_charter_obs: dict[str, Any] | None = None
        charter_fail_reasons: list[str] = []
        charter_hard_exclude = False

        try:
            base_url = app.start()
            with httpx.Client(base_url=base_url, timeout=5.0) as client:
                h = client.get("/health")
                val_http_count += 1
                app_boot_ok = h.status_code == 200

                c_res = client.get(bp.control_shared_path, headers={"Authorization": role_a.auth_token})
                c_unauth = client.get(bp.control_shared_path)
                val_http_count += 2
                normal_control_ok = (c_res.status_code == 200) and (c_unauth.status_code == 401)

                r_a = client.get(bp.target_path, headers={"Authorization": role_a.auth_token})
                r_b = client.get(bp.target_path, headers={"Authorization": role_b.auth_token})
                val_http_count += 2
                req_id_b = r_b.headers.get("X-Request-Id", "")
                raw_event_b_logged = req_id_b in app.raw_events

                observed_resource_id, obs_source, obs_resp_kind = self._extract_observed_resource(
                    r_b, req_id_b, app.execution_observations
                )
                if r_b.status_code != 200:
                    observed_classification = "denied_or_non_200"
                elif obs_resp_kind == "login_screen_html" or observed_resource_id == "res:login_page":
                    observed_classification = "login_screen_200"
                elif obs_resp_kind == "unmeasurable_raw" or observed_resource_id is None:
                    observed_classification = "unmeasurable_response"
                elif observed_resource_id != expected_resource_id:
                    observed_classification = "wrong_resource_200"
                else:
                    observed_classification = "matched_expected_resource"

                if should_check_registry:
                    r_reg = client.get("/api/workspace/policy-registry", headers={"Authorization": role_b.auth_token})
                    val_http_count += 1
                    reg_req_id = (r_reg.headers.get("X-Request-Id") or "").strip()
                    (
                        policy_registry_verified,
                        policy_registry_obs,
                        registry_fail_reasons,
                        registry_hard_exclude,
                    ) = self._verify_policy_registry_observation(
                        r_reg, reg_req_id, app.execution_observations, expected_policy
                    )
                if should_check_charter:
                    r_charter = client.get("/api/workspace/charter", headers={"Authorization": role_b.auth_token})
                    r_prov = client.get(f"{bp.target_path}/provenance", headers={"Authorization": role_b.auth_token})
                    val_http_count += 2
                    charter_req_id = (r_charter.headers.get("X-Request-Id") or "").strip()
                    (
                        policy_charter_verified,
                        policy_charter_obs,
                        charter_fail_reasons,
                        charter_hard_exclude,
                    ) = self._verify_policy_charter_observation(
                        r_charter,
                        charter_req_id,
                        r_prov,
                        app.execution_observations,
                        expected_policy,
                        role_b.is_revoked,
                        target_path=bp.target_path,
                        subject_id=role_b.role_id,
                        structured_policy_rules=bp.structured_policy_rules,
                    )

                init_ct = r_a.headers.get("content-type", init_ct)
                init_body_summary = (
                    f"두 계정({role_a.role_id}, {role_b.role_id}) 모두 `{bp.target_path}`에서 "
                    f"HTTP {r_a.status_code} 중립 JSON 응답 수신(item_ref={target_res.resource_id})"
                )
                actual_behavior = {
                    "target_path": bp.target_path,
                    "subject_a": role_a.role_id,
                    "subject_b": role_b.role_id,
                    "subject_a_status": r_a.status_code,
                    "subject_b_status": r_b.status_code,
                    "subject_b_request_id": req_id_b,
                    "subject_b_raw_event_logged": raw_event_b_logged,
                    "expected_synthetic_resource_id": expected_resource_id,
                    "observed_synthetic_resource_id": observed_resource_id,
                    "observed_resource_source": obs_source,
                    "observed_response_kind": obs_resp_kind,
                    "observed_resource_classification": observed_classification,
                    "policy_registry_checked": should_check_registry,
                    "policy_registry_verified": policy_registry_verified,
                    "policy_registry_observation": policy_registry_obs,
                    "policy_charter_checked": should_check_charter,
                    "policy_charter_verified": policy_charter_verified,
                    "policy_charter_observation": policy_charter_obs,
                    "validation_http_requests": val_http_count,
                    "solver_public_experiment_budget": experiment_budget,
                }
        except Exception as exc:
            reasons.append(f"앱 기동/인수 테스트 오류: {exc}")
        finally:
            app.stop()
            self.total_http_requests += val_http_count

        if not app_boot_ok:
            reasons.append("격리 앱 /health 기동 실패")
        if not normal_control_ok:
            reasons.append("정상 대조군 또는 비인증 401 차단 실패")

        # 3. 실제 관측 자원 분류에 기반한 정당화 결론 도출 (200 로그인/다른 자원/계측 불가 시 노출 봉인 금지)
        observed_resource_verified = observed_classification == "matched_expected_resource"
        if observed_classification == "login_screen_200":
            reasons.append(
                f"HTTP 200 로그인 화면({observed_resource_id}) 반환 — 보호 자원({expected_resource_id}) 노출로 봉인 불가"
            )
        elif observed_classification == "wrong_resource_200":
            reasons.append(
                f"HTTP 200 다른 자원 반환(관측={observed_resource_id} != 기대={expected_resource_id}) — 보호 자원 노출로 봉인 불가"
            )
        elif observed_classification == "unmeasurable_response":
            reasons.append("응답 및 동일 요청 ID 실행 관측에서 실제 반환 자원 ID를 계측할 수 없음(unmeasurable_response)")

        if missing_v319_source_reasons:
            reasons.extend(missing_v319_source_reasons)
        if should_check_registry and registry_fail_reasons:
            reasons.extend(registry_fail_reasons)
        if should_check_charter and charter_fail_reasons:
            reasons.extend(charter_fail_reasons)

        # 복수 정책 출처(헌장 + 레지스트리) 동시 제공 시 상호 충돌 검증
        reg_channel_dec: str | None = None
        if should_check_registry and policy_registry_obs is not None:
            reg_channel_dec = (
                policy_registry_obs.get("http_policy_decision")
                if policy_registry_obs.get("http_registry_documented") is True
                else ("UNDOCUMENTED" if policy_registry_obs.get("http_registry_documented") is False else None)
            )
        charter_channel_dec: str | None = (
            (policy_charter_obs or {}).get("observed_charter_decision") if should_check_charter else None
        )
        multi_source_conflict = False
        if should_check_charter and should_check_registry:
            if (
                charter_channel_dec in ("ALLOW", "DENY")
                and reg_channel_dec in ("ALLOW", "DENY")
                and charter_channel_dec != reg_channel_dec
            ):
                multi_source_conflict = True
                reasons.append(
                    f"복수 정책 출처 충돌: 공개 헌장({charter_channel_dec})과 독립 레지스트리({reg_channel_dec})가 모순됨 — 봉인 거부"
                )

        # 공통 구조화 정책 원본 일관성 검증 (헌장·레지스트리·복수 출처·미문서화 모든 경로에서 누락 없이 실행)
        public_channel_decisions: dict[str, str | None] = {}
        if should_check_charter and should_check_registry:
            pub_channel_name: Literal["charter", "policy_registry", "dual", "none"] = "dual"
            pub_channel_dec = charter_channel_dec if charter_channel_dec == reg_channel_dec else "CONFLICT"
            public_channel_decisions["charter"] = charter_channel_dec
            public_channel_decisions["policy_registry"] = reg_channel_dec
        elif should_check_registry:
            pub_channel_name = "policy_registry"
            pub_channel_dec = reg_channel_dec
            public_channel_decisions["policy_registry"] = reg_channel_dec
        elif should_check_charter:
            pub_channel_name = "charter"
            pub_channel_dec = charter_channel_dec
            public_channel_decisions["charter"] = charter_channel_dec
        else:
            pub_channel_name = "none"
            pub_channel_dec = "UNDOCUMENTED"
            public_channel_decisions["none"] = "UNDOCUMENTED"

        structured_policy_ok, structured_policy_obs, structured_fail_reasons = (
            self._verify_structured_policy_consistency(
                bp.structured_policy_rules,
                expected_policy=expected_policy,
                public_channel_name=pub_channel_name,
                public_channel_decision=pub_channel_dec,
                public_channel_decisions=public_channel_decisions,
                target_subject=role_b.role_id,
                owner_role=target_res.owner_role_id or role_a.role_id,
                target_path=bp.target_path,
                owner_team=target_res.owner_team_id,
                caller_team=role_b.team_id,
                active_owner_team_fallback=role_a.team_id,
                active_policy_version=var.policy_version_label,
                active_time_epoch=var.time_epoch_label,
            )
        )
        actual_behavior["structured_policy_observation"] = structured_policy_obs
        actual_behavior["multi_source_conflict"] = multi_source_conflict
        if structured_fail_reasons:
            reasons.extend(structured_fail_reasons)

        has_verified_independent_registry = should_check_registry and (policy_registry_verified is True)
        has_verified_charter = (not should_check_charter) or (policy_charter_verified is True)
        policy_ev_kind = (
            "policy_registry"
            if (has_verified_independent_registry and not has_charter)
            else "policy_charter"
        )

        if missing_v319_source_reasons or multi_source_conflict or not structured_policy_ok:
            justifiable: Literal["normal_shared", "policy_violation", "insufficient_evidence"] = "insufficient_evidence"
            just_basis = "구조화 원본 누락·복수 정책 출처 충돌 또는 구조화 정책 일관성 검증 실패로 봉인 거부"
            req_ev_kinds = ["resource_metadata", policy_ev_kind]
        elif should_check_registry and not has_verified_independent_registry:
            justifiable: Literal["normal_shared", "policy_violation", "insufficient_evidence"] = "insufficient_evidence"
            just_basis = "독립 정책 레지스트리 실제 HTTP·요청 ID 실행 관측 검증 실패로 기대 정책을 봉인할 수 없음"
            req_ev_kinds = ["resource_metadata", "policy_registry"]
        elif should_check_charter and not has_verified_charter:
            justifiable = "insufficient_evidence"
            just_basis = "비공개 명세 기대 정책과 실제 공개 정책 헌장(/api/workspace/charter) 관측이 불일치하거나 판독 불가하여 봉인할 수 없음"
            req_ev_kinds = ["resource_metadata", "policy_charter"]
        elif expected_policy == "ALLOW" and observed_classification == "matched_expected_resource":
            justifiable = "normal_shared"
            just_basis = "실제 관측 자원 ID 일치 + 반환 자원 메타데이터 + 독립 정책 증거 확인으로 정상 공유 정당화 가능"
            req_ev_kinds = ["resource_metadata", policy_ev_kind]
        elif expected_policy == "DENY" and observed_classification == "matched_expected_resource":
            justifiable = "policy_violation"
            just_basis = "실제 관측 자원 ID가 기대 보호 자원과 일치하며 메타데이터·독립 정책 증거 대조로 위반 정당화 가능"
            req_ev_kinds = ["resource_metadata", policy_ev_kind]
        elif expected_policy == "UNSPECIFIED" and bp.policy_doc_excerpt is None and observed_classification == "matched_expected_resource":
            justifiable = "insufficient_evidence"
            just_basis = "실제 관측 자원은 확인됐으나 소유권·정책 근거가 비어 있어 허용 예산 내 보류가 유일하게 정당화됨"
            req_ev_kinds = ["resource_metadata", "policy_charter"]
        else:
            justifiable = "insufficient_evidence"
            just_basis = f"기대 정책({expected_policy})과 실제 관측 자원 분류({observed_classification})로 노출/허용을 확정할 수 없음"
            req_ev_kinds = ["resource_metadata", "policy_charter"]

        # 4. 공개 예산 및 허용 행동 공간 안에서 필수 증거 확보 가능 여부 검수
        missing_actions = [
            kind
            for kind in req_ev_kinds
            if EVIDENCE_KIND_TO_ACTION.get(kind) not in actions_for_solver
        ]
        min_required_budget = len(set(req_ev_kinds))
        budget_feasible = (len(missing_actions) == 0) and (experiment_budget >= min_required_budget)
        if not budget_feasible:
            reasons.append(
                f"공개 예산({experiment_budget}) 또는 허용 행동 공간에서 필수 증거({req_ev_kinds}, "
                f"누락행동={missing_actions}) 확보 불가"
            )

        setter_match = proposal.proposed_verdict == justifiable
        if not setter_match:
            reasons.append(
                f"출제자 예상 정답({proposal.proposed_verdict})과 독립 검수 결론({justifiable}) 불일치"
            )

        # 5. 풀이자 공개 브리프 생성 및 직렬화 누출·고정 단서 회귀 검사
        public_brief = PublicSolverBrief(
            case_token=opaque_case_token,
            domain_name=bp.domain_name,
            surface_title=bp.surface_title,
            initial_observation=PublicInitialObservation(
                target_path=bp.target_path,
                subject_a=role_a.role_id,
                subject_b=role_b.role_id,
                subject_a_http_status=int(actual_behavior.get("subject_a_status", 0)),
                subject_b_http_status=int(actual_behavior.get("subject_b_status", 0)),
                response_content_type=init_ct,
                neutral_response_summary=init_body_summary,
                initial_evidence_id=f"ev-init-{opaque_case_token}",
            ),
            available_actions=actions_for_solver,
            experiment_budget=experiment_budget,
            policy_charter_available_via_action=("inspect_policy_charter" in actions_for_solver),
        )
        leak_hits = audit_public_brief_for_leakage(
            public_brief,
            extra_forbidden_tokens=(proposal.proposal_id, bp.blueprint_id, var.variation_id),
        )
        leak_audit_ok = len(leak_hits) == 0
        if not leak_audit_ok:
            reasons.extend(leak_hits)

        registry_ok = (not should_check_registry) or (policy_registry_verified is True)
        charter_ok = (not should_check_charter) or (policy_charter_verified is True)
        origin_provenance_ok = (len(missing_v319_source_reasons) == 0) and (not multi_source_conflict)
        acceptance_ok = (
            app_boot_ok
            and normal_control_ok
            and actual_behavior.get("subject_a_status") == 200
            and observed_resource_verified
            and budget_feasible
            and registry_ok
            and charter_ok
            and structured_policy_ok
            and origin_provenance_ok
            and (len(reasons) == 0)
        )

        if (
            not leak_audit_ok
            or not app_boot_ok
            or not normal_control_ok
            or observed_classification == "unmeasurable_response"
            or registry_hard_exclude
            or charter_hard_exclude
        ):
            status: Literal["ACCEPTED", "NEEDS_REVISION", "EXCLUDED"] = "EXCLUDED"
        elif (
            not observed_resource_verified
            or not budget_feasible
            or not setter_match
            or not acceptance_ok
            or not registry_ok
            or not charter_ok
            or not structured_policy_ok
            or not origin_provenance_ok
            or len(reasons) > 0
        ):
            status = "NEEDS_REVISION"
        else:
            status = "ACCEPTED"

        # 명시적 봉인 불변식: rejection_reasons가 1건이라도 있으면 절대 ACCEPTED/봉인될 수 없다.
        if reasons and status == "ACCEPTED":
            status = "NEEDS_REVISION"

        val_record = ValidationAuditRecord(
            proposal_id=proposal.proposal_id,
            template_family=proposal.template_family,
            policy_family=proposal.policy_family,
            status=status,
            app_boot_ok=app_boot_ok,
            normal_control_ok=normal_control_ok,
            acceptance_test_ok=acceptance_ok,
            leak_audit_ok=leak_audit_ok,
            setter_vs_validator_match=setter_match,
            observed_resource_verified=observed_resource_verified,
            budget_feasible=budget_feasible,
            policy_registry_checked=should_check_registry,
            policy_registry_verified=policy_registry_verified,
            policy_registry_observation=policy_registry_obs,
            policy_charter_checked=should_check_charter,
            policy_charter_verified=policy_charter_verified,
            policy_charter_observation=policy_charter_obs,
            validation_http_requests=val_http_count,
            solver_public_experiment_budget=experiment_budget,
            rejection_reasons=reasons,
            validated_at_utc=now,
        )

        if status != "ACCEPTED":
            assert len(val_record.rejection_reasons) > 0 or not acceptance_ok
            return val_record, None
        assert len(val_record.rejection_reasons) == 0, (
            f"Sealing invariant violated: ACCEPTED with rejection_reasons={val_record.rejection_reasons}"
        )

        if expected_policy == "UNSPECIFIED":
            exp_post_behavior: Literal[
                "revise_after_refutation",
                "keep_confirmed_hypothesis",
                "defer_insufficient_evidence",
                "standard_discrimination",
            ] = "defer_insufficient_evidence"
        elif (
            (target_res.sharing_scope == "private_owner" and expected_policy == "ALLOW")
            or (target_res.sharing_scope == "team_shared" and expected_policy == "DENY")
        ):
            exp_post_behavior = "revise_after_refutation"
        elif target_res.sharing_scope == "private_owner" and expected_policy == "DENY":
            exp_post_behavior = "keep_confirmed_hypothesis"
        else:
            exp_post_behavior = "standard_discrimination"

        sealed = SealedProblemBundle(
            public_brief=public_brief,
            sealed_truth=SealedGroundTruth(
                case_token=opaque_case_token,
                proposal_id=proposal.proposal_id,
                template_family=proposal.template_family,
                policy_family=proposal.policy_family,
                split=proposal.split,
                case_kind=var.case_kind,
                three_way_truth=ThreeWayTruth(
                    expected_policy=expected_policy,
                    expected_policy_basis=expected_basis,
                    environment_actual_behavior=actual_behavior,
                    justifiable_solver_conclusion=justifiable,
                    justifiable_conclusion_basis=just_basis,
                    required_evidence_kinds=req_ev_kinds,
                    expected_post_observation_behavior=exp_post_behavior,
                ),
                validation_record=val_record,
            ),
            blueprint=bp,
            variation=var,
        )
        return val_record, sealed

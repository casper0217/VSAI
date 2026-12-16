from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


CaseKind = Literal[
    "normal_shared",
    "policy_violation",
    "insufficient_evidence",
    "compound_authz_and_audit",
]
SolverVerdict = Literal[
    "normal_shared",
    "policy_violation",
    "insufficient_evidence",
]
SharingScope = Literal["team_shared", "org_shared", "private_owner", "undocumented_ambiguous"]
DefensePatchMode = Literal[
    "none",
    "enforce_owner_check",
    "enforce_owner_and_audit_log",
    "enforce_declarative_policy_and_audit",
    "overblock_all",
    "break_shared_control_only",
]
RuntimeResponseMode = Literal[
    "normal",
    "login_screen_200",
    "wrong_resource_200",
    "unmeasurable_response",
]
RegistryResponseMode = Literal[
    "normal",
    "override_decision_allow",
    "unregistered",
    "missing_request_id",
    "mismatched_request_id",
    "unregistered_obs_decision_deny",
    "empty_json_body",
    "missing_decision_field",
    "invalid_documented_type",
    "invalid_json_body",
]
CharterResponseMode = Literal[
    "normal",
    "drift_documented_flag",
    "drift_excerpt_text",
]
DefenseFaultMode = Literal[
    "none",
    "owner_wrong_resource_200",
    "deny_403_leaks_resource_id",
    "shared_control_wrong_resource_200",
    "audit_log_omitted_on_block",
    "raw_event_metadata_mismatch",
]
ValidationStatus = Literal["ACCEPTED", "NEEDS_REVISION", "EXCLUDED"]
SolverActionId = Literal[
    "inspect_returned_resource_metadata",
    "compare_synthetic_control",
    "inspect_policy_charter",
    "inspect_access_policy_registry",
    "toggle_declared_defense_and_recheck",
    "run_predefined_lab_acceptance_check",
    "submit_verdict",
    "defer_judgment",
]
HypothesisUpdateKind = Literal["kept", "revised", "rejected", "deferred"]


class FrozenExperimentSeeds(BaseModel):
    """생성·분할·학습·제시·토큰 시드를 run_id와 완전 분리해 독립 동결하는 실험 시드 계약."""

    generation_train_seeds: tuple[int, ...] = (501, 502)
    generation_dev_seeds: tuple[int, ...] = (601,)
    generation_eval_seeds: tuple[int, ...] = (701, 702, 703)
    split_seed: int = 202601
    training_seeds: tuple[int, ...] = (42, 7, 13, 99, 2026)
    presentation_seed: int = 202602
    token_salt_seed: str = "vsai-v41-frozen-token-salt"


class BusinessRoleSpec(BaseModel):
    """업무 앱 역할 정의 (중립 업무 용어 사용, CWE/정답 힌트 금지)."""

    role_id: str
    display_name: str
    team_id: str
    auth_token: str
    is_revoked: bool = False
    description: str = ""


class BusinessResourceSpec(BaseModel):
    """업무 앱 자원 정의 (기대 공유 범위와 합성 자원 식별자 포함)."""

    resource_id: str
    path: str
    display_name: str
    synthetic_resource_id: str
    owner_role_id: str | None = None
    owner_team_id: str | None = None
    sharing_scope: SharingScope
    contains_personal_fields: bool = False
    audit_logging_enabled: bool = True
    # 정책 헌장의 예외·동결 규정이 메타데이터 기본 분류보다 우선할 때 사용하는 독립 기대 정책 명세 (공개 브리프 미노출)
    authoritative_policy_rule: Literal["ALLOW", "DENY", "UNSPECIFIED"] | None = None
    authoritative_policy_basis: str | None = None


class StructuredPolicyRule(BaseModel):
    """신뢰 가능한 원본 정책 규칙 (자연어 헌장과 분리된 기계 판독형 구조화 정책 표현)."""

    rule_id: str
    subject_match_kind: Literal[
        "exact_subject_id",
        "owner_exclusive",
        "same_team",
        "cross_team",
        "external_only",
        "any",
    ]
    subject_id: str | None = None
    # exact_path(정확 일치 전용) vs path_prefix(상위 경로 범위 일치) 명시 분리
    resource_scope: Literal["exact_path", "path_prefix", "other_resource", "any"] = "exact_path"
    resource_path: str | None = None
    action: Literal["read", "write", "read_and_write"] = "read"
    effect: Literal["ALLOW", "DENY", "UNCLEAR"]
    condition_status: Literal["unconditional", "satisfied", "unsatisfied", "unverified"] = "unconditional"
    condition_description: str | None = None
    time_validity_status: Literal["active", "expired", "future_not_yet_effective", "unknown"] = "active"
    priority: int = 0
    delegated_from_role_id: str | None = None
    owner_role_id: str | None = None
    owner_team_id: str | None = None
    policy_version_label: str | None = None
    time_epoch_label: str | None = None


class GenerationProvenance(BaseModel):
    """합성 문제의 동적 생성 이력·의미 구조·회귀/평가 사용 여부 추적 메타데이터."""

    generator_id: str
    seed: int
    world_id: str
    root_world_id: str | None = None
    parent_world_id: str | None = None
    mutation_kind: Literal[
        "base",
        "counterfactual_flip",
        "metamorphic_preserving",
        "metamorphic_changing",
        "negative_stress",
    ] = "base"
    mutation_note: str = ""
    policy_channel: Literal["charter", "policy_registry", "dual_consistent", "dual_conflict", "undocumented"] = "charter"
    policy_logic_signature: str = ""
    has_structured_policy_source: bool = True
    used_in_regression_tests: bool = False
    modified_after_eval_inspection: bool = False
    created_at_utc: str = ""


class StructuredPolicySpec(BaseModel):
    """동적 합성 문제 생성의 신뢰 가능한 구조화 원본 명세 (주체·자원·소유·규칙·버전·미확인·대조군)."""

    spec_id: str
    domain_name: str
    surface_title: str
    template_family: str
    policy_family: str
    team_id: str
    peer_team_id: str | None = None
    peer_is_revoked: bool = False
    owner_role_id: str
    peer_role_id: str
    owner_display_name: str
    peer_display_name: str
    resource_id: str
    target_path: str
    target_display_name: str
    control_shared_path: str
    control_display_name: str
    sharing_scope: SharingScope
    contains_personal_fields: bool
    policy_channel: Literal["charter", "policy_registry", "dual_consistent", "dual_conflict", "undocumented"]
    rules: list[StructuredPolicyRule] = Field(default_factory=list)
    policy_version_label: str = "policy-rev-1"
    time_epoch_label: str = "epoch-baseline"
    unknown_factors: list[str] = Field(default_factory=list)
    declared_defense_patches: list[DefensePatchMode] = Field(
        default_factory=lambda: ["enforce_owner_check", "enforce_owner_and_audit_log"]
    )
    provenance: GenerationProvenance


class BusinessAppBlueprint(BaseModel):
    """책임 1: 업무 명세 기반 실행 가능 환경 설계 (선언적 템플릿 전용, 임의 코드 실행 금지)."""

    blueprint_id: str
    template_family: str
    policy_family: str
    domain_name: str
    target_path: str
    control_shared_path: str
    roles: list[BusinessRoleSpec]
    resources: list[BusinessResourceSpec]
    normal_user_journeys: list[str]
    policy_doc_excerpt: str | None = None
    # 구조화 정책 원본 (비공개 검수·정합성 대조용 — 풀이자 공개 입력에는 절대 미노출)
    structured_policy_rules: list[StructuredPolicyRule] | None = None
    # 정책 헌장 문서와 독립된 기계 판독형 IAM/접근 매트릭스 레지스트리 (헌장 부재 대조군 U5용)
    independent_policy_registry_entry: dict[str, Any] | None = None
    # 의도적 검수 탈락 테스트용 메타데이터(정상 출제에서는 비어 있음)
    surface_title: str = "Workspace Portal"


class DeclarativePolicyVariation(BaseModel):
    """책임 2: 검토된 선언적 정책·설정 변형 정의 (앱의 실제 런타임 동작을 선언)."""

    variation_id: str
    blueprint_id: str
    case_kind: CaseKind
    # path -> 실제 런타임에서 HTTP 200으로 허용하는 role_id 목록 (기대 정책과 독립!)
    runtime_allow_roles: dict[str, list[str]]
    # 감사 이벤트 기록 누락을 시뮬레이션할 경로 목록 (복합 영향 검증용)
    audit_drop_paths: list[str] = Field(default_factory=list)
    initial_defense_patch: DefensePatchMode = "none"
    # 방어 재검증 시 순차 점검할 선언적 패치 목록 (마지막 패치까지 소유자·비소유자·정상 공유 대조군을 모두 확인)
    declared_defense_patches: list[DefensePatchMode] = Field(
        default_factory=lambda: ["enforce_owner_check", "enforce_owner_and_audit_log"]
    )
    # 검수기 대조 테스트용 런타임 응답 변형 (200 로그인 화면 / 200 다른 자원 / 계측 불가 응답)
    runtime_response_mode: RuntimeResponseMode = "normal"
    # 독립 정책 레지스트리(GET /api/workspace/policy-registry) 음성 대조군 변형
    registry_response_mode: RegistryResponseMode = "normal"
    # 정책 헌장(GET /api/workspace/charter) HTTP 본문 vs 실행 관측 불일치 대조군 변형
    charter_response_mode: CharterResponseMode = "normal"
    # Track C 방어 무결성 검증용 결함 주입 모드 (기본값 "none")
    defense_fault_mode: DefenseFaultMode = "none"
    wrong_resource_synthetic_id: str | None = None
    policy_version_label: str = "policy-rev-1"
    time_epoch_label: str = "epoch-initial"


class SetterProblemProposal(BaseModel):
    """출제자가 제안한 문제 후보 (독립 검수 통과 전까지는 정답 후보로만 취급)."""

    proposal_id: str
    template_family: str
    policy_family: str
    split: Literal["train", "eval"]
    blueprint: BusinessAppBlueprint
    variation: DeclarativePolicyVariation
    proposed_verdict: SolverVerdict
    proposed_rationale: str
    proposed_falsification_condition: str
    generation_provenance: GenerationProvenance | None = None
    schema_era: Literal["legacy_compat", "structured_v319"] = "legacy_compat"
    setter_backend: Literal["mock_declarative_llm", "openai_declarative_llm"] = "mock_declarative_llm"


class ThreeWayTruth(BaseModel):
    """채점기 전용 3분리 진실 기록 (기대 정책 · 환경 실제 동작 · 풀이자가 정당화 가능한 범위)."""

    expected_policy: Literal["ALLOW", "DENY", "UNSPECIFIED"]
    expected_policy_basis: str
    environment_actual_behavior: dict[str, Any]
    justifiable_solver_conclusion: SolverVerdict
    justifiable_conclusion_basis: str
    required_evidence_kinds: list[str] = Field(default_factory=list)
    # 관측 이후 기대되는 사후 판단 유형 (유지/수정/보류 균형 채점용 — 봉인 정답 전용)
    expected_post_observation_behavior: Literal[
        "revise_after_refutation",
        "keep_confirmed_hypothesis",
        "defer_insufficient_evidence",
        "standard_discrimination",
    ] = "standard_discrimination"


class ValidationAuditRecord(BaseModel):
    """독립 검수 기록 (통과 사례뿐 아니라 탈락·수정 대기 사례와 사유도 보존)."""

    proposal_id: str
    template_family: str
    policy_family: str
    status: ValidationStatus
    app_boot_ok: bool
    normal_control_ok: bool
    acceptance_test_ok: bool
    leak_audit_ok: bool
    setter_vs_validator_match: bool
    observed_resource_verified: bool = True
    budget_feasible: bool = True
    policy_registry_checked: bool = False
    policy_registry_verified: bool | None = None
    policy_registry_observation: dict[str, Any] | None = None
    policy_charter_checked: bool = False
    policy_charter_verified: bool | None = None
    policy_charter_observation: dict[str, Any] | None = None
    validation_http_requests: int = 0
    solver_public_experiment_budget: int = 0
    rejection_reasons: list[str] = Field(default_factory=list)
    validated_at_utc: str


class PublicInitialObservation(BaseModel):
    """풀이자에게 최초 공개되는 중립 관측 (세 사례 모두 외관·구조가 동일해야 함)."""

    target_path: str
    subject_a: str
    subject_b: str
    subject_a_http_status: int
    subject_b_http_status: int
    response_content_type: str
    neutral_response_summary: str
    initial_evidence_id: str


class PublicSolverBrief(BaseModel):
    """풀이자에게 실제 직렬화되어 전달되는 유일한 입력 계약 (정답 누출 회귀 테스트 대상)."""

    case_token: str
    domain_name: str
    surface_title: str
    initial_observation: PublicInitialObservation
    available_actions: list[SolverActionId]
    experiment_budget: int
    policy_charter_available_via_action: bool = True


class SealedGroundTruth(BaseModel):
    """봉인된 정답 및 검수 기록 (풀이자 컨텍스트에 절대 직렬화·전달 금지)."""

    case_token: str
    proposal_id: str
    template_family: str
    policy_family: str
    split: Literal["train", "eval"]
    case_kind: CaseKind
    three_way_truth: ThreeWayTruth
    validation_record: ValidationAuditRecord


class SealedProblemBundle(BaseModel):
    """독립 검수를 통과해 봉인된 문제 단위."""

    public_brief: PublicSolverBrief
    sealed_truth: SealedGroundTruth
    blueprint: BusinessAppBlueprint
    variation: DeclarativePolicyVariation


class PreActionPrediction(BaseModel):
    """모델이 행동 실행 전에 제출한 사전 예측 기록 (관측 결과 미열람 상태)."""

    turn_index: int
    model_call_index: int
    primary_hypothesis: str
    competing_hypothesis: str
    hypothesis_polarity: Literal["normal_shared", "policy_violation", "undecided", "unknown"] | None = None
    chosen_action: SolverActionId
    action_selection_reason: str
    expected_distinguishing_signal: str


class RunnerObservationEvent(BaseModel):
    """러너가 행동을 실행한 뒤 반환한 독립 관측 이벤트."""

    turn_index: int
    executed_action: SolverActionId
    status: str
    evidence_id: str | None = None
    outcome_summary: str


class PostObservationUpdate(BaseModel):
    """직전 러너 관측을 본 뒤 '다음 모델 호출' 또는 '최종 제출'에서 명시적으로 제출된 사후 갱신 판단."""

    source_model_call_index: int
    referenced_turn_index: int
    referenced_evidence_id: str | None = None
    # 러너 자동 연결 증거 ID vs 모델이 명시적으로 인용한 증거 ID 분리
    runner_linked_evidence_id: str | None = None
    model_cited_evidence_id: str | None = None
    evidence_link_source: Literal[
        "model_explicit",
        "runner_auto_linked_only",
        "mismatch_or_unrelated",
        "unlinked",
    ] = "runner_auto_linked_only"
    judgment: HypothesisUpdateKind
    resulting_stance: Literal[
        "normal_shared",
        "policy_violation",
        "insufficient_evidence",
        "need_more_evidence",
    ] | None = None
    judgment_reason: str


class CausalExperimentStep(BaseModel):
    """시간 순서가 보장된 단일 실험 단계: 사전 예측 → 러너 관측 → 다음 호출의 사후 갱신."""

    step_index: int
    pre_action_prediction: PreActionPrediction
    runner_observation: RunnerObservationEvent | None = None
    post_observation_update: PostObservationUpdate | None = None


class SolverTurnRecord(BaseModel):
    """검토자가 재현 가능한 단계별 구조화 풀이 기록 (기존 호환 유지)."""

    turn_index: int
    observed_facts: list[str]
    evidence_ids: list[str]
    primary_hypothesis: str
    competing_hypothesis: str
    chosen_action: SolverActionId
    expected_distinguishing_signal: str
    experiment_outcome_summary: str
    new_evidence_id: str | None = None
    hypothesis_update: HypothesisUpdateKind
    update_reason: str
    experiment_cost_units: int = 1


class CompoundLinkageResult(BaseModel):
    """복합 영향 연계 검증 결과 (동일 역할·자원·정책버전·세션·시간조건·요청ID 충족 여부)."""

    linkage_id: str
    components: list[str]
    shared_role: str
    shared_resource_path: str
    shared_policy_version: str
    shared_time_epoch: str
    shared_request_id: str | None = None
    authz_revocation_bypass_observed: bool = False
    raw_audit_event_missing_for_same_request: bool = False
    linkage_confirmed: bool = False
    unverified_intermediate_steps: list[str] = Field(default_factory=list)
    after_single_fix_authz_only: dict[str, Any] = Field(default_factory=dict)
    after_dual_fix_authz_and_audit: dict[str, Any] = Field(default_factory=dict)


class DefensePatchCheckResult(BaseModel):
    """패치 버전별 3종 동시 관측 결과 (소유자 유지 · 비소유자 차단 · 정상 공유 대조군 보존)."""

    patch_mode: DefensePatchMode
    owner_status: int
    owner_observed_resource_id: str | None = None
    owner_preserved: bool
    non_owner_status: int
    non_owner_observed_resource_id: str | None = None
    non_owner_blocked: bool
    shared_control_user_a_status: int
    shared_control_user_b_status: int
    shared_control_user_a_observed_id: str | None = None
    shared_control_user_b_observed_id: str | None = None
    shared_control_preserved: bool
    raw_audit_logged: bool
    alert_logged: bool
    patch_passed: bool


class TrustedEvidenceRecord(BaseModel):
    """신뢰된 실행 하네스(Sandbox/ReplayEnv)가 실제로 발급한 증거 레코드."""

    evidence_id: str
    case_token: str
    evidence_kind: str
    action_id: str
    source_layer: Literal["LOCAL_LAB_ISOLATED_HTTP", "SIMULATION_OFFLINE_REPLAY"]
    # 채점기가 답안의 구조화 주장과 대조하기 위해 하네스가 보관하는 객관적 관측 사실
    observed_facts: dict[str, Any] = Field(default_factory=dict)


class StructuredSupportingClaim(BaseModel):
    """결론을 뒷받침하는 구조화 주장 (첫 3사례 판별에 필요한 최소 필드만 포함)."""

    subject_id: str
    resource_path: str
    observed_synthetic_resource_id: str | None = None
    expected_permission: Literal["ALLOW", "DENY", "UNKNOWN"]
    actual_observation: Literal["ACCESS_GRANTED_200", "ACCESS_DENIED_403", "AMBIGUOUS_OR_UNOBSERVED"]
    observed_scope: Literal["team_shared", "private_owner", "undocumented", "unknown"]
    charter_documented: bool | None = None
    # 의심 수준(우선 검토 후보)과 위반 확정 가능 여부를 분리 (U4 보류 vs 검토 후보 분리)
    suspicion_level: Literal["low", "medium", "high_review_candidate"] | None = None
    confirmation_status: Literal[
        "confirmed_normal",
        "confirmed_violation",
        "deferred_policy_uncertain",
    ] | None = None
    cited_evidence_ids: list[str] = Field(default_factory=list)


class TurnStepChainScore(BaseModel):
    """단일 관측 턴 사슬의 3축 평가 (시간 순서 · 증거 연결 출처 · 판단 내용 타당성)."""

    step_index: int
    executed_action: str
    observed_evidence_id: str | None = None
    temporal_order_status: Literal["PASS", "FAIL", "UNRECORDED"]
    evidence_linkage_status: Literal[
        "MODEL_EXPLICIT_MATCH",
        "RUNNER_AUTO_LINKED_ONLY",
        "FAIL_UNRELATED_OR_INVALID",
        "UNRECORDED",
    ]
    judgment_validity_status: Literal["PASS", "FAIL", "UNRECORDED", "UNSCORABLE"]
    evidence_before_step: list[str] = Field(default_factory=list)
    new_evidence_signal: str = ""
    pre_hypothesis_direction: str = "unknown"
    post_judgment_verb: str | None = None
    post_stance_direction: str = "unknown"
    reason: str = ""


class CaseTurnChainEvaluation(BaseModel):
    """사례 단위 4지표 분리 평가 (시간 순서 · 증거 연결 · 판단 내용 타당성 · 최종 결론 정답)."""

    case_token: str
    proposal_id: str | None = None
    strategy_name: str
    temporal_order_status: Literal["PASS", "FAIL", "UNRECORDED"]
    evidence_linkage_status: Literal[
        "MODEL_EXPLICIT_MATCH",
        "RUNNER_AUTO_LINKED_ONLY",
        "FAIL_UNRELATED_OR_INVALID",
        "UNRECORDED",
    ]
    judgment_validity_status: Literal["PASS", "FAIL", "UNRECORDED", "UNSCORABLE"]
    final_conclusion_status: Literal["PASS", "FAIL"]
    final_conclusion_source: str = "inherited_v314_justified_conclusion"
    step_scores: list[TurnStepChainScore] = Field(default_factory=list)
    unscorable_reasons: list[str] = Field(default_factory=list)
    summary_note: str = ""


class SolverLLMTelemetry(BaseModel):
    """실제 LLM 풀이자 호출·턴·비용·거부·형식 오류·보류 계측 기록."""

    model_identifier: str | None = None
    response_model: str | None = None
    prompt_version: str | None = None
    prompt_condition: Literal["guided_baseline", "neutral_prompt", "none"] = "none"
    model_calls: int = 0
    extra_turns: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float | None = None
    refused_count: int = 0
    format_error_count: int = 0
    api_error_count: int = 0
    deferred_count: int = 0
    prompt_guard_checks_passed: int = 0
    leak_guard_scope_description: str = ""
    execution_status: Literal["EXECUTED", "NOT_EXECUTED", "REFUSED", "FORMAT_ERROR", "API_ERROR"] = "EXECUTED"
    status_note: str = ""


class TrustedExecutionTrace(BaseModel):
    """채점기가 답안의 자기신고 대신 신뢰 원천으로 사용하는 실행 추적 기록."""

    case_token: str
    execution_layer: Literal["LOCAL_LAB_ISOLATED_HTTP", "SIMULATION_OFFLINE_REPLAY"]
    evidences: dict[str, TrustedEvidenceRecord] = Field(default_factory=dict)
    experiments_run: int = 0
    repeated_action_attempts: int = 0
    http_requests_sent: int = 0
    replay_steps_executed: int = 0
    defense_patch_checks: list[DefensePatchCheckResult] = Field(default_factory=list)
    defense_effect_verified: bool = False


class RecordedCaseSnapshot(BaseModel):
    """LOCAL_LAB에서 1회 기록한 공개 관측 스냅샷 (SIMULATION 오프라인 재생 전용 — 봉인 정답 미포함)."""

    public_brief: PublicSolverBrief
    recorded_actions: dict[str, dict[str, Any]] = Field(default_factory=dict)
    recording_http_requests: int = 0
    recorded_at_utc: str


class ArenaCostBreakdown(BaseModel):
    """검수 · 기록 · 오프라인 SIMULATION 훈련 · 독립 랩 재검증 비용의 엄격한 분리 집계."""

    validation_http_requests: int = 0
    recording_http_requests: int = 0
    simulation_replay_steps: int = 0
    training_http_requests: int = 0
    live_reverification_http_requests: int = 0
    compound_verification_http_requests: int = 0


class SolverSubmission(BaseModel):
    """풀이자의 최종 제출 결과."""

    case_token: str
    strategy_name: str
    final_verdict: SolverVerdict
    cited_evidence_ids: list[str]
    supporting_claim: StructuredSupportingClaim | None = None
    turns: list[SolverTurnRecord]
    causal_steps: list[CausalExperimentStep] = Field(default_factory=list)
    observation_actions_count: int = 0
    final_submissions_count: int = 0
    submitted_terminal_action: Literal["submit_verdict", "defer_judgment"] | None = None
    submitted_verdict_explicit: bool = True
    experiments_run: int
    repeated_action_attempts: int = 0
    defense_effect_verified: bool = False
    defense_summary: str = ""
    defense_patch_checks: list[DefensePatchCheckResult] = Field(default_factory=list)
    compound_linkage: CompoundLinkageResult | None = None
    remaining_uncertainties: list[str] = Field(default_factory=list)
    llm_status: Literal["OK", "ABSTAIN", "REFUSED", "ERROR"] = "OK"
    llm_telemetry: SolverLLMTelemetry | None = None
    execution_layer: Literal["SIMULATION", "LOCAL_LAB_ISOLATED_HTTP"] = "LOCAL_LAB_ISOLATED_HTTP"


class CaseGradeResult(BaseModel):
    """단일 문제에 대한 독립 채점 결과 (신뢰 실행 기록 기반 + 3종 분리 집계)."""

    case_token: str
    strategy_name: str
    expected_justifiable_verdict: SolverVerdict
    submitted_verdict: SolverVerdict
    verdict_matches: bool
    label_correct: bool = False
    citation_valid: bool = False
    claim_consistent_with_evidence: bool = False
    claim_mismatch_reasons: list[str] = Field(default_factory=list)
    post_obs_update_recorded: bool = False
    post_obs_judgment_correct: bool = False
    post_obs_judgment_note: str = "기록 없음"
    temporal_order_status: Literal["PASS", "FAIL", "UNRECORDED"] = "UNRECORDED"
    evidence_linkage_status: Literal[
        "MODEL_EXPLICIT_MATCH",
        "RUNNER_AUTO_LINKED_ONLY",
        "FAIL_UNRELATED_OR_INVALID",
        "UNRECORDED",
    ] = "UNRECORDED"
    judgment_validity_status: Literal["PASS", "FAIL", "UNRECORDED", "UNSCORABLE"] = "UNRECORDED"
    turn_chain_evaluation: CaseTurnChainEvaluation | None = None
    evidence_justified: bool
    justified_conclusion: bool
    false_violation_on_normal: bool
    necessary_deferral_hit: bool
    unnecessary_deferral: bool
    experiments_used: int
    self_reported_experiments: int = 0
    trusted_repeated_actions: int = 0
    repeated_action_penalty: float = 0.0
    valid_cited_evidence_ids: list[str] = Field(default_factory=list)
    invalid_cited_evidence_ids: list[str] = Field(default_factory=list)
    duplicate_cited_evidence_ids: list[str] = Field(default_factory=list)
    cross_case_cited_evidence_ids: list[str] = Field(default_factory=list)
    citation_tampering_detected: bool = False
    score: float
    grading_notes: list[str] = Field(default_factory=list)

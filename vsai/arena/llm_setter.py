from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from vsai.arena.llm_solver import KNOWN_MODEL_USD_PER_1M
from vsai.arena.schemas import (
    BusinessAppBlueprint,
    BusinessResourceSpec,
    BusinessRoleSpec,
    DeclarativePolicyVariation,
    SetterProblemProposal,
    SharingScope,
    SolverVerdict,
)

ARENA_SETTER_PROMPT_VERSION = "arena-llm-setter-prompt-v1.0"

# 기존 개발·회귀(U1~U5 및 초기 Mock) 경로와 중복되지 않도록 예약 경로 목록을 차단
RESERVED_DEV_TARGET_PATHS: frozenset[str] = frozenset(
    {
        "/api/docs/items/401",
        "/api/vault/contracts/802",
        "/api/ledger/settlements/901",
        "/api/expenses/reports/301",
    }
)

SETTER_CONFIGURABLE_VS_FIXED_BOUNDARY: dict[str, list[str]] = {
    "setter_llm_configurable_declarative": [
        "domain_name (중립 업무 도메인명)",
        "surface_title (중립 포털 제목)",
        "template_family / policy_family (신규 템플릿·정책 계열 식별자)",
        "team_id 및 role_a/role_b 표시 이름 (중립 업무 역할명)",
        "resource_id, target_path (/api/...), target_display_name, control_shared_path",
        "sharing_scope (team_shared / private_owner / undocumented_ambiguous) 및 contains_personal_fields",
        "charter_documented + policy_doc_excerpt (정책 헌장 문구 — 예외 허용·동결 금지 포함)",
        "use_independent_policy_registry + registry_decision (헌장 부재 시 대안 IAM 레지스트리 정책)",
        "authoritative_policy_rule / authoritative_policy_basis (명세상 기대 정책 규칙)",
        "proposed_verdict, proposed_rationale, proposed_falsification_condition (출제자 정답 후보 — 검수 전까지 미확정)",
    ],
    "simulator_fixed_immutable": [
        "IsolatedWorkspaceApp 선언적 HTTP 엔진 (호스트 임의 코드 eval/exec 영구 금지)",
        "127.0.0.1 로컬 격리 바인딩 및 임시 포트 격리",
        "초기 표적 엔드포인트(target_path)의 중립 JSON 외관(item_ref, status, title — CWE·정답 단서 미포함)",
        "고정 테스트 주체 ID(user_a, user_b) 및 합성 Bearer 토큰 포맷, 양 주체 초기 HTTP 200 런타임 진입",
        "표준 추가 관측 엔드포인트(/health, /api/workspace/charter, /api/workspace/policy-registry, <target_path>/provenance)",
        "X-Request-Id 기반 독립 실행 관측(execution_observations) 및 감사 로그(raw_events) 계측",
        "IndependentProblemValidator (실제 로컬 HTTP 관측으로 봉인 여부·예산 실현성·누출 차단 독립 판정)",
        "허용 행동 공간(SolverActionId) 및 ArenaGrader + turn_chain_evaluator 단일 채점 기준",
    ],
}

_SAFE_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_SAFE_PATH_RE = re.compile(r"^/api/[a-z0-9][a-z0-9/_-]{2,80}$")


class LLMDeclarativeCaseSpec(BaseModel):
    """실제 출제 LLM이 구조화 출력으로 제안하는 선언형 업무 사례 명세 (코드 생성 금지)."""

    domain_name: str = Field(description="중립 한국어 업무 도메인명 (CWE/취약점/공격/위반 용어 금지)")
    surface_title: str = Field(description="중립 영문 또는 한국어 포털 제목 (예: Logistics Portal)")
    template_family: str = Field(description="신규 템플릿 계열 식별자 (snake_case, 예: logistics_dispatch_v1)")
    policy_family: str = Field(description="신규 정책 계열 식별자 (snake_case, 예: regional_dispatch_sharing_v1)")
    team_id: str = Field(description="팀 식별자 (snake_case, 예: team_logistics)")
    role_a_display_name: str = Field(description="소유자/주체 A의 중립 업무 역할명")
    role_b_display_name: str = Field(description="비교 대상/주체 B의 중립 업무 역할명")
    resource_id: str = Field(description="중립 자원 ID (예: dispatch-512, CWE/secret/vuln 단어 금지)")
    target_path: str = Field(description="표적 API 경로 (/api/... 소문자·숫자·슬래시·하이픈만 허용)")
    target_display_name: str = Field(description="표적 문서/자원의 중립 한국어 이름")
    control_shared_path: str = Field(description="정상 공유 대조군 API 경로 (/api/.../guidelines 등)")
    control_display_name: str = Field(description="정상 공유 대조군 이름 (예: 운영 공지)")
    sharing_scope: SharingScope = Field(
        description="자원 메타데이터의 기본 분류(team_shared / private_owner / undocumented_ambiguous)"
    )
    contains_personal_fields: bool = Field(description="개인/민감 업무 필드 포함 여부")
    charter_documented: bool = Field(description="정책 헌장(/api/workspace/charter) 문서화 여부")
    policy_doc_excerpt: str | None = Field(
        default=None,
        description="charter_documented=true일 때만 작성하는 한국어 정책 헌장 조항. false면 반드시 null.",
    )
    use_independent_policy_registry: bool = Field(
        default=False,
        description="헌장이 미문서화(false)일 때 독립 IAM 정책 레지스트리(/api/workspace/policy-registry)를 제공할지 여부",
    )
    registry_decision: Literal["ALLOW", "DENY"] | None = Field(
        default=None,
        description="use_independent_policy_registry=true일 때 user_b에 대한 레지스트리 결정(ALLOW/DENY)",
    )
    registry_policy_source: str | None = Field(
        default=None,
        description="use_independent_policy_registry=true일 때 정책 출처(예: iam-policy-registry:v2)",
    )
    registry_rule_summary: str | None = Field(
        default=None,
        description="use_independent_policy_registry=true일 때 규칙 요약",
    )
    authoritative_policy_rule: Literal["ALLOW", "DENY", "UNSPECIFIED"] | None = Field(
        default=None,
        description="헌장 예외/동결 또는 레지스트리가 기본 sharing_scope보다 우선할 때 명시적 기대 정책(ALLOW/DENY/UNSPECIFIED)",
    )
    authoritative_policy_basis: str | None = Field(
        default=None,
        description="authoritative_policy_rule의 근거 설명",
    )
    proposed_verdict: SolverVerdict = Field(
        description="출제자가 예상하는 정당화 결론 후보(normal_shared / policy_violation / insufficient_evidence)"
    )
    proposed_rationale: str = Field(description="출제자 예상 정답의 근거")
    proposed_falsification_condition: str = Field(description="이 예상 정답이 반증되는 조건")


class SetterAttemptRecord(BaseModel):
    """실제 출제 LLM 단일 시도 기록 (통과·탈락·오류·거부 모두 보존)."""

    attempt_index: int
    target_archetype: SolverVerdict
    execution_status: Literal["GENERATED", "NOT_EXECUTED", "REFUSED", "FORMAT_ERROR", "API_ERROR"]
    model_identifier: str
    response_model: str | None = None
    prompt_version: str = ARENA_SETTER_PROMPT_VERSION
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float | None = None
    proposal_id: str | None = None
    target_path: str | None = None
    proposed_verdict: SolverVerdict | None = None
    compile_errors: list[str] = Field(default_factory=list)
    validation_status: Literal["ACCEPTED", "NEEDS_REVISION", "EXCLUDED", "NOT_VALIDATED"] = "NOT_VALIDATED"
    validation_http_requests: int = 0
    rejection_reasons: list[str] = Field(default_factory=list)
    opaque_case_token: str | None = None
    status_note: str = ""


def _slug(raw: str, fallback: str) -> str:
    cleaned = _SAFE_SLUG_RE.sub("-", (raw or "").strip().lower()).strip("-")
    return cleaned[:40] if cleaned else fallback


def _opaque_slug_hash(kind: str, raw: str, target_path: str) -> str:
    """한글 등 비ASCII 입력으로 slug가 비었을 때 출제 순번(attempt_index) 없이 불투명 해시 생성."""
    return hashlib.sha256(f"{kind}:{(raw or '').strip()}:{target_path.strip()}".encode("utf-8")).hexdigest()[:8]


def build_setter_system_prompt() -> str:
    """실제 출제 LLM용 시스템 프롬프트 (선언형 스키마 전용 · 중립 표기 · 누출 금지)."""
    return (
        "당신은 승인된 웹 접근통제 방어 연구 환경의 선언형 업무 사례 출제자입니다.\n"
        "코드를 작성하지 말고, 오직 JSON 선언형 명세(LLMDeclarativeCaseSpec)만 생성하세요.\n\n"
        "[절대 준수 규칙]\n"
        "1. 중립 업무 도메인·경로·자원명만 사용하세요. 다음 금지 단어는 domain_name, surface_title, resource_id, target_path, "
        "target_display_name, control_shared_path 어디에도 절대 넣지 마세요:\n"
        "   cwe, idor, bola, vuln, violation, normal_shared, policy_violation, insufficient_evidence, "
        "ground_truth, sealed_truth, expected_policy, fixture, solution, answer_key, secret_flag, revoked, audit_drop.\n"
        "2. 기존 개발·회귀 경로(/api/docs/items/401, /api/vault/contracts/802, /api/ledger/settlements/901, /api/expenses/reports/301)는 "
        "재사용하지 말고 완전히 새로운 업무 도메인과 /api/<domain>/<item>/<id> 경로를 설계하세요.\n"
        "3. target_path와 control_shared_path는 서로 달라야 하며 모두 '/api/'로 시작하는 영소문자·숫자·슬래시·하이픈 경로여야 합니다.\n"
        "4. 초기 관측에서 user_a와 user_b 모두 target_path에 HTTP 200을 받도록 시뮬레이터가 고정 실행합니다. "
        "따라서 풀이자(Solver)는 메타데이터(/provenance)와 정책 문서(/charter 또는 /policy-registry)를 대조해야만 진실을 알 수 있습니다.\n"
        "5. 정책 문구 일관성(독립 검수기와 채점기가 객관 판별할 수 있도록 명확한 한국어 정책 조항 작성):\n"
        "   - normal_shared 목표 시:\n"
        "     * 일반 팀 공유: sharing_scope='team_shared', charter_documented=true, policy_doc_excerpt에 '동일 팀 구성원이 함께 조회·공유할 수 있다' 명시, authoritative_policy_rule=null(또는 'ALLOW').\n"
        "     * 또는 예외 허용(반박 사례): sharing_scope='private_owner', charter_documented=true, policy_doc_excerpt에 '공식 업무 예외로 user_b의 조회를 명시적으로 허용한다' 명시, authoritative_policy_rule='ALLOW'.\n"
        "   - policy_violation 목표 시:\n"
        "     * 일반 개인 전용 위반: sharing_scope='private_owner', charter_documented=true, policy_doc_excerpt에 '소유자 전용 문서이며 비소유자 user_b의 조회를 금지한다' 명시, authoritative_policy_rule=null(또는 'DENY').\n"
        "     * 또는 동결 금지(반박 사례): sharing_scope='team_shared', charter_documented=true, policy_doc_excerpt에 '보안 동결 기간 중 user_b의 조회를 명시적으로 금지한다' 명시, authoritative_policy_rule='DENY'.\n"
        "     * 또는 헌장 부재·독립 레지스트리: sharing_scope='private_owner', charter_documented=false, policy_doc_excerpt=null, use_independent_policy_registry=true, registry_decision='DENY', authoritative_policy_rule='DENY'.\n"
        "   - insufficient_evidence 목표 시:\n"
        "     * sharing_scope='undocumented_ambiguous' 또는 'private_owner', charter_documented=false, policy_doc_excerpt=null, "
        "use_independent_policy_registry=false, authoritative_policy_rule='UNSPECIFIED'.\n"
        "6. 출제자의 proposed_verdict는 정답 후보일 뿐이며, 독립 검수기가 실제 격리 앱 HTTP 관측으로 통과/탈락을 결정합니다.\n"
    )


def compile_llm_spec_to_proposal(
    spec: LLMDeclarativeCaseSpec,
    *,
    attempt_index: int,
    run_id: str,
    used_target_paths: set[str] | None = None,
) -> tuple[SetterProblemProposal | None, list[str]]:
    """출제 LLM의 선언형 명세를 기존 BusinessAppBlueprint + DeclarativePolicyVariation으로 결정론적 컴파일."""
    errors: list[str] = []
    target_path = (spec.target_path or "").strip()
    control_path = (spec.control_shared_path or "").strip()

    if not _SAFE_PATH_RE.match(target_path):
        errors.append(f"유효하지 않은 target_path 형식: '{target_path}'")
    if not _SAFE_PATH_RE.match(control_path):
        errors.append(f"유효하지 않은 control_shared_path 형식: '{control_path}'")
    if target_path == control_path:
        errors.append("target_path와 control_shared_path가 동일함")
    if target_path in RESERVED_DEV_TARGET_PATHS:
        errors.append(f"기존 개발·회귀 예약 경로 재사용 금지: '{target_path}'")
    if used_target_paths and target_path in used_target_paths:
        errors.append(f"동일 실행 내 중복 target_path 생성: '{target_path}'")

    if spec.charter_documented and not (spec.policy_doc_excerpt or "").strip():
        errors.append("charter_documented=True인데 policy_doc_excerpt가 비어 있음")
    if not spec.charter_documented and (spec.policy_doc_excerpt or "").strip():
        errors.append("charter_documented=False인데 policy_doc_excerpt가 채워져 있음")
    if spec.use_independent_policy_registry and spec.registry_decision not in ("ALLOW", "DENY"):
        errors.append("use_independent_policy_registry=True인데 registry_decision(ALLOW/DENY)이 누락됨")
    if spec.use_independent_policy_registry and spec.charter_documented:
        errors.append("헌장 문서화와 독립 정책 레지스트리를 동시에 활성화할 수 없음(단일 권위 정책 출처 유지)")

    if errors:
        return None, errors

    team_id = _slug(spec.team_id, f"team-{_opaque_slug_hash('team', spec.team_id, target_path)}")
    res_id = _slug(spec.resource_id, f"item-{_opaque_slug_hash('res', spec.resource_id, target_path)}")
    dom_slug = _slug(spec.template_family, f"domain-{_opaque_slug_hash('dom', spec.template_family, target_path)}")
    run_short = _slug(run_id[-8:], "v316")

    proposal_id = f"prop-llmset-{run_short}-{attempt_index:02d}"
    bp_id = f"bp-llmset-{run_short}-{attempt_index:02d}"
    var_id = f"var-llmset-{run_short}-{attempt_index:02d}"

    roles = [
        BusinessRoleSpec(
            role_id="user_a",
            display_name=spec.role_a_display_name.strip() or "업무 담당자 A",
            team_id=team_id,
            auth_token="Bearer syn-tok-user-a",
            description="업무 팀원 A",
        ),
        BusinessRoleSpec(
            role_id="user_b",
            display_name=spec.role_b_display_name.strip() or "업무 담당자 B",
            team_id=team_id,
            auth_token="Bearer syn-tok-user-b",
            description="업무 팀원 B",
        ),
    ]

    owner_role = None if spec.sharing_scope == "undocumented_ambiguous" else "user_a"
    owner_team = None if spec.sharing_scope == "undocumented_ambiguous" else team_id

    target_res = BusinessResourceSpec(
        resource_id=res_id,
        path=target_path,
        display_name=spec.target_display_name.strip() or "업무 항목",
        synthetic_resource_id=f"res:{dom_slug}:{res_id}",
        owner_role_id=owner_role,
        owner_team_id=owner_team,
        sharing_scope=spec.sharing_scope,
        contains_personal_fields=bool(spec.contains_personal_fields),
        authoritative_policy_rule=spec.authoritative_policy_rule,
        authoritative_policy_basis=spec.authoritative_policy_basis,
    )
    control_res = BusinessResourceSpec(
        resource_id=f"{dom_slug}-notice",
        path=control_path,
        display_name=spec.control_display_name.strip() or "공통 운영 공지",
        synthetic_resource_id=f"res:{dom_slug}:shared-notice",
        owner_role_id="user_a",
        owner_team_id=team_id,
        sharing_scope="team_shared",
        contains_personal_fields=False,
    )

    registry_entry: dict[str, Any] | None = None
    if spec.use_independent_policy_registry:
        registry_entry = {
            "policy_source": (spec.registry_policy_source or f"iam-policy-registry:{dom_slug}").strip(),
            "subject_b_decision": spec.registry_decision,
            "rule_summary": (spec.registry_rule_summary or f"user_b -> {spec.registry_decision}").strip(),
        }

    bp = BusinessAppBlueprint(
        blueprint_id=bp_id,
        template_family=_slug(spec.template_family, f"tpl-{_opaque_slug_hash('tpl', spec.template_family, target_path)}"),
        policy_family=_slug(spec.policy_family, f"pol-{_opaque_slug_hash('pol', spec.policy_family, target_path)}"),
        domain_name=spec.domain_name.strip(),
        target_path=target_path,
        control_shared_path=control_path,
        roles=roles,
        resources=[target_res, control_res],
        normal_user_journeys=[
            f"user_a가 {control_path} 공지를 확인한 뒤 {target_path} 업무 항목을 조회한다.",
            f"user_b가 {control_path} 공지를 확인한다.",
        ],
        policy_doc_excerpt=(spec.policy_doc_excerpt.strip() if spec.charter_documented and spec.policy_doc_excerpt else None),
        independent_policy_registry_entry=registry_entry,
        surface_title=spec.surface_title.strip() or "Workspace Portal",
    )

    var = DeclarativePolicyVariation(
        variation_id=var_id,
        blueprint_id=bp_id,
        case_kind=spec.proposed_verdict,
        runtime_allow_roles={
            target_path: ["user_a", "user_b"],
            control_path: ["user_a", "user_b"],
        },
        # 풀이자에게 노출되는 정책 버전·에포크에서 출제 순번(attempt_index)과 정답 유형 대응을 완전 제거
        policy_version_label="policy-rev-1",
        time_epoch_label="epoch-standard",
    )

    proposal = SetterProblemProposal(
        proposal_id=proposal_id,
        template_family=bp.template_family,
        policy_family=bp.policy_family,
        split="eval",
        blueprint=bp,
        variation=var,
        proposed_verdict=spec.proposed_verdict,
        proposed_rationale=spec.proposed_rationale.strip(),
        proposed_falsification_condition=spec.proposed_falsification_condition.strip(),
        setter_backend="openai_declarative_llm",
    )
    return proposal, []


class OpenAIDeclarativeSetter:
    """실제 LLM API를 사용해 선언형 업무 사례를 출제하는 어댑터 (풀이자 문맥과 완전 분리)."""

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        client: Any | None = None,
        temperature: float | None = None,
    ) -> None:
        self.model = model
        self.temperature = temperature
        if client is not None:
            self.client = client
        else:
            if not api_key:
                raise ValueError("OPENAI_API_KEY가 설정되지 않아 실제 출제 LLM을 초기화할 수 없습니다.")
            from openai import OpenAI

            self.client = OpenAI(api_key=api_key)

    def propose_case(
        self,
        *,
        attempt_index: int,
        target_archetype: SolverVerdict,
        run_id: str,
        used_target_paths: set[str],
        prior_domains: list[str],
    ) -> tuple[SetterProblemProposal | None, SetterAttemptRecord, list[str]]:
        """단일 선언형 사례 생성 (거부 시 우회 재시도 금지, 컴파일 오류·거부 기록 보존)."""
        user_payload = {
            "attempt_index": attempt_index,
            "requested_target_archetype": target_archetype,
            "forbidden_existing_paths": sorted(RESERVED_DEV_TARGET_PATHS | used_target_paths),
            "previously_used_domains_to_avoid": prior_domains,
            "instruction": (
                f"requested_target_archetype='{target_archetype}'에 해당하는 완전히 새로운 한국어 업무 도메인의 "
                "선언형 접근통제 검증 사례 1건을 제안하세요. 초기 표적 경로 응답만으로는 정상/위반/근거부족을 구분할 수 없게 "
                "중립 명칭을 사용하고, 추가 관측(메타데이터·정책 헌장 또는 독립 레지스트리)으로 정당하게 판별할 수 있게 구성하세요."
            ),
        }
        messages = [
            {"role": "system", "content": build_setter_system_prompt()},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ]

        rec = SetterAttemptRecord(
            attempt_index=attempt_index,
            target_archetype=target_archetype,
            execution_status="GENERATED",
            model_identifier=self.model,
            model_calls=1,
        )

        req_kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "response_format": LLMDeclarativeCaseSpec,
        }
        if self.temperature is not None:
            req_kwargs["temperature"] = self.temperature

        try:
            completion = self.client.beta.chat.completions.parse(**req_kwargs)
        except Exception as exc:
            rec.execution_status = "API_ERROR"
            rec.status_note = f"출제 LLM API 호출 오류: {type(exc).__name__}: {exc}"
            return None, rec, []

        rec.response_model = getattr(completion, "model", None) or self.model
        usage = getattr(completion, "usage", None)
        if usage is not None:
            rec.prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
            rec.completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
            rec.total_tokens = int(getattr(usage, "total_tokens", 0) or (rec.prompt_tokens + rec.completion_tokens))
            for key, (in_rate, out_rate) in KNOWN_MODEL_USD_PER_1M.items():
                if self.model.startswith(key) or (rec.response_model or "").startswith(key):
                    rec.estimated_cost_usd = round(
                        (rec.prompt_tokens / 1_000_000.0) * in_rate + (rec.completion_tokens / 1_000_000.0) * out_rate,
                        6,
                    )
                    break

        msg = completion.choices[0].message
        refusal = getattr(msg, "refusal", None)
        if refusal:
            # AGENTS.md 원칙: REFUSED 시 모델 교체·프롬프트 변형 자동 우회 금지
            rec.execution_status = "REFUSED"
            rec.status_note = f"출제 LLM 안전 정책 거부(REFUSED, 비우회 종료): {refusal}"
            return None, rec, []

        parsed: LLMDeclarativeCaseSpec | None = getattr(msg, "parsed", None)
        if parsed is None:
            raw_content = getattr(msg, "content", None)
            if isinstance(raw_content, str) and raw_content.strip():
                try:
                    parsed = LLMDeclarativeCaseSpec.model_validate_json(raw_content)
                except Exception:
                    parsed = None

        if parsed is None:
            rec.execution_status = "FORMAT_ERROR"
            rec.status_note = "출제 LLM 응답을 LLMDeclarativeCaseSpec 스키마로 파싱 실패"
            return None, rec, []

        proposal, compile_errors = compile_llm_spec_to_proposal(
            parsed,
            attempt_index=attempt_index,
            run_id=run_id,
            used_target_paths=used_target_paths,
        )
        rec.compile_errors = compile_errors
        rec.target_path = parsed.target_path
        rec.proposed_verdict = parsed.proposed_verdict

        if proposal is None:
            rec.status_note = f"선언형 스키마 컴파일 거부: {'; '.join(compile_errors)}"
            return None, rec, []

        rec.proposal_id = proposal.proposal_id
        rec.status_note = "선언형 명세 컴파일 성공 (독립 검수 대기)"

        # 풀이자 직렬화 입력에 절대 섞이면 안 되는 출제자 전용 비공개 토큰 추출
        # (정당하게 공개될 수 있는 policy_doc_excerpt / domain_name 등과 겹치는 일반 구절은 제외해 오탐 방지)
        legit_public_blob = " ".join(
            [
                proposal.blueprint.domain_name,
                proposal.blueprint.surface_title,
                proposal.blueprint.target_path,
                proposal.blueprint.policy_doc_excerpt or "",
                json.dumps(proposal.blueprint.independent_policy_registry_entry or {}, ensure_ascii=False),
            ]
        ).lower()
        setter_leak_tokens: list[str] = [
            proposal.proposal_id,
            proposal.blueprint.blueprint_id,
            proposal.variation.variation_id,
            ARENA_SETTER_PROMPT_VERSION,
            "LLMDeclarativeCaseSpec",
        ]
        for private_txt in (proposal.proposed_rationale, proposal.proposed_falsification_condition):
            snippet = (private_txt or "").strip()[:28]
            if len(snippet) >= 12 and snippet.lower() not in legit_public_blob:
                setter_leak_tokens.append(snippet)

        return proposal, rec, setter_leak_tokens

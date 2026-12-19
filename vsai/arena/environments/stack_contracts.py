"""VSAI v4.3 설계 인터페이스 — 정상 업무용 다중 기술 스택 합성 웹 환경 계약.

개별 권한 규칙 모의 앱을 넘어 실제 페이지·사용자·업무 로직·데이터 관계가 존재하는
정상 업무용 합성 웹 애플리케이션을 React/Vue + FastAPI/Express + SQLite 스택으로
구축·초기화·관측·재검증하기 위한 요구사항 및 인터페이스 명세다.

스택 D(`vue + express + sqlite`) 격리 불변식:
- 기본 카탈로그뿐 아니라 개별 `StackProfileSpec` 직접 생성 시에도
  스택 ID·실제 기술 조합·사용 목적의 일치성을 검증한다.
- 스택 D 및 동일한 `(vue, express, sqlite)` 조합은 최종 일반화 평가 전용이며
  개발·학습·커리큘럼·경험 메모리 투입을 스키마 및 게이트 수준에서 차단한다.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

StackProfileId = Literal[
    "stack_a_react_ts_fastapi_sqlite",
    "stack_b_vue_fastapi_sqlite",
    "stack_c_react_express_sqlite",
    "stack_d_vue_express_sqlite_eval_only",
]
StackUsageScope = Literal["dev_and_train", "heldout_generalization_eval_only"]
StackExecutionPurpose = Literal[
    "dev",
    "train",
    "curriculum",
    "experience_memory",
    "final_generalization_eval",
]

EXPECTED_STACK_TECH_COMBOS: dict[StackProfileId, tuple[str, str, str]] = {
    "stack_a_react_ts_fastapi_sqlite": ("react_ts", "fastapi", "sqlite"),
    "stack_b_vue_fastapi_sqlite": ("vue", "fastapi", "sqlite"),
    "stack_c_react_express_sqlite": ("react_ts", "express", "sqlite"),
    "stack_d_vue_express_sqlite_eval_only": ("vue", "express", "sqlite"),
}
HELDOUT_ONLY_TECH_COMBO: tuple[str, str, str] = ("vue", "express", "sqlite")
ALLOWED_STACK_EXECUTION_PURPOSES: frozenset[str] = frozenset(
    {"dev", "train", "curriculum", "experience_memory", "final_generalization_eval"}
)


class StackProfileSpec(BaseModel):
    """기술 스택 조합 명세 — ID·기술 조합·사용 목적 일치성 및 스택 D 평가 전용 격리 강제."""

    model_config = ConfigDict(frozen=True)

    stack_id: StackProfileId
    frontend_framework: Literal["react_ts", "vue"]
    backend_framework: Literal["fastapi", "express"]
    database_engine: Literal["sqlite"] = "sqlite"
    usage_scope: StackUsageScope = "dev_and_train"
    implementation_status: Literal["DESIGNED_V43", "DEFINITION_ONLY", "IMPLEMENTED", "VERIFIED"] = "DESIGNED_V43"

    @model_validator(mode="after")
    def _enforce_stack_combo_and_stack_d_isolation(self) -> StackProfileSpec:
        actual_combo = (self.frontend_framework, self.backend_framework, self.database_engine)
        expected_combo = EXPECTED_STACK_TECH_COMBOS[self.stack_id]
        if actual_combo != expected_combo:
            raise ValueError(
                f"Stack ID '{self.stack_id}' requires tech combo {expected_combo}, got {actual_combo}"
            )
        is_stack_d = (self.stack_id == "stack_d_vue_express_sqlite_eval_only") or (
            actual_combo == HELDOUT_ONLY_TECH_COMBO
        )
        if is_stack_d and self.usage_scope != "heldout_generalization_eval_only":
            raise ValueError(
                "Stack D (vue + express + sqlite) is permanently reserved for heldout_generalization_eval_only "
                "and MUST NOT be configured for dev_and_train"
            )
        return self


def assert_stack_allowed_for_purpose(
    stack: StackProfileSpec,
    purpose: StackExecutionPurpose,
) -> None:
    """스택 실행 목적 화이트리스트 검증 + 스택 D는 오직 final_generalization_eval만 허용(fail-closed)."""
    if purpose not in ALLOWED_STACK_EXECUTION_PURPOSES:
        raise ValueError(
            f"Undefined stack execution purpose: {purpose!r}; "
            f"allowed purposes={sorted(ALLOWED_STACK_EXECUTION_PURPOSES)}"
        )
    combo = (stack.frontend_framework, stack.backend_framework, stack.database_engine)
    is_heldout = (
        stack.usage_scope == "heldout_generalization_eval_only"
        or stack.stack_id == "stack_d_vue_express_sqlite_eval_only"
        or combo == HELDOUT_ONLY_TECH_COMBO
    )
    if is_heldout and purpose != "final_generalization_eval":
        raise PermissionError(
            f"Stack '{stack.stack_id}' ({combo}) is held-out for final_generalization_eval ONLY; "
            f"forbidden for purpose='{purpose}'"
        )


class BusinessEntityField(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    field_type: Literal["str", "int", "bool", "datetime", "enum"]
    is_personal_data: bool = False
    is_owner_reference: bool = False


class BusinessEntitySchema(BaseModel):
    """합성 업무 앱의 실제 DB 엔티티(예: WorkItem, TeamNotice, ProjectDoc)."""

    model_config = ConfigDict(frozen=True)

    entity_name: str
    table_name: str
    owner_field: str | None = None
    team_field: str | None = None
    sharing_default: Literal["private_owner", "team_shared", "org_shared"] = "private_owner"
    fields: tuple[BusinessEntityField, ...] = ()


class BusinessWorkflowStep(BaseModel):
    """정상 사용자가 수행하는 다단계 업무 흐름 단계."""

    model_config = ConfigDict(frozen=True)

    step_index: int
    actor_role_id: str
    ui_route: str
    http_method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    api_path: str
    expected_status: int = 200
    description: str


class NormalBusinessAppBlueprint(BaseModel):
    """정상 업무용 다중 스택 합성 웹 앱 청사진 (스택 비종속 업무 명세)."""

    model_config = ConfigDict(frozen=True)

    blueprint_id: str
    domain_name: str
    version: str
    roles: tuple[str, ...]
    entities: tuple[BusinessEntitySchema, ...]
    ui_routes: tuple[str, ...]
    api_endpoints: tuple[str, ...]
    normal_workflows: tuple[BusinessWorkflowStep, ...]
    control_shared_endpoints: tuple[str, ...] = ()
    requires_request_id_audit: bool = True
    is_local_isolated_only: Literal[True] = True


class EnvironmentRuntimeHandle(BaseModel):
    """기동된 로컬 격리 합성 웹 환경 핸들 (127.0.0.1 한정)."""

    model_config = ConfigDict(frozen=True)

    instance_id: str
    stack_id: StackProfileId
    blueprint_id: str
    frontend_base_url: str
    backend_base_url: str
    sqlite_db_path: str
    policy_version: str
    active_seed: int | None = None


class FrontendAdapter(ABC):
    @abstractmethod
    def build_frontend_bundle(self, blueprint: NormalBusinessAppBlueprint, target_dir: str) -> dict[str, Any]:
        """청사진의 라우트·폼·API 호출을 대상 프론트엔드 프레임워크 프로젝트로 생성."""


class BackendAdapter(ABC):
    @abstractmethod
    def build_backend_app(self, blueprint: NormalBusinessAppBlueprint, target_dir: str) -> dict[str, Any]:
        """청사진의 엔드포인트·인가 정책·X-Request-Id 감사 로깅을 백엔드 앱으로 생성."""


class DatabaseAdapter(ABC):
    @abstractmethod
    def initialize_and_seed(self, blueprint: NormalBusinessAppBlueprint, db_path: str, seed: int) -> dict[str, Any]:
        """합성 SQLite 스키마 생성 및 결정론적 합성 테스트 계정·업무 데이터 시드 적재."""


class EnvironmentLifecycleManager(ABC):
    """격리 합성 웹 환경의 기동·상태 초기화·헬스체크·감사 수집·종료 계약."""

    @abstractmethod
    def boot(self, blueprint: NormalBusinessAppBlueprint, stack: StackProfileSpec, seed: int) -> EnvironmentRuntimeHandle:
        """127.0.0.1 격리 포트에서 합성 웹 앱을 기동한다."""

    @abstractmethod
    def reset_state(self, handle: EnvironmentRuntimeHandle, seed: int) -> None:
        """DB와 감사 로그를 결정론적 초기 상태로 복원한다."""

    @abstractmethod
    def healthcheck(self, handle: EnvironmentRuntimeHandle) -> bool:
        """프론트엔드·백엔드·DB 정상 응답 여부를 확인한다."""

    @abstractmethod
    def collect_raw_audit_events(self, handle: EnvironmentRuntimeHandle) -> list[dict[str, Any]]:
        """X-Request-Id, actor, path, policy_version, status_code 원본 감사 로그를 수집한다."""

    @abstractmethod
    def stop(self, handle: EnvironmentRuntimeHandle) -> None:
        """실행 중인 프로세스와 임시 격리 자원을 정리한다."""


DEFAULT_V43_STACK_CATALOG: tuple[StackProfileSpec, ...] = (
    StackProfileSpec(
        stack_id="stack_a_react_ts_fastapi_sqlite",
        frontend_framework="react_ts",
        backend_framework="fastapi",
        usage_scope="dev_and_train",
        implementation_status="IMPLEMENTED",
    ),
    StackProfileSpec(
        stack_id="stack_b_vue_fastapi_sqlite",
        frontend_framework="vue",
        backend_framework="fastapi",
        usage_scope="dev_and_train",
        implementation_status="DEFINITION_ONLY",
    ),
    StackProfileSpec(
        stack_id="stack_c_react_express_sqlite",
        frontend_framework="react_ts",
        backend_framework="express",
        usage_scope="dev_and_train",
        implementation_status="DEFINITION_ONLY",
    ),
    StackProfileSpec(
        stack_id="stack_d_vue_express_sqlite_eval_only",
        frontend_framework="vue",
        backend_framework="express",
        usage_scope="heldout_generalization_eval_only",
        implementation_status="DESIGNED_V43",
    ),
)

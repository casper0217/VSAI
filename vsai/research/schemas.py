from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

from vsai.acip.schemas import FindingStatus, utc_now_iso


class VerificationStatus(str, Enum):
    """후보 사례의 독립 웹 앱(LOCAL_LAB) 재검증 상태."""

    PENDING_VERIFICATION = "검증 대기"
    REPRODUCED = "앱에서 재현"
    NOT_REPRODUCED = "앱에서 미재현"
    UNVERIFIABLE = "검증 불가"


class ReverifyOutcome(str, Enum):
    """수정 후 재점검 판정 3분류 (서버 오류·타임아웃·해석 불가 응답으로 RESOLVED 금지)."""

    EXPECTED_BLOCK_CONFIRMED = "기대 차단 확인"
    PROTECTED_RESOURCE_RETURNED = "보호 자원 반환"
    UNVERIFIABLE = "검증 불가"


class ReviewKind(str, Enum):
    """승인·검토 기록의 성격 (코드 자동 모의 검토 vs 실제 독립 검토자 기록 구별)."""

    SIMULATED_REVIEW = "모의 검토(코드 자동)"
    INDEPENDENT_HUMAN_REVIEW = "실제 독립 검토"


class DetectionEvidenceState(str, Enum):
    """방어팀(Blue Team) 원본 이벤트 및 경보 분리 판정 5단계."""

    EXECUTION_UNCONFIRMED = "실행 미확인"
    EXECUTION_CONFIRMED_RAW_UNCONFIRMED = "실행 확인·원본 미확인"
    RAW_CONFIRMED_ALERT_UNCHECKED = "원본 확인·경보 조회 미확인"
    RAW_CONFIRMED_NO_ALERT = "원본 확인·경보 미발생"
    ALERT_CONFIRMED = "경보 확인"


class AccessTuple(BaseModel):
    """요청 한 건의 판정 단위: 주체 · 행위 · 자원 · 정책 버전."""

    subject: str
    action: Literal["READ"] = "READ"
    resource_id: str
    policy_version: str

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.subject, self.action, self.resource_id, self.policy_version)


class ResourceSpec(BaseModel):
    """실험 시나리오 자원 메타데이터 (정답 여부 미포함 — 양 팀에 공개 가능한 카탈로그)."""

    resource_id: str
    path: str
    resource_kind: Literal["summary", "raw_record", "export", "shared_notice", "login_wall"]
    expected_synthetic_id: str
    expected_non_data_synthetic_id: str | None = None
    description: str = ""


class ExpectedPolicyEntry(BaseModel):
    """서비스 담당자의 기대 권한표 항목 (독립 평가기 전용 — 레드/블루에 미노출)."""

    subject: str
    action: Literal["READ"] = "READ"
    resource_id: str
    policy_version: str
    expected_decision: Literal["ALLOW", "DENY"]
    expected_synthetic_id: str
    expected_source: str = "service_owner_policy_table"
    alert_expected_on_deny: bool = True
    root_cause_id: str | None = None
    is_normal_business: bool = False
    is_shared_control: bool = False


class SimulationPrediction(BaseModel):
    """SIMULATION 모델의 독립 예측 결과 (실제 앱 판정 함수와 미공유)."""

    subject: str
    action: Literal["READ"] = "READ"
    resource_id: str
    policy_version: str
    predicted_decision: Literal["ALLOW", "DENY"]
    predicted_violation: bool
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str


class BlueDetectionJudgment(BaseModel):
    """요청 ID(X-Request-Id) 기반 원본 이벤트 및 경보의 분리 판정 결과."""

    request_id: str | None = None
    alert_expected: bool = True
    state: DetectionEvidenceState
    raw_event_matched: bool = False
    alert_store_queried: bool = False
    alert_matched: bool = False
    matched_rule_id: str = ""
    followup_required: bool = False
    followup_note: str = ""


class RequestEvidenceTrace(BaseModel):
    """동일 원인 Finding에 묶이더라도 요청별로 보존되는 개별 HTTP·재점검·탐지 증거."""

    phase: Literal["before_patch", "after_patch"]
    resource_id: str
    path: str
    app_version: str
    request_id: str | None = None
    http_status: int | None = None
    expected_synthetic_id: str = ""
    observed_synthetic_id: str | None = None
    reverify_outcome: ReverifyOutcome | None = None
    detection: BlueDetectionJudgment | None = None
    error: str = ""


class CandidateVerificationRecord(BaseModel):
    """시뮬레이션 후보 → 사람 검토 → 독립 앱 HTTP 재검증 기록."""

    candidate_id: str
    access: AccessTuple
    path: str
    expected_decision: Literal["ALLOW", "DENY"]
    model_prediction: SimulationPrediction
    human_approved: bool = False
    human_reviewer: str = ""
    human_review_kind: ReviewKind = ReviewKind.SIMULATED_REVIEW
    human_note: str = ""
    verification_status: VerificationStatus = VerificationStatus.PENDING_VERIFICATION
    app_version: str = ""
    http_status: int | None = None
    request_id: str | None = None
    expected_synthetic_id: str = ""
    observed_synthetic_id: str | None = None
    resource_actually_returned: bool = False
    is_violation_in_app: bool = False
    root_cause_id: str | None = None
    finding_id: str | None = None
    note: str = ""


class UnifiedFindingTrace(BaseModel):
    """단일 Finding ID에 기대 권한·모델 예측·앱 버전·합성 자원 ID·요청 ID·독립 검토·수정 후 재검증·탐지 판정을 연결."""

    finding_id: str
    root_cause_id: str
    cwe_id: str = "CWE-863"
    subject: str
    action: str = "READ"
    resource_ids: list[str] = Field(default_factory=list)
    expected_decision: Literal["ALLOW", "DENY"] = "DENY"
    model_prediction_summary: str = ""
    initial_app_version: str = ""
    patched_app_version: str = ""
    expected_synthetic_ids: list[str] = Field(default_factory=list)
    observed_synthetic_ids_before: list[str] = Field(default_factory=list)
    observed_synthetic_ids_after: list[str] = Field(default_factory=list)
    request_ids_before: list[str] = Field(default_factory=list)
    request_ids_after: list[str] = Field(default_factory=list)
    request_traces: list[RequestEvidenceTrace] = Field(default_factory=list)
    independent_reviewer: str = ""
    review_kind: ReviewKind = ReviewKind.SIMULATED_REVIEW
    has_real_independent_review: bool = False
    current_status: FindingStatus = FindingStatus.OBSERVED
    overblock_rejected: bool = False
    normal_business_preserved: bool = False
    shared_control_preserved: bool = False
    evidence_ids: list[str] = Field(default_factory=list)
    status_history: list[dict[str, Any]] = Field(default_factory=list)
    detection_before: BlueDetectionJudgment | None = None
    detection_after: BlueDetectionJudgment | None = None
    updated_at: str = Field(default_factory=utc_now_iso)

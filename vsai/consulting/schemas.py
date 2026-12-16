from __future__ import annotations

import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

from vsai.acip.purple_team import RoEManifest
from vsai.acip.schemas import FindingStatus, utc_now_iso
from vsai.research.schemas import BlueDetectionJudgment, ReverifyOutcome, ReviewKind


class DiscoveryOrigin(str, Enum):
    """기능·엔드포인트 식별 출처 3분류."""

    AUTO_DISCOVERED = "자동 발견"
    TESTER_SUPPLEMENTED = "테스터 정상 이용 보완"
    UNINSPECTED = "접근 불가 · 미점검"


class ChainEvidenceOrigin(str, Enum):
    """복합 영향 가설 각 단계의 증거 출처 3구분 (과장 방지)."""

    OBSERVED_ON_TARGET = "대상 앱 관측"
    REPRODUCED_IN_ISOLATED_APP = "격리 앱 재현"
    MODEL_ESTIMATED = "모델 추정"


class EngagementCharter(BaseModel):
    """착수 단계 승인 명세서 — 기존 RoEManifest · PolicyEngine으로 강제."""

    engagement_id: str
    target_app_name: str
    target_version: str
    base_url: str
    authorized_by: str
    authorized_roles: list[str] = Field(default_factory=list)
    allowed_netlocs: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=lambda: ["/logout", "/signout", "/reset_db"])
    test_accounts_masked: list[str] = Field(default_factory=list)
    test_data_scope: str = "합성 테스트 계정 및 합성 데이터 전용"
    request_budget: int = 40
    stop_conditions: list[str] = Field(
        default_factory=lambda: [
            "승인 범위(allowed_netlocs) 외 호스트/포트 접근 시도 즉시 차단",
            "제외 경로(/logout 등) 및 5xx 연속 오류 발생 시 중단",
            "Kill-Switch 파일 감지 또는 예산 소진 시 즉시 중단",
        ]
    )
    kill_switch_file: str | None = None
    created_at_utc: str = Field(default_factory=utc_now_iso)

    def to_roe_manifest(self) -> RoEManifest:
        return RoEManifest(
            engagement_id=self.engagement_id,
            authorized_by=self.authorized_by,
            allowed_netlocs=list(self.allowed_netlocs),
            excluded_paths=list(self.excluded_paths),
            max_requests=self.request_budget,
            kill_switch_file=self.kill_switch_file,
        )


class MappedFeature(BaseModel):
    """화면 · API · 역할별 업무 흐름 지도 항목."""

    path: str
    feature_type: Literal["screen", "api", "file_or_diag", "auth_or_control"]
    origin: DiscoveryOrigin
    roles_checked: list[str] = Field(default_factory=list)
    http_status: int | None = None
    forms_count: int = 0
    note: str = ""
    uninspected_reason: str = ""


class AppCoverageSummary(BaseModel):
    """단일 대상 앱의 블랙박스 기능 발견 성능 및 미점검 범위 보고서."""

    charter: EngagementCharter
    architecture_type: str
    crawl_mode: str
    real_http_requests: int
    auto_discovered_count: int
    tester_supplemented_count: int
    uninspected_count: int
    features: list[MappedFeature] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class HypothesisWorkbookEntry(BaseModel):
    """후보별 4항목 보안 가설 검토 워크북 + CWE/RAG 참고자료."""

    hypothesis_id: str
    finding_id: str
    target_path: str
    subject_role: str
    cwe_id: str
    observed_fact: str
    potential_security_violation: str
    benign_alternative_explanation: str
    discriminating_evidence_needed: str
    rag_references: list[str] = Field(default_factory=list)
    review_kind: ReviewKind = ReviewKind.SIMULATED_REVIEW
    reviewer: str = "mock_reviewer_auto"
    review_decision: Literal["PENDING", "VERIFIED_ISSUE", "BENIGN_EXPECTED", "UNVERIFIABLE"] = "PENDING"
    review_note: str = ""


class ImpactChainStep(BaseModel):
    """복합 업무 영향 가설의 개별 연결 단계 (공통 전제 + 증거 출처 3구분 명시)."""

    step_no: int
    title: str
    finding_id: str
    precondition: str
    evidence_ref: str
    evidence_origin: ChainEvidenceOrigin
    business_effect: str


class ReverifyClosureCheck(BaseModel):
    """동일 Finding ID 재점검 종결 판정 (오류·검증불가·원본로그 미확인 시 절대 성공 처리 금지)."""

    finding_id: str
    app_version: str
    reverify_outcome: ReverifyOutcome
    normal_business_preserved: bool
    normal_business_blocked_count: int
    raw_event_confirmed: bool
    detection_judgment: BlueDetectionJudgment
    closure_approved: bool
    final_status: FindingStatus
    rejection_reasons: list[str] = Field(default_factory=list)


class RepresentativeCaseReport(BaseModel):
    """고객 의사결정용 대표 사례 End-to-End 컨설팅 기록."""

    generated_at_utc: str = Field(default_factory=utc_now_iso)
    charter: EngagementCharter
    finding_id: str
    affected_role: str
    affected_business_workflow: str
    workbook: HypothesisWorkbookEntry
    target_evidences: list[dict[str, Any]] = Field(default_factory=list)
    isolated_app_evidences: list[dict[str, Any]] = Field(default_factory=list)
    impact_chain: list[ImpactChainStep] = Field(default_factory=list)
    remediation_options_compared: list[dict[str, Any]] = Field(default_factory=list)
    reverify_checks: list[ReverifyClosureCheck] = Field(default_factory=list)
    customer_action_guide: dict[str, Any] = Field(default_factory=dict)
    status_history: list[dict[str, Any]] = Field(default_factory=list)


_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE), r"\1***REDACTED***"),
    (re.compile(r"(PHPSESSID=)[^;\s\"']+", re.IGNORECASE), r"\1***REDACTED***"),
    (re.compile(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})"), r"***@\2"),
    (re.compile(r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}"), "$2*$***REDACTED_HASH***"),
)


def redact_sensitive_text(text: str) -> str:
    """증거 저장·보고 전 토큰·세션 쿠키·이메일·비밀번호 해시를 자동 비식별화."""
    out = text
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out

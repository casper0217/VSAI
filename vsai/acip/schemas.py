from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ExecutionMode(str, Enum):
    OFFLINE_MOCK = "OFFLINE_MOCK"
    LOCAL_MODEL = "LOCAL_MODEL"
    API_ANALYSIS = "API_ANALYSIS"
    SIMULATION = "SIMULATION"
    LOCAL_LAB = "LOCAL_LAB"


class FindingStatus(str, Enum):
    UNKNOWN = "UNKNOWN"
    SUSPECTED = "SUSPECTED"
    OBSERVED = "OBSERVED"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    INCONCLUSIVE = "INCONCLUSIVE"
    REMEDIATED = "REMEDIATED"
    RESOLVED = "RESOLVED"


class LLMResponseStatus(str, Enum):
    OK = "OK"
    ABSTAIN = "ABSTAIN"
    REFUSED = "REFUSED"
    ERROR = "ERROR"


class Observation(BaseModel):
    """정규화된 관측 데이터 계약 (합성 HTTP 기록, 로컬 정적 분석 결과 등)."""

    id: str
    source_id: str
    collected_at: str = Field(default_factory=utc_now_iso)
    artifact_hash: str
    environment: ExecutionMode = ExecutionMode.OFFLINE_MOCK
    schema_version: str = "3.1"
    asset_id: str
    artifact_type: Literal["http_record", "static_code", "config"]
    payload: dict[str, Any] = Field(default_factory=dict)


class Evidence(BaseModel):
    """관측에서 도출된 객관적 증거 객체 (출처 누락 불가)."""

    id: str
    observation_id: str
    source_ref: str = Field(min_length=1)
    claim: str = Field(min_length=1)
    method: str = Field(min_length=1)
    provenance: str = Field(min_length=1)
    redacted_summary: str = Field(min_length=1)


class StatusTransition(BaseModel):
    """Finding 상태 전이 이력 (덮어쓰기 금지, append-only)."""

    from_status: FindingStatus
    to_status: FindingStatus
    reason: str
    reviewer: str
    timestamp: str = Field(default_factory=utc_now_iso)


class Finding(BaseModel):
    """취약점 판정 객체 (신뢰도와 심각도를 분리하여 저장)."""

    id: str
    asset_id: str
    cwe_id: str
    evidence_ids: list[str] = Field(default_factory=list)
    status: FindingStatus = FindingStatus.UNKNOWN
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO"] = "INFO"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    remediation: str = ""
    reviewer: str = "rule_engine"
    status_history: list[StatusTransition] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    """독립 정책 엔진의 허용/차단 결정 기록."""

    run_id: str
    policy_version: str = "3.1"
    model_version: str = "mock-llm-v1"
    config_hash: str
    tool_id: str
    decision: Literal["ALLOW", "DENY"]
    reason: str
    timestamp: str = Field(default_factory=utc_now_iso)


class LLMCandidateResult(BaseModel):
    """모델 어댑터 공통 출력 (OK / ABSTAIN / REFUSED / ERROR 분리)."""

    status: LLMResponseStatus
    candidate_findings: list[dict[str, Any]] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    model_version: str


class EvaluationResult(BaseModel):
    """정답 데이터 대비 정량 평가 결과."""

    dataset_version: str
    split: str
    seed: int
    run_id: str
    metrics: dict[str, float | int] = Field(default_factory=dict)
    cwe_breakdown: dict[str, dict[str, int]] = Field(default_factory=dict)
    error_cases: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

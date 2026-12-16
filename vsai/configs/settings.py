from __future__ import annotations

import os
from pydantic import BaseModel, Field


class ScopeConfig(BaseModel):
    """Guardrail 및 네트워크 범위 설정."""

    allowed_hosts: list[str] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1"],
        description="접근이 허용된 호스트 목록 (Allowlist)",
    )
    rate_limit_rps: float = Field(
        default=10.0,
        gt=0,
        description="초당 최대 요청 수 (로컬 테스트베드 기본 10.0, 운영/외부 대상은 낮춰서 사용)",
    )
    timeout_seconds: float = Field(default=10.0, gt=0)
    verify_ssl: bool = Field(
        default=True,
        description="폐쇄망 사설 인증서 환경에서는 False로 설정 가능",
    )
    proxy_url: str | None = Field(
        default=None,
        description="내부 프록시 사용 시 URL (예: http://127.0.0.1:8080)",
    )
    audit_log_path: str = Field(
        default="logs/audit.jsonl",
        description="감사 로그 저장 경로",
    )


class LLMConfig(BaseModel):
    """LLM Provider 설정."""

    provider: str = Field(default="openai")
    api_key: str = Field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    model: str = Field(default_factory=lambda: os.getenv("OPENAI_MODEL", "gpt-4o-mini"))
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)


class VSAIConfig(BaseModel):
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)

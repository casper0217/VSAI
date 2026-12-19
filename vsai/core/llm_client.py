from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable

from openai import AsyncOpenAI
from pydantic import BaseModel, Field

from vsai.configs.settings import LLMConfig
from vsai.core.ingestor import PageSnapshot
from vsai.core.skill_loader import Skill
from vsai.core.report_references import reference_block


class LLMRefusalError(RuntimeError):
    """모델 제공자가 정책상 요청을 거부(Refusal)했을 때 발생하는 예외 (자동 우회 금지)."""


class PageAnalysisResult(BaseModel):
    """LLM이 페이지 구조를 분석하여 탐색 엔진에 전달하는 표준 State JSON."""

    url: str
    summary: str = Field(description="페이지의 주요 기능 및 역할 요약")
    tech_stack: list[str] = Field(
        default_factory=list, description="헤더/스크립트/HTML에서 추정되는 기술 스택"
    )
    interesting_parameters: list[str] = Field(
        default_factory=list, description="검토가 필요한 주요 입력 필드 또는 파라미터"
    )
    owasp_review_areas: list[str] = Field(
        default_factory=list,
        description="OWASP Top 10:2025 기준 방어적 검토가 권장되는 영역 (예: A02:2025 Security Misconfiguration)",
    )
    recommended_next_checks: list[str] = Field(
        default_factory=list,
        description="다음 단계에서 확인해야 할 안전한 방어적 점검 항목",
    )


class LLMProvider(ABC):
    """추후 Open-Weight(Ollama/vLLM) 모델로 교체할 수 있도록 분리한 추상 인터페이스."""

    @abstractmethod
    async def analyze_page(
        self, snapshot: PageSnapshot, relevant_skills: list[Skill] | None = None,
        *, on_context: Callable[[list[str]], None] | None = None,
    ) -> PageAnalysisResult:
        """PageSnapshot과 동적으로 선택된 Skill을 바탕으로 PageAnalysisResult를 반환."""


class OpenAIProvider(LLMProvider):
    """OpenAI API 기반 LLM Provider."""

    def __init__(self, config: LLMConfig) -> None:
        if not config.api_key:
            raise ValueError(
                "OPENAI_API_KEY가 설정되지 않았습니다. .env 파일 또는 환경변수를 확인하세요."
            )
        self.config = config
        self.client = AsyncOpenAI(api_key=config.api_key)

    async def analyze_page(
        self, snapshot: PageSnapshot, relevant_skills: list[Skill] | None = None,
        *, on_context: Callable[[list[str]], None] | None = None,
    ) -> PageAnalysisResult:
        skill_context = ""
        blocks = [reference_block(s) for s in relevant_skills or []]
        if blocks:
            skill_context = (
                "\n\n[시맨틱 라우터로 선택된 관련 점검 Skill 가이드]\n"
                + "\n\n".join(blocks)
            )

        system_prompt = (
            "당신은 웹 애플리케이션 보안 아키텍처 및 방어적 설정 검토 전문가입니다. "
            "주어진 웹 페이지 스냅샷(URL, 헤더, 누락된 보안 헤더, 폼, 스크립트, 텍스트 요약)과 "
            "아래 동적으로 제공된 점검 Skill 가이드를 참고하여 "
            "애플리케이션의 구조, 추정 기술 스택, 아래 공식 OWASP Top 10:2025 목록 기준 방어적 검토 영역과 "
            "안전한 후속 확인 항목을 한국어로 간결하게 구조화해 반환하세요.\n\n"
            "[OWASP Top 10:2025 공식 목록 - 반드시 이 번호와 명칭만 사용할 것]\n"
            "- A01:2025 - Broken Access Control\n"
            "- A02:2025 - Security Misconfiguration\n"
            "- A03:2025 - Software Supply Chain Failures\n"
            "- A04:2025 - Cryptographic Failures\n"
            "- A05:2025 - Injection\n"
            "- A06:2025 - Insecure Design\n"
            "- A07:2025 - Authentication Failures\n"
            "- A08:2025 - Software or Data Integrity Failures\n"
            "- A09:2025 - Security Logging and Alerting Failures\n"
            "- A10:2025 - Mishandling of Exceptional Conditions"
            + skill_context
        )

        kwargs = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": snapshot.model_dump_json(indent=2)},
            ],
            "response_format": PageAnalysisResult,
        }
        if self.config.temperature is not None:
            kwargs["temperature"] = self.config.temperature

        if on_context is not None:
            on_context(blocks)
        response = await self.client.beta.chat.completions.parse(**kwargs)
        msg = response.choices[0].message
        if getattr(msg, "refusal", None):
            raise LLMRefusalError(f"모델 정책 거부(자동 우회 금지): {msg.refusal}")
        parsed = msg.parsed
        if parsed is None:
            raise RuntimeError("LLM 응답을 PageAnalysisResult로 파싱하지 못했습니다.")
        return parsed

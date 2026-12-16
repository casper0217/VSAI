"""VSAI 제품 도메인 — LLM 가설 추론·Taint SAST·Semgrep·DAST↔SAST 교차 검증 계층."""
from __future__ import annotations

from vsai.acip.correlator import CorrelationMatch, correlate_dast_with_sast
from vsai.acip.llm_adapter import BaseLLMAdapter, MockLLMAdapter, OpenAIACIPAdapter
from vsai.acip.sast_analyzer import analyze_python_source, load_sarif_report
from vsai.acip.semgrep_tool import register_semgrep_tool, run_semgrep_pipeline, run_semgrep_to_sarif
from vsai.core.llm_client import LLMProvider, LLMRefusalError, OpenAIProvider, PageAnalysisResult

__all__ = [
    "BaseLLMAdapter",
    "CorrelationMatch",
    "LLMProvider",
    "LLMRefusalError",
    "MockLLMAdapter",
    "OpenAIACIPAdapter",
    "OpenAIProvider",
    "PageAnalysisResult",
    "analyze_python_source",
    "correlate_dast_with_sast",
    "load_sarif_report",
    "register_semgrep_tool",
    "run_semgrep_pipeline",
    "run_semgrep_to_sarif",
]

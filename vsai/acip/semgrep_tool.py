from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.llm_adapter import BaseLLMAdapter, MockLLMAdapter, OpenAIACIPAdapter
from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.sast_analyzer import analyze_python_source, load_sarif_report
from vsai.acip.schemas import (
    Evidence,
    ExecutionMode,
    Finding,
    FindingStatus,
    LLMCandidateResult,
    Observation,
)
from vsai.configs.settings import LLMConfig
from vsai.core.skill_loader import SkillLoader
from vsai.core.skill_router import SkillRouter


def register_semgrep_tool(policy: PolicyEngine) -> None:
    """PolicyEngine의 ToolRegistry에 Semgrep SARIF 스캔 도구를 안전하게 등록."""
    policy.register_tool(
        ToolSpec(
            tool_id="semgrep_sarif_scan",
            allowed_modes=frozenset({ExecutionMode.OFFLINE_MOCK, ExecutionMode.LOCAL_LAB, ExecutionMode.API_ANALYSIS}),
            required_args=frozenset({"target_path"}),
        )
    )


def run_semgrep_to_sarif(
    policy: PolicyEngine,
    target_path: str | Path,
    config_ruleset: str = "auto",
    timeout_seconds: int = 120,
) -> Path | None:
    """PolicyEngine 승인 하에 shell=False로 Semgrep CLI를 실행해 SARIF 파일을 생성.

    semgrep 바이너리가 설치되지 않은 환경에서는 None을 반환해 호출자가 AST 폴백하도록 안내.
    """
    target = Path(target_path).resolve()
    policy.require_allow(
        "semgrep_sarif_scan",
        args={"target_path": str(target), "config": config_ruleset},
        scope="localhost",
    )

    semgrep_bin = shutil.which("semgrep")
    if semgrep_bin is None:
        return None

    tmp_dir = Path(tempfile.mkdtemp(prefix="vsai_semgrep_"))
    sarif_out = tmp_dir / "results.sarif"
    cmd = [
        semgrep_bin,
        "--config",
        config_ruleset,
        "--sarif",
        "--output",
        str(sarif_out),
        "--quiet",
        str(target),
    ]
    subprocess.run(cmd, check=False, shell=False, timeout=timeout_seconds)
    return sarif_out if sarif_out.exists() else None


def triage_observations_with_llm(
    observations: list[Observation],
    engine: EvidenceEngine,
    adapter: BaseLLMAdapter,
) -> list[dict[str, Any]]:
    """SARIF 또는 AST Observation을 EvidenceEngine으로 등록 후 LLM(+RAG)으로 오탐 트리아지."""
    triaged: list[dict[str, Any]] = []

    for obs in observations:
        if "sarif_tool" in obs.payload:
            ev = engine.register_evidence(
                Evidence(
                    id=f"ev-{obs.id}",
                    observation_id=obs.id,
                    source_ref=obs.source_id,
                    claim=f"[{obs.payload.get('sarif_tool')}] {obs.payload.get('rule_id')}: {obs.payload.get('message', '')}",
                    method="semgrep_sarif_import",
                    provenance=f"sarif:{obs.payload.get('sarif_tool')}",
                    redacted_summary=str(obs.payload.get("message", ""))[:150],
                )
            )
            finding = Finding(
                id=f"find-{obs.id}",
                asset_id=obs.asset_id,
                cwe_id=str(obs.payload.get("hint_cwe", "CWE-000")),
                evidence_ids=[ev.id],
                severity="MEDIUM",
                confidence=0.7,
                remediation="Semgrep 룰 가이드 및 LLM 오탐 검토 결과를 바탕으로 코드를 수정하세요.",
            )
            # SARIF 단일 경고는 자동 CONFIRMED 하지 않고 SUSPECTED로 시작 (독립 검토 필요)
            engine.transition_status(
                finding,
                FindingStatus.SUSPECTED,
                reason="외부 SARIF 정적 분석 경고 수집 — LLM 보조 및 수동 오탐 검토 대상",
                reviewer="sarif_ingestor",
            )
            ev_list = [ev]
        else:
            ev_list, finding = engine.analyze_observation(obs)

        llm_res: LLMCandidateResult = adapter.analyze(obs, ev_list)
        triaged.append(
            {
                "finding": finding.model_dump(),
                "evidence_ids": finding.evidence_ids,
                "llm_triage": llm_res.model_dump(),
            }
        )

    return triaged


def run_semgrep_pipeline(
    target_path: str | Path,
    sarif_input: str | Path | None = None,
    use_api: bool = False,
    config_ruleset: str = "auto",
) -> dict[str, Any]:
    """PolicyEngine → Semgrep(또는 SARIF/AST 폴백) → EvidenceEngine → LLM+RAG 오탐 트리아지."""
    run_id = f"sast_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    mode = ExecutionMode.API_ANALYSIS if use_api else ExecutionMode.OFFLINE_MOCK
    policy = PolicyEngine(run_id=run_id, mode=mode)
    register_semgrep_tool(policy)
    engine = EvidenceEngine()

    skills = SkillLoader().load_all()
    router = SkillRouter(skills)

    if use_api:
        load_dotenv()
        adapter: BaseLLMAdapter = OpenAIACIPAdapter(LLMConfig(), skill_router=router)
    else:
        adapter = MockLLMAdapter(skill_router=router)

    source_engine = "sarif_file"
    observations: list[Observation] = []

    if sarif_input is not None:
        observations = load_sarif_report(sarif_input)
    else:
        sarif_path = run_semgrep_to_sarif(policy, target_path, config_ruleset=config_ruleset)
        if sarif_path is not None:
            source_engine = "semgrep_cli"
            observations = load_sarif_report(sarif_path)
        else:
            source_engine = "python_ast_fallback"
            root = Path(target_path)
            py_files = [root] if root.is_file() else sorted(root.rglob("*.py"))
            for pyf in py_files:
                try:
                    observations.extend(
                        analyze_python_source(
                            pyf.read_text(encoding="utf-8"),
                            source_id=str(pyf),
                            asset_id=str(pyf),
                        )
                    )
                except SyntaxError:
                    continue

    triaged = triage_observations_with_llm(observations, engine, adapter)
    return {
        "run_id": run_id,
        "source_engine": source_engine,
        "observations_count": len(observations),
        "triaged_count": len(triaged),
        "triaged": triaged,
        "policy_decisions": [d.model_dump() for d in policy.decisions],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI / ACIP Semgrep + LLM 오탐 트리아지 파이프라인")
    parser.add_argument("--target", default="vsai", help="스캔 대상 로컬 디렉터리/파일")
    parser.add_argument("--sarif", default=None, help="기존 Semgrep/CodeQL SARIF 파일 직접 입력")
    parser.add_argument("--config", default="auto", help="Semgrep 룰셋 설정 (기본값: auto)")
    parser.add_argument("--with-api", action="store_true", help="OpenAI + RAG 오탐 트리아지 활성화")
    args = parser.parse_args()

    result = run_semgrep_pipeline(
        target_path=args.target,
        sarif_input=args.sarif,
        use_api=args.with_api,
        config_ruleset=args.config,
    )
    print(
        f"[VSAI Semgrep Pipeline] engine={result['source_engine']} | "
        f"관측={result['observations_count']}건 | 트리아지={result['triaged_count']}건"
    )


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
from datetime import datetime, timezone

from dotenv import load_dotenv

from vsai.acip.evaluation import evaluate_run
from vsai.acip.evidence import EvidenceEngine
from vsai.acip.ingestion import load_synthetic_dataset
from vsai.acip.llm_adapter import BaseLLMAdapter, MockLLMAdapter, OpenAIACIPAdapter
from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.report import write_acip_reports
from vsai.acip.schemas import ExecutionMode, LLMCandidateResult
from vsai.configs.settings import LLMConfig


def run_offline_mvp(
    dataset_path: str,
    output_dir: str = "reports",
    mode: ExecutionMode = ExecutionMode.OFFLINE_MOCK,
) -> None:
    if mode == ExecutionMode.API_ANALYSIS:
        load_dotenv()
        llm_cfg = LLMConfig()
        llm: BaseLLMAdapter = OpenAIACIPAdapter(llm_cfg)
        model_version = llm_cfg.model
        llm_tool_id = "api_llm_analyze"
    else:
        llm = MockLLMAdapter()
        model_version = MockLLMAdapter.MODEL_VERSION
        llm_tool_id = "mock_llm_analyze"

    run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    policy = PolicyEngine(run_id=run_id, mode=mode, model_version=model_version)
    if mode == ExecutionMode.API_ANALYSIS:
        policy.register_tool(
            ToolSpec(
                tool_id="offline_ingest",
                allowed_modes=frozenset({ExecutionMode.API_ANALYSIS}),
                required_args=frozenset({"dataset_path"}),
            )
        )
        policy.register_tool(
            ToolSpec(
                tool_id="rule_evidence_check",
                allowed_modes=frozenset({ExecutionMode.API_ANALYSIS}),
                required_args=frozenset({"observation_id"}),
            )
        )
        policy.register_tool(
            ToolSpec(
                tool_id="api_llm_analyze",
                allowed_modes=frozenset({ExecutionMode.API_ANALYSIS}),
                required_args=frozenset({"observation_id"}),
            )
        )

    engine = EvidenceEngine()

    # 1. 정책 검증 후 오프라인 데이터 수집
    policy.require_allow("offline_ingest", args={"dataset_path": dataset_path})
    dataset_version, observations, ground_truth = load_synthetic_dataset(dataset_path)

    findings = []
    llm_results: dict[str, LLMCandidateResult] = {}

    # 2. 규칙 기반 증거 추출 + LLM 보조 설명 (모드별 어댑터)
    for obs in observations:
        policy.require_allow("rule_evidence_check", args={"observation_id": obs.id})
        ev_list, finding = engine.analyze_observation(obs)
        findings.append(finding)

        policy.require_allow(llm_tool_id, args={"observation_id": obs.id})
        llm_results[obs.id] = llm.analyze(obs, ev_list)

    # 3. 정답 라벨 대비 정량 평가
    evaluation = evaluate_run(
        run_id=run_id,
        dataset_version=dataset_version,
        findings=findings,
        ground_truth=ground_truth,
        policy_decisions=policy.decisions,
    )

    # 4. JSON + Markdown 보고서 출력
    json_path, md_path = write_acip_reports(
        output_dir=output_dir,
        run_id=run_id,
        findings=findings,
        evidences=engine.evidences,
        llm_results=llm_results,
        policy_decisions=policy.decisions,
        evaluation=evaluation,
    )

    print(f"[ACIP v3.1 OFFLINE MVP] run_id={run_id} 완료")
    print(f"  - 정량 지표: {evaluation.metrics}")
    print(f"  - JSON 리포트: {json_path}")
    print(f"  - Markdown 리포트: {md_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI / ACIP v3.1 Offline Evidence CLI")
    parser.add_argument(
        "--dataset",
        default="data/synthetic_pilot.json",
        help="오프라인 합성 데이터셋 JSON 경로 (기본값: data/synthetic_pilot.json)",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="JSON 및 Markdown 리포트 출력 디렉터리",
    )
    parser.add_argument(
        "--mode",
        choices=["offline_mock", "api_analysis"],
        default="offline_mock",
        help="실행 모드 선택 (기본값: offline_mock, OpenAI 연동 시 api_analysis)",
    )
    args = parser.parse_args()
    selected_mode = (
        ExecutionMode.API_ANALYSIS if args.mode == "api_analysis" else ExecutionMode.OFFLINE_MOCK
    )
    run_offline_mvp(args.dataset, args.output_dir, mode=selected_mode)


if __name__ == "__main__":
    main()

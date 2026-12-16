from __future__ import annotations

import argparse
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from vsai.acip.evaluation import evaluate_run
from vsai.acip.evidence import EvidenceEngine
from vsai.acip.external_loaders import load_nist_juliet_csv, load_owasp_benchmark_csv
from vsai.acip.ingestion import load_synthetic_dataset
from vsai.acip.llm_adapter import BaseLLMAdapter, MockLLMAdapter, OpenAIACIPAdapter
from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.schemas import EvaluationResult, ExecutionMode
from vsai.configs.settings import LLMConfig
from vsai.core.skill_loader import SkillLoader
from vsai.core.skill_router import SkillRouter


def _load_any_dataset(
    dataset_path: str | Path,
    fmt: str = "auto",
    max_cases: int | None = None,
):
    path = Path(dataset_path)
    resolved_fmt = fmt
    if resolved_fmt == "auto":
        resolved_fmt = "owasp_csv" if path.suffix.lower() == ".csv" else "json"

    if resolved_fmt == "owasp_csv":
        return load_owasp_benchmark_csv(path, max_cases=max_cases)
    if resolved_fmt == "juliet_csv":
        return load_nist_juliet_csv(path, max_cases=max_cases)
    ver, obs, gt = load_synthetic_dataset(path)
    if max_cases is not None:
        obs = obs[:max_cases]
        gt = {o.id: gt[o.id] for o in obs}
    return ver, obs, gt


def run_track(
    track_name: str,
    dataset_path: str | Path,
    adapter: BaseLLMAdapter | None = None,
    mode: ExecutionMode = ExecutionMode.OFFLINE_MOCK,
    model_version: str = "rule-only",
    fmt: str = "auto",
    max_cases: int | None = None,
) -> dict[str, Any]:
    """단일 실험 트랙(규칙 단독 또는 규칙+LLM/RAG 보조)을 실행하고 정량 지표 반환."""
    run_id = f"{track_name}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    policy = PolicyEngine(run_id=run_id, mode=mode, model_version=model_version)
    if mode == ExecutionMode.API_ANALYSIS:
        for tid, req in (
            ("offline_ingest", {"dataset_path"}),
            ("rule_evidence_check", {"observation_id"}),
            ("api_llm_analyze", {"observation_id"}),
        ):
            policy.register_tool(
                ToolSpec(
                    tool_id=tid,
                    allowed_modes=frozenset({ExecutionMode.API_ANALYSIS}),
                    required_args=frozenset(req),
                )
            )

    engine = EvidenceEngine()
    t0 = time.perf_counter()

    policy.require_allow("offline_ingest", args={"dataset_path": str(dataset_path)})
    dataset_version, observations, ground_truth = _load_any_dataset(
        dataset_path, fmt=fmt, max_cases=max_cases
    )

    findings = []
    llm_status_counts: Counter[str] = Counter()
    rag_hits = 0
    ok_calls = 0
    llm_tool_id = "api_llm_analyze" if mode == ExecutionMode.API_ANALYSIS else "mock_llm_analyze"

    for obs in observations:
        policy.require_allow("rule_evidence_check", args={"observation_id": obs.id})
        ev_list, finding = engine.analyze_observation(obs)
        findings.append(finding)

        if adapter is not None:
            policy.require_allow(llm_tool_id, args={"observation_id": obs.id})
            res = adapter.analyze(obs, ev_list)
            llm_status_counts[res.status.value] += 1
            if res.status.value == "OK":
                ok_calls += 1
                if res.candidate_findings and res.candidate_findings[0].get("rag_skills"):
                    rag_hits += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    eval_res: EvaluationResult = evaluate_run(
        run_id=run_id,
        dataset_version=dataset_version,
        findings=findings,
        ground_truth=ground_truth,
        policy_decisions=policy.decisions,
        split="benchmark",
    )

    return {
        "track": track_name,
        "model_version": model_version,
        "dataset_version": dataset_version,
        "elapsed_ms": elapsed_ms,
        "metrics": eval_res.metrics,
        "cwe_breakdown": eval_res.cwe_breakdown,
        "llm_status_counts": dict(llm_status_counts),
        "rag_hit_rate": round(rag_hits / ok_calls, 4) if ok_calls > 0 else 0.0,
        "error_cases": eval_res.error_cases,
    }


def write_benchmark_report(
    results: list[dict[str, Any]],
    output_dir: str | Path = "reports",
) -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = out / f"acip_benchmark_{ts}.md"

    lines = [
        "# ACIP v3.4 Track A 회귀 기준선 비교 리포트 (Regression Smoke Baseline)",
        "",
        "> **주의:** 구조화된 기준선 데이터셋의 `F1 1.0`은 알려진 사례에 대한 **결정론적 회귀 기준선**이며, 실환경 탐지력이나 LLM/RAG 탐지율 향상 폭을 증명하는 지표가 아닙니다.",
        "",
        f"- **실행 시각 (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **데이터셋:** `{results[0]['dataset_version']}` ({results[0]['metrics']['total_cases']}건)",
        "",
        "## 1. 트랙별 정량 지표 비교",
        "",
        "| 트랙 | 모델 | Precision | Recall | F1 | FPR(오탐률) | 보류율 | 무증거 확정 | RAG 적중률 | 소요(ms) | LLM 상태 분포 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in results:
        m = r["metrics"]
        llm_dist = ", ".join(f"{k}:{v}" for k, v in sorted(r["llm_status_counts"].items())) or "-"
        lines.append(
            f"| `{r['track']}` | `{r['model_version']}` | {m['precision']} | {m['recall']} "
            f"| {m['f1']} | {m['false_positive_rate']} | {m['abstention_rate']} "
            f"| {m['confirmed_without_evidence']} | {r.get('rag_hit_rate', 0.0)} | {r['elapsed_ms']} | {llm_dist} |"
        )

    breakdown = results[0].get("cwe_breakdown") or {}
    if breakdown:
        lines.extend(
            [
                "",
                "## 2. CWE별 상세 분포 (TP / FP / FN / TN / 보류)",
                "",
                "| CWE | TP | FP | FN | TN | 보류(Hold) |",
                "| :--- | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for cwe, stat in sorted(breakdown.items()):
            lines.append(
                f"| `{cwe}` | {stat['tp']} | {stat['fp']} | {stat['fn']} | {stat['tn']} | {stat['hold']} |"
            )

    lines.extend(
        [
            "",
            "## 3. 한계 및 해석 기준",
            "- 30건 JSON은 규칙 엔진의 회귀(깨짐) 여부 검증용 기준선입니다.",
            "- 외부 CSV 로더(`owasp_csv`, `juliet_csv`)는 정답 매니페스트 로더이며, 실제 소스 정량 평가에는 AST/Semgrep SARIF 결과를 결합해야 합니다.",
        ]
    )
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def run_benchmark(
    dataset_path: str = "data/cwe_benchmark_30.json",
    output_dir: str = "reports",
    with_api: bool = False,
    use_chroma: bool = False,
    fmt: str = "auto",
    max_cases: int | None = None,
) -> tuple[list[dict[str, Any]], Path]:
    skills = SkillLoader().load_all()
    skill_router = SkillRouter(skills, use_chroma=use_chroma)

    results = [
        run_track(
            "rule_baseline",
            dataset_path,
            adapter=None,
            mode=ExecutionMode.OFFLINE_MOCK,
            fmt=fmt,
            max_cases=max_cases,
        ),
        run_track(
            "rule_plus_mock_llm",
            dataset_path,
            adapter=MockLLMAdapter(),
            mode=ExecutionMode.OFFLINE_MOCK,
            model_version=MockLLMAdapter.MODEL_VERSION,
            fmt=fmt,
            max_cases=max_cases,
        ),
        run_track(
            "rule_plus_mock_rag",
            dataset_path,
            adapter=MockLLMAdapter(skill_router=skill_router),
            mode=ExecutionMode.OFFLINE_MOCK,
            model_version=f"{MockLLMAdapter.MODEL_VERSION}+rag",
            fmt=fmt,
            max_cases=max_cases,
        ),
    ]
    if with_api:
        load_dotenv()
        cfg = LLMConfig()
        results.append(
            run_track(
                "rule_plus_openai",
                dataset_path,
                adapter=OpenAIACIPAdapter(cfg),
                mode=ExecutionMode.API_ANALYSIS,
                model_version=cfg.model,
                fmt=fmt,
                max_cases=max_cases,
            )
        )
        results.append(
            run_track(
                "rule_plus_openai_rag",
                dataset_path,
                adapter=OpenAIACIPAdapter(cfg, skill_router=skill_router),
                mode=ExecutionMode.API_ANALYSIS,
                model_version=f"{cfg.model}+rag",
                fmt=fmt,
                max_cases=max_cases,
            )
        )

    report_path = write_benchmark_report(results, output_dir=output_dir)
    for r in results:
        print(
            f"[{r['track']}] metrics={r['metrics']} rag_hit_rate={r['rag_hit_rate']} "
            f"elapsed={r['elapsed_ms']}ms llm={r['llm_status_counts']}"
        )
    print(f"[ACIP BENCHMARK] 비교 리포트 생성 완료: {report_path}")
    return results, report_path


def main() -> None:
    parser = argparse.ArgumentParser(description="ACIP v3.1 Track A Benchmark CLI")
    parser.add_argument(
        "--dataset",
        default="data/cwe_benchmark_30.json",
        help="평가할 데이터셋 경로 (JSON, OWASP Benchmark CSV, NIST Juliet CSV 지원)",
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=["auto", "json", "owasp_csv", "juliet_csv"],
        default="auto",
        help="데이터셋 포맷 (기본값: auto — .csv는 owasp_csv, .json은 json)",
    )
    parser.add_argument(
        "--max-cases",
        type=int,
        default=None,
        help="대규모 CSV에서 상위 N건만 샘플링해 빠르게 평가할 때 사용",
    )
    parser.add_argument("--output-dir", default="reports", help="리포트 출력 폴더")
    parser.add_argument(
        "--with-api",
        action="store_true",
        help="OpenAI API 및 OpenAI+RAG 트랙도 함께 실행하여 비교",
    )
    parser.add_argument(
        "--use-chroma",
        action="store_true",
        help="RAG 시맨틱 라우터 백엔드로 ChromaDB(logs/chroma_db) 사용",
    )
    args = parser.parse_args()
    run_benchmark(
        args.dataset,
        args.output_dir,
        with_api=args.with_api,
        use_chroma=args.use_chroma,
        fmt=args.fmt,
        max_cases=args.max_cases,
    )


if __name__ == "__main__":
    main()

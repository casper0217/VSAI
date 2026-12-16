from __future__ import annotations

import json
from pathlib import Path

from vsai.acip.schemas import (
    EvaluationResult,
    Evidence,
    Finding,
    LLMCandidateResult,
    PolicyDecision,
)


def write_acip_reports(
    output_dir: str | Path,
    run_id: str,
    findings: list[Finding],
    evidences: dict[str, Evidence],
    llm_results: dict[str, LLMCandidateResult],
    policy_decisions: list[PolicyDecision],
    evaluation: EvaluationResult,
) -> tuple[Path, Path]:
    """ACIP v3.1 JSON 및 Markdown 보고서를 동시에 생성."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    json_path = out / f"acip_report_{run_id}.json"
    md_path = out / f"acip_report_{run_id}.md"

    bundle = {
        "run_id": run_id,
        "evaluation": evaluation.model_dump(),
        "findings": [f.model_dump() for f in findings],
        "evidences": {k: v.model_dump() for k, v in evidences.items()},
        "llm_results": {k: v.model_dump() for k, v in llm_results.items()},
        "policy_decisions": [d.model_dump() for d in policy_decisions],
    }
    json_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")

    m = evaluation.metrics
    lines = [
        f"# ACIP v3.1 오프라인 증거 분석 리포트 (`{run_id}`)",
        "",
        f"- **데이터셋 버전:** `{evaluation.dataset_version}` (split=`{evaluation.split}`, seed=`{evaluation.seed}`)",
        f"- **정량 지표:** Precision=`{m['precision']}`, Recall=`{m['recall']}`, F1=`{m['f1']}`, FPR=`{m['false_positive_rate']}`, 보류율=`{m['abstention_rate']}`",
        f"- **안전 불변 조건:** 증거 없는 CONFIRMED=`{m['confirmed_without_evidence']}`건 / 정책 차단 기록=`{m['policy_denies_recorded']}`건",
        "",
        "---",
        "",
        "## 1. 판정 결과 요약 (Findings)",
        "",
        "| Finding ID | Asset | CWE | 상태 (Status) | 심각도 | 신뢰도 | 연결 증거 수 | LLM 상태 |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for f in findings:
        obs_id = f.id.removeprefix("find-")
        llm_st = llm_results[obs_id].status.value if obs_id in llm_results else "-"
        lines.append(
            f"| `{f.id}` | `{f.asset_id}` | `{f.cwe_id}` | `{f.status.value}` "
            f"| `{f.severity}` | `{f.confidence:.2f}` | {len(f.evidence_ids)} | `{llm_st}` |"
        )

    lines.extend(["", "---", "", "## 2. 확인된 취약점 및 수정 권고", ""])
    for f in findings:
        lines.append(f"### `{f.id}` — `{f.cwe_id}` (`{f.status.value}`)")
        lines.append(f"- **대상 자산:** `{f.asset_id}`")
        lines.append(f"- **검토자:** `{f.reviewer}`")
        lines.append(f"- **수정 권고:** {f.remediation}")
        if f.evidence_ids:
            for eid in f.evidence_ids:
                ev = evidences.get(eid)
                if ev:
                    lines.append(f"- **증거 `{ev.id}`:** [{ev.source_ref}] {ev.claim} (`{ev.provenance}`)")
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path

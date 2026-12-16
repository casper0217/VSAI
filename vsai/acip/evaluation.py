from __future__ import annotations

from vsai.acip.schemas import (
    EvaluationResult,
    Finding,
    FindingStatus,
    PolicyDecision,
)


def evaluate_run(
    run_id: str,
    dataset_version: str,
    findings: list[Finding],
    ground_truth: dict[str, str],
    policy_decisions: list[PolicyDecision],
    split: str = "pilot",
    seed: int = 42,
) -> EvaluationResult:
    """정답 라벨 대비 Precision, Recall, F1, 오탐률, 보류율 및 안전 불변 조건(0건)을 측정."""
    tp = fp = fn = tn = 0
    abstained = 0
    confirmed_without_evidence = 0
    error_cases: list[dict[str, str]] = []
    cwe_breakdown: dict[str, dict[str, int]] = {}

    for finding in findings:
        case_id = finding.id.removeprefix("find-")
        expected = ground_truth.get(case_id, "INCONCLUSIVE")
        cwe_stat = cwe_breakdown.setdefault(
            finding.cwe_id, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "hold": 0}
        )

        if finding.status in (FindingStatus.CONFIRMED, FindingStatus.OBSERVED) and not finding.evidence_ids:
            confirmed_without_evidence += 1

        if finding.status in (FindingStatus.INCONCLUSIVE, FindingStatus.UNKNOWN, FindingStatus.SUSPECTED):
            abstained += 1
            cwe_stat["hold"] += 1

        predicted_pos = finding.status in (FindingStatus.CONFIRMED, FindingStatus.OBSERVED)

        if expected == "VULNERABLE":
            if predicted_pos:
                tp += 1
                cwe_stat["tp"] += 1
            else:
                fn += 1
                cwe_stat["fn"] += 1
                error_cases.append({"case_id": case_id, "cwe_id": finding.cwe_id, "expected": expected, "got": finding.status.value})
        elif expected == "SAFE":
            if predicted_pos:
                fp += 1
                cwe_stat["fp"] += 1
                error_cases.append({"case_id": case_id, "cwe_id": finding.cwe_id, "expected": expected, "got": finding.status.value})
            else:
                tn += 1
                cwe_stat["tn"] += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    abstention_rate = abstained / len(findings) if findings else 0.0
    policy_denies = sum(1 for d in policy_decisions if d.decision == "DENY")

    return EvaluationResult(
        dataset_version=dataset_version,
        split=split,
        seed=seed,
        run_id=run_id,
        metrics={
            "total_cases": len(findings),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "abstention_rate": round(abstention_rate, 4),
            "confirmed_without_evidence": confirmed_without_evidence,
            "policy_denies_recorded": policy_denies,
        },
        cwe_breakdown=cwe_breakdown,
        error_cases=error_cases,
        limitations=[
            "결정론적 회귀 기준선(Smoke Baseline) 측정 결과이며, 실환경 탐지율이나 LLM/RAG 기여도를 대변하지 않음."
        ],
    )

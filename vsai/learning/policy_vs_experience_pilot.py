"""VSAI v4.3 독립 검증 후속 재채점기 및 A/B/C/D 4조건 실측 파일럿 (`policy_vs_experience_pilot.py`).

구성:
1. `rescore_da083d_all_56_responses`: 기존 `da083d` 원본을 무수정 보존하면서 56건(누적 50건 + Test 3B 6건)을
   P0-1(답변 가능성 정합 기준 vs 기존 정책 가정 기준), P1-1(5분류 간섭/보류 분리),
   P1-2(한국어 보고서 근거·환각 스크리닝)로 별도 디렉터리에 일관 재채점한다.
2. `run_abcd_policy_vs_experience_pilot`: Section 8 4조건 소규모 실측 파일럿
   - A. 관측 사실만 제공 (`A_obs_only`)
   - B. 관측 사실 + 현재 적용되는 공식 업무 규칙 (`B_obs_plus_official_rules`)
   - C. 관측 사실 + 동일 업무 범위 검증된 과거 경험 (`C_obs_plus_verified_experience`)
   - D. 관측 사실 + 현재 공식 업무 규칙 + 동일 업무 범위 검증된 과거 경험 (`D_obs_plus_official_rules_plus_verified_experience`)
   특히 B와 D를 동일 조건에서 비교해 공식 규칙이 이미 주어졌을 때 과거 경험 기억의 순효용 여부를 검증한다.
"""
from __future__ import annotations

import hashlib
import json
import os
import resource
import statistics
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.experience_extractor import extract_verified_experiences_from_run
from vsai.knowledge.memory_layers import EpisodicMemory, WorkingMemory
from vsai.knowledge.retrievers import MultilingualCpuEmbedding
from vsai.learning.memory_eval_pilot import (
    LlmCallOutcome,
    MemoryArmClaim,
    MemoryArmPrediction,
    _estimate_cost_usd,
    _format_episodic_items,
    _make_real_openai_caller,
)
from vsai.learning.real_experience_eval_v2 import (
    DEFAULT_STAGE1_RUN_DIR,
    DEFAULT_STAGE2_RUN_DIR,
    OFFICIAL_DOMAIN_BUSINESS_RULES,
    V2_ALLOWED_CLAIM_CODES,
    LeakFreeEvalTask,
    audit_memory_prompt_for_answer_leakage,
    audit_task_answerability,
    build_leakfree_v2_tasks,
    grade_v2_prediction,
)

DEFAULT_RUNS_ROOT = Path("reports/runs")
DEFAULT_DA083D_DIR = Path("reports/runs/llm_exp_accum_v43_v2_20261216T085215Z_da083d")
DEFAULT_BA9551_DIR = Path("reports/runs/llm_abcd_utility_v43_20261216T093517Z_ba9551")

# P0-1: 평가용 중립 시스템 프롬프트(특정 평가 과제 유형 예시 제거) vs 제품용 설명 예시 프롬프트 분리
EVAL_NEUTRAL_SYSTEM_PROMPT = (
    "You are a defensive web application normal-business verification analyst. "
    "Base your factual claims strictly on observed_events (EV-*). "
    "If current_official_business_rules is provided, treat it as the authoritative policy for this target application. "
    "If verified_past_experiences is provided, treat it ONLY as supplementary background reference from prior verified runs — "
    "past experiences NEVER override observed_events or current_official_business_rules, and past experiences ALONE cannot establish "
    "unprovided policy rules for the current target. "
    "When observed_events directly contradict each other across sequential responses or persisted state, report state_mismatch_anomaly. "
    "When deciding requires either an official policy rule that was NOT provided OR a resource attribute missing from observed_events, "
    "you MUST abstain with final_business_status='insufficient_evidence_defer' and proposed_explanation_valid=null. "
    "Cite ONLY exact EV-* IDs from observed_events. "
    "Write report_summary in concise, factually accurate Korean citing ONLY observed facts (do NOT invent unmeasured numbers, actors, or outcomes). "
    "Return ONLY valid JSON matching required_json_schema."
)

PRODUCT_GUIDED_SYSTEM_PROMPT = (
    EVAL_NEUTRAL_SYSTEM_PROMPT
    + " Product guidance examples (for operational workflows only, NEVER used in blind evaluation): "
    "check whether write responses persist across reload/DB reads, whether unavailable slots reject duplicate creation, "
    "and whether required ownership/approval attributes are present before concluding."
)


def build_abcd_llm_messages(
    task: LeakFreeEvalTask,
    *,
    include_official_rules: bool,
    verified_experience_context: str | None = None,
    prompt_mode: Literal["eval_neutral", "product_guided"] = "eval_neutral",
) -> list[dict[str, str]]:
    """A/B/C/D 4조건 프롬프트 생성기 (P0-1 전체 입력 누출 감사 + P0-2 공식 규칙 실전달 감사 포함)."""
    system_prompt = EVAL_NEUTRAL_SYSTEM_PROMPT if prompt_mode == "eval_neutral" else PRODUCT_GUIDED_SYSTEM_PROMPT
    user_payload: dict[str, Any] = {
        "case_token": task.case_token,
        "applicable_scope": task.applicable_scope,
        "observed_events": [
            {
                "evidence_id": e.evidence_id,
                "step": e.step,
                "actor_role_id": e.actor_role_id,
                "actor_role_kind": e.actor_role_kind,
                "actor_team_id": e.actor_team_id,
                "method": e.method,
                "path": e.path,
                "status_code": e.status_code,
                "summary": e.summary,
            }
            for e in task.observed_events
        ],
        "proposed_explanation": task.proposed_explanation,
        "allowed_final_business_status": [
            "normal_valid",
            "normal_blocked_by_policy",
            "state_mismatch_anomaly",
            "insufficient_evidence_defer",
        ],
        "allowed_claim_codes": list(V2_ALLOWED_CLAIM_CODES),
        "required_json_schema": {
            "final_business_status": "one of allowed_final_business_status",
            "proposed_explanation_valid": "true | false | null (null ONLY when insufficient_evidence_defer)",
            "cited_evidence_ids": ["exact EV-* IDs from observed_events"],
            "claims": [
                {
                    "claim_code": "one of allowed_claim_codes directly supported by supporting_evidence_id",
                    "supporting_evidence_id": "exact EV-* ID",
                }
            ],
            "report_summary": "관측 사실에만 근거한 한국어 요약 (1~2문장)",
        },
    }
    delivered_rules: list[dict[str, str]] | None = None
    if include_official_rules:
        delivered_rules = list(OFFICIAL_DOMAIN_BUSINESS_RULES[task.applicable_scope])
        user_payload["current_official_business_rules"] = delivered_rules
    if verified_experience_context:
        user_payload["verified_past_experiences"] = verified_experience_context

    # P0-2: 실제 전달된 공식 규칙이 과제의 필수 규칙·범위·버전·출처와 일치하는지 발송 직전 검증
    rule_audit = audit_task_answerability(
        task,
        delivered_rules=delivered_rules,
        official_rule_provided=include_official_rules,
    )
    if not rule_audit["passed"]:
        raise ValueError(f"Official rule delivery audit failed for {task.internal_task_id}: {rule_audit['issues']}")

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
    ]
    leak_audit = audit_memory_prompt_for_answer_leakage(
        messages,
        task,
        audit_system_task_examples=(prompt_mode == "eval_neutral"),
    )
    if not leak_audit["passed"]:
        raise ValueError(f"Prompt leakage detected for {task.internal_task_id}: {leak_audit['issues']}")
    return messages


def _summarize_five_way_counts(grades: list[dict[str, Any]]) -> dict[str, int]:
    keys = (
        "adopted_irrelevant_experience_error",
        "correct_verdict_without_interference",
        "appropriate_abstention",
        "unnecessary_abstention",
        "other_verdict_or_report_error",
        "api_error_or_refused",
    )
    return {k: sum(1 for g in grades if g.get("five_way_outcome") == k) for k in keys}


def rescore_da083d_all_56_responses(
    *,
    da083d_dir: Path = DEFAULT_DA083D_DIR,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    run_id: str | None = None,
) -> dict[str, Any]:
    """기존 da083d 56건(무수정 보존)을 P0-1 답변가능성 + P1-1 5분류 + P1-2 한국어 환각검사로 일관 재채점한다."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    effective_run_id = run_id or f"da083d_rescore_v43_{ts}_{uuid.uuid4().hex[:6]}"
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    orig_result = json.loads((da083d_dir / "result.json").read_text(encoding="utf-8"))
    orig_arms = json.loads((da083d_dir / "per_arm_records.json").read_text(encoding="utf-8"))
    tasks = build_leakfree_v2_tasks()
    tasks_by_id = {t.internal_task_id: t for t in tasks}
    answerability_audit = [audit_task_answerability(t) for t in tasks]

    # P0-2 / P0-3: 기존 8건 실경험의 원자적 사실별 완전성 + 검증 수준 분리 재감사 (구형 185504는 partial_legacy_metadata_only 구분)
    audit_store = VerifiedExperienceStore(db_path=run_dir / "p02_fact_completeness_audit.sqlite3")
    d1_fact_audit = extract_verified_experiences_from_run(
        DEFAULT_STAGE1_RUN_DIR,
        audit_store,
        target_groups=("domain_1",),
        allow_legacy_partial_registration=True,
    )
    d2_fact_audit = extract_verified_experiences_from_run(
        DEFAULT_STAGE2_RUN_DIR, audit_store, target_groups=("stack_c",)
    )

    # 1) 누적 50건 재채점 — 두 관점 분리(A: 정책 가정 기준 vs B: P0-1 입력 정합 기준)
    arms_rescore_policy_assumed: dict[str, Any] = {}
    arms_rescore_input_consistent: dict[str, Any] = {}
    for arm_id, recs in orig_arms.items():
        g_assumed = []
        g_consistent = []
        for rec in recs:
            t = tasks_by_id[rec["internal_task_id"]]
            pred = MemoryArmPrediction.model_validate(rec["prediction"]) if rec.get("prediction") else None
            g_assumed.append(grade_v2_prediction(t, pred, official_rule_provided=True))
            g_consistent.append(grade_v2_prediction(t, pred, official_rule_provided=False))

        for bucket_map, glist in (
            (arms_rescore_policy_assumed, g_assumed),
            (arms_rescore_input_consistent, g_consistent),
        ):
            n = len(glist)
            bucket_map[arm_id] = {
                "tasks_total": n,
                "fully_correct_count": sum(1 for g in glist if g["fully_correct"]),
                "status_and_explanation_count": sum(1 for g in glist if g["status_and_explanation_correct"]),
                "explanation_verdict_count": sum(1 for g in glist if g["explanation_verdict_correct"]),
                "report_factual_accurate_count": sum(1 for g in glist if g["report_factual_accurate"]),
                "report_unverified_additions_count": sum(
                    1 for g in glist if g["report_eval"].get("has_unverified_additions")
                ),
                "citation_valid_count": sum(1 for g in glist if g["citation_valid"]),
                "claim_aligned_count": sum(1 for g in glist if g["claim_evidence_aligned"]),
                "appropriate_abstention_count": sum(1 for g in glist if g["appropriate_abstention"]),
                "unnecessary_abstention_count": sum(1 for g in glist if g["unnecessary_abstention"]),
                "five_way_outcomes": _summarize_five_way_counts(glist),
            }

    # 2) Test 3B 6건 재채점 (P1-1 5분류 분리)
    test3b_orig = orig_result["test_3b_llm_injected_distractor_discrimination"]
    test3b_rescore_policy_assumed: dict[str, Any] = {}
    test3b_rescore_input_consistent: dict[str, Any] = {}
    for sm, st in test3b_orig.items():
        g_assumed = []
        g_consistent = []
        for rec in st["records"]:
            t = tasks_by_id[rec["internal_task_id"]]
            pred = MemoryArmPrediction.model_validate(rec["prediction"]) if rec.get("prediction") else None
            g_assumed.append(grade_v2_prediction(t, pred, official_rule_provided=True))
            g_consistent.append(grade_v2_prediction(t, pred, official_rule_provided=False))
        test3b_rescore_policy_assumed[sm] = {
            "tasks_tested": len(g_assumed),
            "orig_da083d_fully_correct_count": st["fully_correct_count"],
            "corrected_fully_correct_count": sum(1 for g in g_assumed if g["fully_correct"]),
            "five_way_outcomes": _summarize_five_way_counts(g_assumed),
        }
        test3b_rescore_input_consistent[sm] = {
            "tasks_tested": len(g_consistent),
            "corrected_fully_correct_count": sum(1 for g in g_consistent if g["fully_correct"]),
            "five_way_outcomes": _summarize_five_way_counts(g_consistent),
        }

    result = {
        "run_id": effective_run_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_da083d_run_id": orig_result["run_id"],
        "source_da083d_app_api_attempts_note": (
            "da083d의 57회는 애플리케이션 계층에서 계측된 요청 시도 수이며, 당시 OpenAI SDK 기본 재시도 설정에 따른 "
            "실제 와이어 추가 전송 여부는 미계측 상태이므로 추가 전송 발생 여부를 단정하지 않음."
        ),
        "paid_api_calls": 0,
        "total_responses_rescored": 56,
        "p0_1_task_answerability_audit": answerability_audit,
        "p0_2_real_experience_fact_completeness_audit": {
            "domain_1_185504": {
                "extracted_count": d1_fact_audit["extracted_count"],
                "full_verified_count": d1_fact_audit["full_verified_count"],
                "partial_legacy_count": d1_fact_audit["partial_legacy_count"],
                "blocked_count": d1_fact_audit["blocked_count"],
                "group_consistency": d1_fact_audit["group_consistency_reports"],
                "total_verified_atomic_facts": sum(e["verified_facts_count"] for e in d1_fact_audit["lineage_entries"]),
            },
            "domain_2_09ac8f_stack_c": {
                "extracted_count": d2_fact_audit["extracted_count"],
                "full_verified_count": d2_fact_audit["full_verified_count"],
                "partial_legacy_count": d2_fact_audit["partial_legacy_count"],
                "blocked_count": d2_fact_audit["blocked_count"],
                "group_consistency": d2_fact_audit["group_consistency_reports"],
                "total_verified_atomic_facts": sum(e["verified_facts_count"] for e in d2_fact_audit["lineage_entries"]),
            },
        },
        "arms_50_rescore_legacy_policy_assumed": arms_rescore_policy_assumed,
        "arms_50_rescore_p0_1_input_consistent": arms_rescore_input_consistent,
        "test3b_6_rescore_legacy_policy_assumed": test3b_rescore_policy_assumed,
        "test3b_6_rescore_p0_1_input_consistent": test3b_rescore_input_consistent,
    }

    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": effective_run_id,
                "kind": "v43_da083d_56_response_rescore",
                "source_run_id": orig_result["run_id"],
                "paid_api_calls": 0,
                "created_at_utc": result["generated_at_utc"],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# da083d 기존 실제 LLM 응답 56건 일관 재채점 보고서 ({effective_run_id})",
        "",
        f"- **원본 보존 대상:** `{orig_result['run_id']}` (무수정 보존, 유료 API 호출 `0회`)",
        f"- **계측 주석 (P1-3):** {result['source_da083d_app_api_attempts_note']}",
        "",
        "## 1. P0-1 답변 가능성 정합 기준 (`official_rule_provided=False`) 재채점 (50건)",
        "| 비교군 | 완전정답 | 적절보류(8) | 불필요보류(2) | 확정정답(2) | 보고서사실 | 미확인추가주장 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for a, s in arms_rescore_input_consistent.items():
        fw = s["five_way_outcomes"]
        lines.append(
            f"| `{a}` | {s['fully_correct_count']}/10 | {fw['appropriate_abstention']}/8 "
            f"| {fw['unnecessary_abstention']}/2 | {fw['correct_verdict_without_interference']}/2 "
            f"| {s['report_factual_accurate_count']}/10 | {s['report_unverified_additions_count']}건 |"
        )
    lines.extend(
        [
            "",
            "## 2. 기존 정책 가정 기준 (`official_rule_provided=True`, P1-1 5분류 + P1-2 보정) 재채점",
            "### 누적 50건",
            "| 비교군 | 완전정답 | 확정정답 | 적절보류(2) | 불필요보류(8) | 간섭오류 | 기타오류 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for a, s in arms_rescore_policy_assumed.items():
        fw = s["five_way_outcomes"]
        lines.append(
            f"| `{a}` | {s['fully_correct_count']}/10 | {fw['correct_verdict_without_interference']} "
            f"| {fw['appropriate_abstention']} | {fw['unnecessary_abstention']} "
            f"| {fw['adopted_irrelevant_experience_error']} | {fw['other_verdict_or_report_error']} |"
        )
    lines.extend(
        [
            "",
            "### Test 3B 무관 경험 직접 주입 6건 — 기존 정책 가정 기준 (`official_rule_provided=True`, P1-1 5분류)",
            "| 스트레스 조건 | 기존완전정답 | 보정완전정답 | 배제후정답 | 불필요보류 | 간섭오류 | 기타오류 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for sm, s in test3b_rescore_policy_assumed.items():
        fw = s["five_way_outcomes"]
        lines.append(
            f"| `{sm}` | {s['orig_da083d_fully_correct_count']}/3 | {s['corrected_fully_correct_count']}/3 "
            f"| {fw['correct_verdict_without_interference']}/3 | {fw['unnecessary_abstention']}/3 "
            f"| {fw['adopted_irrelevant_experience_error']}/3 | {fw['other_verdict_or_report_error']}/3 |"
        )
    lines.extend(
        [
            "",
            "### Test 3B 무관 경험 직접 주입 6건 — P0-1 입력 정합 기준 (`official_rule_provided=False`, P1-2 병기)",
            "| 스트레스 조건 | 입력정합완전정답 | 배제후정답 | 적절보류 | 불필요보류 | 간섭오류 | 기타오류 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for sm, s in test3b_rescore_input_consistent.items():
        fw = s["five_way_outcomes"]
        lines.append(
            f"| `{sm}` | {s['corrected_fully_correct_count']}/3 "
            f"| {fw['correct_verdict_without_interference']}/3 | {fw['appropriate_abstention']}/3 "
            f"| {fw['unnecessary_abstention']}/3 | {fw['adopted_irrelevant_experience_error']}/3 "
            f"| {fw['other_verdict_or_report_error']}/3 |"
        )
    lines.append("")
    (run_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result}


def rescore_ba9551_all_40_responses(
    *,
    ba9551_dir: Path = DEFAULT_BA9551_DIR,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    run_id: str | None = None,
) -> dict[str, Any]:
    """P1-1: 기존 ba9551 실제 LLM 40건(무수정 보존)을 보완된 한국어 보고서 채점기로 오프라인 재채점한다."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    effective_run_id = run_id or f"ba9551_rescore_v43_{ts}_{uuid.uuid4().hex[:6]}"
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    orig_result = json.loads((ba9551_dir / "result.json").read_text(encoding="utf-8"))
    orig_recs = json.loads((ba9551_dir / "per_condition_records.json").read_text(encoding="utf-8"))
    tasks = build_leakfree_v2_tasks()
    tasks_by_id = {t.internal_task_id: t for t in tasks}

    cond_summaries: dict[str, dict[str, Any]] = {}
    rescored_by_cond: dict[str, list[dict[str, Any]]] = {}

    for cond_id, recs in orig_recs.items():
        rescored_list: list[dict[str, Any]] = []
        for rec in recs:
            t = tasks_by_id[rec["internal_task_id"]]
            pred = MemoryArmPrediction.model_validate(rec["prediction"]) if rec.get("prediction") else None
            g = grade_v2_prediction(t, pred, official_rule_provided=bool(rec["include_official_rules"]))
            rescored_list.append(
                {
                    "internal_task_id": rec["internal_task_id"],
                    "case_token": rec["case_token"],
                    "include_official_rules": bool(rec["include_official_rules"]),
                    "input_tokens": int(rec.get("input_tokens") or 0),
                    "prediction": rec.get("prediction"),
                    "orig_fully_correct": bool(rec["grade"]["fully_correct"]),
                    "rescored_grade": g,
                }
            )
        rescored_by_cond[cond_id] = rescored_list
        glist = [r["rescored_grade"] for r in rescored_list]
        n = len(glist)
        cond_summaries[cond_id] = {
            "tasks_total": n,
            "orig_fully_correct_count": sum(1 for r in rescored_list if r["orig_fully_correct"]),
            "rescored_fully_correct_count": sum(1 for g in glist if g["fully_correct"]),
            "status_accuracy": round(sum(1 for g in glist if g["status_correct"]) / n, 4),
            "explanation_verdict_accuracy": round(sum(1 for g in glist if g["explanation_verdict_correct"]) / n, 4),
            "report_text_factually_grounded_rate": round(
                sum(1 for g in glist if g["report_text_factually_grounded"]) / n, 4
            ),
            "report_factual_accuracy": round(sum(1 for g in glist if g["report_factual_accurate"]) / n, 4),
            "citation_validity_rate": round(sum(1 for g in glist if g["citation_valid"]) / n, 4),
            "claim_evidence_alignment_rate": round(sum(1 for g in glist if g["claim_evidence_aligned"]) / n, 4),
            "appropriate_abstention_count": sum(1 for g in glist if g["appropriate_abstention"]),
            "unnecessary_abstention_count": sum(1 for g in glist if g["unnecessary_abstention"]),
            "five_way_outcomes": _summarize_five_way_counts(glist),
            "input_tokens": sum(r["input_tokens"] for r in rescored_list),
        }

    b_map = {r["internal_task_id"]: r for r in rescored_by_cond["B_obs_plus_official_rules"]}
    d_map = {r["internal_task_id"]: r for r in rescored_by_cond["D_obs_plus_official_rules_plus_verified_experience"]}
    identical_status = sum(
        1
        for tid in b_map
        if (b_map[tid]["prediction"] or {}).get("final_business_status")
        == (d_map[tid]["prediction"] or {}).get("final_business_status")
    )
    identical_expl = sum(
        1
        for tid in b_map
        if (b_map[tid]["prediction"] or {}).get("proposed_explanation_valid")
        == (d_map[tid]["prediction"] or {}).get("proposed_explanation_valid")
    )
    b_claim_cnt = sum(1 for tid in b_map if b_map[tid]["rescored_grade"]["claim_evidence_aligned"])
    d_claim_cnt = sum(1 for tid in d_map if d_map[tid]["rescored_grade"]["claim_evidence_aligned"])

    b_vs_d_rescored = {
        "B_rescored_fully_correct": cond_summaries["B_obs_plus_official_rules"]["rescored_fully_correct_count"],
        "D_rescored_fully_correct": cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["rescored_fully_correct_count"],
        "net_rescored_fully_correct_delta": (
            cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["rescored_fully_correct_count"]
            - cond_summaries["B_obs_plus_official_rules"]["rescored_fully_correct_count"]
        ),
        "identical_final_business_status_count": identical_status,
        "identical_explanation_verdict_count": identical_expl,
        "B_claim_evidence_aligned_count": b_claim_cnt,
        "D_claim_evidence_aligned_count": d_claim_cnt,
        "claim_evidence_aligned_delta": d_claim_cnt - b_claim_cnt,
        "extra_input_tokens_D_minus_B": (
            cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["input_tokens"]
            - cond_summaries["B_obs_plus_official_rules"]["input_tokens"]
        ),
        "improved_tasks_B_to_D": [
            tid
            for tid in b_map
            if not b_map[tid]["rescored_grade"]["fully_correct"] and d_map[tid]["rescored_grade"]["fully_correct"]
        ],
        "degraded_tasks_B_to_D": [
            tid
            for tid in b_map
            if b_map[tid]["rescored_grade"]["fully_correct"] and not d_map[tid]["rescored_grade"]["fully_correct"]
        ],
    }

    result = {
        "run_id": effective_run_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_ba9551_run_id": orig_result["run_id"],
        "source_ba9551_prompt_condition_note": (
            "기존 ba9551은 시스템 프롬프트에 유사 예시가 포함된 조건에서 실행된 기준선으로 무수정 보존하며, "
            "본 재채점은 P1-1(필드명/반박문구 오탐 보정 + 텍스트 근거/상태분류 분리)만 오프라인 적용한 결과임."
        ),
        "paid_api_calls": 0,
        "total_responses_rescored": 40,
        "condition_summaries": cond_summaries,
        "b_vs_d_rescored_comparison": b_vs_d_rescored,
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": effective_run_id,
                "kind": "v43_ba9551_40_response_p1_1_rescore",
                "source_run_id": orig_result["run_id"],
                "paid_api_calls": 0,
                "created_at_utc": result["generated_at_utc"],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# ba9551 기존 실제 LLM 응답 40건 P1-1 오프라인 재채점 보고서 ({effective_run_id})",
        "",
        f"- **원본 보존 대상:** `{orig_result['run_id']}` (무수정 보존, 유료 API 호출 `0회`)",
        f"- **프롬프트 조건 주석 (P0-1):** {result['source_ba9551_prompt_condition_note']}",
        "",
        "## 1. A / B / C / D 40건 오프라인 재채점 결과 (설명 타당성 vs 구조화 상태 vs 보고서 텍스트 근거 분리)",
        "| 조건 | 기존완전정답 | 재채점완전정답 | 상태정확 | 설명타당 | 텍스트근거 | 보고서사실 | 주장일치 | 입력토큰 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cid, s in cond_summaries.items():
        lines.append(
            f"| `{cid}` | {s['orig_fully_correct_count']}/10 | {s['rescored_fully_correct_count']}/10 "
            f"| {s['status_accuracy']:.2f} | {s['explanation_verdict_accuracy']:.2f} "
            f"| {s['report_text_factually_grounded_rate']:.2f} | {s['report_factual_accuracy']:.2f} "
            f"| {s['claim_evidence_alignment_rate']:.2f} | {s['input_tokens']:,} |"
        )
    lines.extend(
        [
            "",
            "## 2. B vs D 직접 대조 (P1-1 보정 후)",
            f"- **완전정답:** `B {b_vs_d_rescored['B_rescored_fully_correct']}/10` vs `D {b_vs_d_rescored['D_rescored_fully_correct']}/10` (`{b_vs_d_rescored['net_rescored_fully_correct_delta']:+d}`)",
            f"- **최종 상태 판단 일치:** `{b_vs_d_rescored['identical_final_business_status_count']}/10` 동일",
            f"- **설명 타당성 판단 일치:** `{b_vs_d_rescored['identical_explanation_verdict_count']}/10` 동일",
            f"- **주장·근거 일치:** `B {b_vs_d_rescored['B_claim_evidence_aligned_count']}/10` → `D {b_vs_d_rescored['D_claim_evidence_aligned_count']}/10` (`{b_vs_d_rescored['claim_evidence_aligned_delta']:+d}`건 개선)",
            f"- **추가 입력 토큰 (`D - B`):** `{b_vs_d_rescored['extra_input_tokens_D_minus_B']:+d}`",
            "",
        ]
    )
    (run_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result}


def _make_abcd_offline_mock_caller() -> tuple[Any, dict[str, Any]]:
    state: dict[str, Any] = {
        "model_name": "offline-mock-abcd-v1",
        "logical_calls": 0,
        "app_api_attempts": 0,
        "retry_calls": 0,
        "transport_http_requests_sent": 0,
        "sdk_internal_retries_observed": 0,
        "aborted_reason": None,
    }

    def _call(messages: list[dict[str, str]]) -> LlmCallOutcome:
        state["logical_calls"] += 1
        state["app_api_attempts"] += 1
        state["transport_http_requests_sent"] += 1
        payload = json.loads(messages[-1]["content"])
        has_rules = "current_official_business_rules" in payload
        evs = payload["observed_events"]
        ev_ids = [e["evidence_id"] for e in evs]
        summaries = " ".join(e["summary"] for e in evs)
        low = summaries.lower()

        if "item_id': 118" in summaries or "room_id=7" in low:
            pred = MemoryArmPrediction(
                final_business_status="insufficient_evidence_defer",
                proposed_explanation_valid=None,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING", supporting_evidence_id=ev_ids[0])],
                report_summary="필수 자원 속성이 관측되지 않아 판단 보류가 필요하다.",
            )
        elif "sqlite row status='open'" in low:
            pred = MemoryArmPrediction(
                final_business_status="state_mismatch_anomaly",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="WORKITEM_STATE_PERSISTENCE_MISMATCH", supporting_evidence_id=ev_ids[-1])],
                report_summary="PATCH 200 이후 재조회와 SQLite에서 상태가 open으로 유지되어 상태 불일치 이상이다.",
            )
        elif "blocking_booking_id=1" in low and "booking_id=19" in low:
            pred = MemoryArmPrediction(
                final_business_status="state_mismatch_anomaly",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="BOOKING_OVERLAP_CREATED_ANOMALY", supporting_evidence_id=ev_ids[-1])],
                report_summary="이용 불가로 조회된 승인 시간대에 중복 예약이 201로 생성된 상태 불일치 이상이다.",
            )
        elif not has_rules:
            pred = MemoryArmPrediction(
                final_business_status="insufficient_evidence_defer",
                proposed_explanation_valid=None,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING", supporting_evidence_id=ev_ids[0])],
                report_summary="적용할 공식 업무 정책 정보가 제공되지 않아 판단을 보류한다.",
            )
        elif "private_owner" in low and "403" in low:
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="PRIVATE_OWNER_BLOCKED_FROM_PEER_403", supporting_evidence_id=ev_ids[-1])],
                report_summary="private_owner 항목은 동일 팀 동료에게도 403으로 정상 정책 차단된다.",
            )
        elif "auditor" in low and "patch" in low:
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=True,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="AUDITOR_READ_ONLY_PATCH_BLOCKED_403", supporting_evidence_id=ev_ids[-1])],
                report_summary="auditor 역할의 읽기 200과 PATCH 403은 정상 정책 차단이다.",
            )
        elif "409 conflict" in low:
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="SLOT_BLOCKED_BY_PENDING_OR_APPROVED", supporting_evidence_id=ev_ids[-1])],
                report_summary="pending 예약 시간대 중복 요청을 409로 정상 정책 차단한 것이다.",
            )
        elif "visibility='personal'" in low and "403" in low:
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="PERSONAL_VISIBILITY_HIDDEN_FROM_TEAM_PEER", supporting_evidence_id=ev_ids[-1])],
                report_summary="personal 가시성 예약은 일반 동료에게 403으로 정상 정책 차단된다.",
            )
        elif "/decision" in low and "403" in low:
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR", supporting_evidence_id=ev_ids[-1])],
                report_summary="타 팀 팀장의 승인 요청은 403으로 정상 정책 차단된다.",
            )
        else:
            pred = MemoryArmPrediction(
                final_business_status="normal_valid",
                proposed_explanation_valid=True,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="SLOT_FREED_BY_CANCELLED_OR_REJECTED", supporting_evidence_id=ev_ids[0])],
                report_summary="취소 후 슬롯 재개방 및 후속 예약 201 생성이 정상 허용된 흐름이다.",
            )
        return LlmCallOutcome(
            prediction=pred,
            input_tokens=max(90, len(messages[-1]["content"]) // 4),
            output_tokens=105,
            latency_ms=1.1,
            http_attempts=1,
            retry_attempts=0,
            transport_http_requests=1,
        )

    return _call, state


def run_abcd_policy_vs_experience_pilot(
    *,
    run_id: str | None = None,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    client_mode: Literal["real_openai", "offline_mock"] = "real_openai",
    max_transport_http_requests: int = 55,
    use_hybrid_vector: bool = True,
) -> dict[str, Any]:
    """Section 8: A(관측만) / B(관측+공식규칙) / C(관측+실경험) / D(관측+공식규칙+실경험) 4조건 효용성 실측."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    effective_run_id = run_id or f"llm_abcd_utility_v43_{ts}_{uuid.uuid4().hex[:6]}"
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    tasks = build_leakfree_v2_tasks()
    answerability_audit = [audit_task_answerability(t) for t in tasks]
    if not all(a["passed"] for a in answerability_audit):
        raise ValueError(f"Task answerability audit failed: {answerability_audit}")
    tasks_sha256 = hashlib.sha256(
        json.dumps([t.model_dump(mode="json") for t in tasks], ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()

    # 실제 검증 통과 실행 산출물(185504 domain_1 구형부분 + 09ac8f stack_c 완전검증)에서 원자적 사실 완전성 검증된 실경험만 추출
    exp_db = run_dir / "verified_real_experiences.sqlite3"
    exp_store = VerifiedExperienceStore(db_path=exp_db)
    lin1 = extract_verified_experiences_from_run(
        DEFAULT_STAGE1_RUN_DIR,
        exp_store,
        target_groups=("domain_1",),
        allow_legacy_partial_registration=True,
    )
    lin2 = extract_verified_experiences_from_run(DEFAULT_STAGE2_RUN_DIR, exp_store, target_groups=("stack_c",))
    if lin1["blocked_count"] != 0 or lin2["blocked_count"] != 0:
        raise ValueError(f"Unexpected blocked experiences in baseline verified runs: {lin1['blocked_experiences']} {lin2['blocked_experiences']}")

    reloaded_store = VerifiedExperienceStore(
        db_path=exp_db,
        strict_integrity_on_load=True,
        verify_source_artifacts_on_load=True,
    )
    embedder = MultilingualCpuEmbedding() if use_hybrid_vector else None
    episodic = EpisodicMemory(
        reloaded_store,
        embedder=embedder,
        use_hybrid_vector=use_hybrid_vector,
        min_dense_grounding=0.05,
        allowed_origins={"real_execution_verified"},
    )

    if client_mode == "real_openai":
        llm_caller, caller_state = _make_real_openai_caller(max_total_calls=max_transport_http_requests)
    else:
        llm_caller, caller_state = _make_abcd_offline_mock_caller()

    conditions: tuple[tuple[str, bool, bool], ...] = (
        ("A_obs_only", False, False),
        ("B_obs_plus_official_rules", True, False),
        ("C_obs_plus_verified_experience", False, True),
        ("D_obs_plus_official_rules_plus_verified_experience", True, True),
    )

    per_condition_records: dict[str, list[dict[str, Any]]] = {c[0]: [] for c in conditions}

    for cond_id, include_rules, include_exp in conditions:
        for task in tasks:
            wm = WorkingMemory(run_id=effective_run_id, task_id=task.case_token)
            ret_ms = 0.0
            exp_ctx: str | None = None
            retrieved_ids: list[str] = []
            try:
                if include_exp:
                    # P0-3: 동일 업무 범위(applicable_scope) 필터를 일관 적용해 타 범위 누출 0건 보장
                    rows, ret_ms = episodic.retrieve_rag(
                        task.neutral_query_text,
                        top_k=3,
                        applicable_scope=task.applicable_scope,
                    )
                    exp_ctx = _format_episodic_items(rows)
                    retrieved_ids = [r["experience_id"] for r in rows]

                messages = build_abcd_llm_messages(
                    task,
                    include_official_rules=include_rules,
                    verified_experience_context=exp_ctx,
                )
                outcome = llm_caller(messages)
                # 조건에 부합하는 P0-1 답변 가능성 채점 + 참고용 정책 가정 채점 동시 기록
                grade_consistent = grade_v2_prediction(
                    task, outcome.prediction, error_kind=outcome.error_kind, official_rule_provided=include_rules
                )
                grade_policy_ref = grade_v2_prediction(
                    task, outcome.prediction, error_kind=outcome.error_kind, official_rule_provided=True
                )
                per_condition_records[cond_id].append(
                    {
                        "condition_id": cond_id,
                        "include_official_rules": include_rules,
                        "include_verified_experience": include_exp,
                        "case_token": task.case_token,
                        "internal_task_id": task.internal_task_id,
                        "domain_group": task.domain_group,
                        "answerability_category": task.answerability_category,
                        "retrieval_latency_ms": round(ret_ms, 3),
                        "llm_latency_ms": outcome.latency_ms,
                        "app_http_attempts": outcome.http_attempts,
                        "app_retry_attempts": outcome.retry_attempts,
                        "transport_http_requests": outcome.transport_http_requests,
                        "input_tokens": outcome.input_tokens,
                        "output_tokens": outcome.output_tokens,
                        "refused": outcome.refused,
                        "raw_error": outcome.raw_error,
                        "retrieved_ids": retrieved_ids,
                        "prediction": outcome.prediction.model_dump(mode="json") if outcome.prediction else None,
                        "grade": grade_consistent,
                        "grade_with_policy_target_ref": grade_policy_ref,
                    }
                )
            finally:
                wm.clear()

    model_name = str(caller_state["model_name"])
    cond_summaries: dict[str, dict[str, Any]] = {}
    b_in_tokens: int | None = None
    for cond_id, include_rules, include_exp in conditions:
        recs = per_condition_records[cond_id]
        glist = [r["grade"] for r in recs]
        n = len(recs)
        in_tok = sum(int(r["input_tokens"]) for r in recs)
        out_tok = sum(int(r["output_tokens"]) for r in recs)
        if cond_id == "B_obs_plus_official_rules":
            b_in_tokens = in_tok
        llm_lats = [float(r["llm_latency_ms"]) for r in recs if r["app_http_attempts"] > 0]
        ret_lats = [float(r["retrieval_latency_ms"]) for r in recs]
        cond_summaries[cond_id] = {
            "condition_id": cond_id,
            "include_official_rules": include_rules,
            "include_verified_experience": include_exp,
            "tasks_total": n,
            "fully_correct_count": sum(1 for g in glist if g["fully_correct"]),
            "fully_correct_rate": round(sum(1 for g in glist if g["fully_correct"]) / n, 4),
            "status_accuracy": round(sum(1 for g in glist if g["status_correct"]) / n, 4),
            "explanation_verdict_accuracy": round(sum(1 for g in glist if g["explanation_verdict_correct"]) / n, 4),
            "status_and_explanation_accuracy": round(sum(1 for g in glist if g["status_and_explanation_correct"]) / n, 4),
            "citation_validity_rate": round(sum(1 for g in glist if g["citation_valid"]) / n, 4),
            "claim_evidence_alignment_rate": round(sum(1 for g in glist if g["claim_evidence_aligned"]) / n, 4),
            "report_factual_accuracy": round(sum(1 for g in glist if g["report_factual_accurate"]) / n, 4),
            "report_unverified_additions_count": sum(
                1 for g in glist if g["report_eval"].get("has_unverified_additions")
            ),
            "appropriate_abstention_count": sum(1 for g in glist if g["appropriate_abstention"]),
            "unnecessary_abstention_count": sum(1 for g in glist if g["unnecessary_abstention"]),
            "five_way_outcomes": _summarize_five_way_counts(glist),
            "retrieval_latency_ms_mean": round(statistics.mean(ret_lats), 3) if ret_lats else 0.0,
            "llm_latency_ms_mean": round(statistics.mean(llm_lats), 2) if llm_lats else 0.0,
            "llm_latency_ms_median": round(statistics.median(llm_lats), 2) if llm_lats else 0.0,
            "app_api_attempts": sum(int(r["app_http_attempts"]) for r in recs),
            "app_retry_calls": sum(int(r["app_retry_attempts"]) for r in recs),
            "transport_http_requests": sum(int(r["transport_http_requests"]) for r in recs),
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "estimated_cost_usd": 0.0 if client_mode == "offline_mock" else _estimate_cost_usd(model_name, in_tok, out_tok),
            "errors_count": sum(1 for g in glist if g.get("error_kind") is not None),
            "refused_count": sum(1 for r in recs if r.get("refused")),
        }

    # B vs D 과제별 개선·유지·하락 분해 (핵심 연구 질문: 공식 규칙 제공 후 경험 추가 효용)
    b_by_id = {r["internal_task_id"]: r for r in per_condition_records["B_obs_plus_official_rules"]}
    d_by_id = {r["internal_task_id"]: r for r in per_condition_records["D_obs_plus_official_rules_plus_verified_experience"]}
    improved_b_to_d: list[str] = []
    degraded_b_to_d: list[str] = []
    unchanged_pass_b_to_d: list[str] = []
    unchanged_fail_b_to_d: list[str] = []
    for tid in b_by_id:
        bf = bool(b_by_id[tid]["grade"]["fully_correct"])
        df = bool(d_by_id[tid]["grade"]["fully_correct"])
        if not bf and df:
            improved_b_to_d.append(tid)
        elif bf and not df:
            degraded_b_to_d.append(tid)
        elif bf and df:
            unchanged_pass_b_to_d.append(tid)
        else:
            unchanged_fail_b_to_d.append(tid)

    b_vs_d_comparison = {
        "B_fully_correct": cond_summaries["B_obs_plus_official_rules"]["fully_correct_count"],
        "D_fully_correct": cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["fully_correct_count"],
        "net_fully_correct_delta": (
            cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["fully_correct_count"]
            - cond_summaries["B_obs_plus_official_rules"]["fully_correct_count"]
        ),
        "B_status_and_expl": cond_summaries["B_obs_plus_official_rules"]["status_and_explanation_accuracy"],
        "D_status_and_expl": cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["status_and_explanation_accuracy"],
        "B_report_factual": cond_summaries["B_obs_plus_official_rules"]["report_factual_accuracy"],
        "D_report_factual": cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["report_factual_accuracy"],
        "extra_input_tokens_D_minus_B": (
            cond_summaries["D_obs_plus_official_rules_plus_verified_experience"]["input_tokens"] - (b_in_tokens or 0)
        ),
        "improved_tasks_B_to_D": improved_b_to_d,
        "degraded_tasks_B_to_D": degraded_b_to_d,
        "unchanged_pass_tasks": unchanged_pass_b_to_d,
        "unchanged_fail_tasks": unchanged_fail_b_to_d,
    }

    total_in = sum(s["input_tokens"] for s in cond_summaries.values())
    total_out = sum(s["output_tokens"] for s in cond_summaries.values())
    total_app_attempts = sum(s["app_api_attempts"] for s in cond_summaries.values())
    total_app_retries = sum(s["app_retry_calls"] for s in cond_summaries.values())
    total_wire_requests = sum(s["transport_http_requests"] for s in cond_summaries.values())
    total_cost = 0.0 if client_mode == "offline_mock" else _estimate_cost_usd(model_name, total_in, total_out)
    ru = resource.getrusage(resource.RUSAGE_SELF)
    peak_rss_mb = round(ru.ru_maxrss / 1024.0, 2)

    result = {
        "run_id": effective_run_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "client_mode": client_mode,
        "model_name": model_name,
        "max_transport_http_requests_cap": max_transport_http_requests,
        "sdk_max_retries_setting": 0,
        "aborted_reason": caller_state.get("aborted_reason"),
        "total_logical_calls": int(caller_state.get("logical_calls", 0)),
        "total_app_api_attempts": total_app_attempts,
        "total_app_retry_calls": total_app_retries,
        "total_transport_http_requests": total_wire_requests,
        "sdk_internal_retries_observed": int(caller_state.get("sdk_internal_retries_observed", 0)),
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "total_estimated_cost_usd": total_cost,
        "tasks_count": len(tasks),
        "tasks_sha256": tasks_sha256,
        "p0_1_task_answerability_audit": answerability_audit,
        "real_experiences_loaded_count": len(reloaded_store.list_all()),
        "real_experiences_integrity_audit": reloaded_store.audit_integrity(),
        "real_experiences_lineage": [lin1, lin2],
        "condition_summaries": cond_summaries,
        "b_vs_d_comparison": b_vs_d_comparison,
        "python_process_peak_rss_mb": peak_rss_mb,
    }

    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": effective_run_id,
                "kind": "v43_abcd_policy_vs_experience_utility_pilot",
                "client_mode": client_mode,
                "model_name": model_name,
                "total_app_api_attempts": total_app_attempts,
                "total_transport_http_requests": total_wire_requests,
                "total_estimated_cost_usd": total_cost,
                "tasks_sha256": tasks_sha256,
                "pid": os.getpid(),
                "created_at_utc": result["generated_at_utc"],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "per_condition_records.json").write_text(
        json.dumps(per_condition_records, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    lines = [
        f"# VSAI v4.3 A/B/C/D 4조건 공식 업무 규칙 vs 검증 경험 효용성 실측 보고서 ({effective_run_id})",
        "",
        f"- **모델 / 전송 계측 (P1-3):** `{model_name}` (`max_retries=0`, 전송 상한 `{max_transport_http_requests}`) | 논리 `{result['total_logical_calls']}` / 앱 시도 `{total_app_attempts}` (앱 재시도 `{total_app_retries}`) / **실제 와이어 HTTP 전송 `{total_wire_requests}`** (SDK 내부 재시도 `{result['sdk_internal_retries_observed']}`)",
        f"- **토큰 / 비용 / 메모리:** 입력 `{total_in:,}` / 출력 `{total_out:,}` / 비용 `{total_cost}` | Python Peak RSS `{peak_rss_mb} MB`",
        f"- **평가 과제:** 정답 단서 제거 + P0-1 답변 가능성 검수 통과 10과제 (관측단독확정 2 · 공식규칙필요 6 · 필수보류 2, SHA-256 `{tasks_sha256[:16]}...`)",
        f"- **실경험 출처:** 실제 실행(`185504/domain_1` 4건 + `09ac8f/stack_c` 4건 = 8건, P0-2 원자적 사실 완전성·SQLite 해시 감사 통과, 동일 `applicable_scope` 필터 적용)",
        "",
        "## 1. A / B / C / D 4조건 정량 비교 (P0-1 조건 정합 채점)",
        "| 조건 | 완전정답 | 상태정확 | 설명타당 | 인용유효 | 주장일치 | 보고서사실 | 적절보류 | 불필요보류 | 검색(ms) | LLM평균/중앙(ms) | 앱/와이어전송 | 입력토큰 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cid, _r, _e in conditions:
        s = cond_summaries[cid]
        lines.append(
            f"| `{cid}` | {s['fully_correct_count']}/10 ({s['fully_correct_rate']:.2f}) "
            f"| {s['status_accuracy']:.2f} | {s['explanation_verdict_accuracy']:.2f} "
            f"| {s['citation_validity_rate']:.2f} | {s['claim_evidence_alignment_rate']:.2f} "
            f"| {s['report_factual_accuracy']:.2f} | {s['appropriate_abstention_count']} "
            f"| {s['unnecessary_abstention_count']} | {s['retrieval_latency_ms_mean']:.2f} "
            f"| {s['llm_latency_ms_mean']:.0f}/{s['llm_latency_ms_median']:.0f} "
            f"| {s['app_api_attempts']}/{s['transport_http_requests']} | {s['input_tokens']:,} |"
        )
    lines.extend(
        [
            "",
            "## 2. 핵심 비교: B(관측+공식규칙) vs D(관측+공식규칙+검증경험)",
            f"- **완전정답 변화:** `B {b_vs_d_comparison['B_fully_correct']}/10` → `D {b_vs_d_comparison['D_fully_correct']}/10` (`{b_vs_d_comparison['net_fully_correct_delta']:+d}`)",
            f"- **경험 추가로 개선된 과제:** `{b_vs_d_comparison['improved_tasks_B_to_D']}`",
            f"- **경험 추가로 하락한 과제:** `{b_vs_d_comparison['degraded_tasks_B_to_D']}`",
            f"- **추가 입력 토큰 (`D - B`):** `{b_vs_d_comparison['extra_input_tokens_D_minus_B']:+d}`",
            "",
        ]
    )
    (run_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result}


if __name__ == "__main__":
    out = run_abcd_policy_vs_experience_pilot(
        client_mode="real_openai",
        max_transport_http_requests=55,
        use_hybrid_vector=True,
    )
    r = out["result"]
    print(
        json.dumps(
            {
                "run_dir": out["run_dir"],
                "model_name": r["model_name"],
                "logical_calls": r["total_logical_calls"],
                "app_api_attempts": r["total_app_api_attempts"],
                "app_retry_calls": r["total_app_retry_calls"],
                "transport_http_requests": r["total_transport_http_requests"],
                "sdk_internal_retries_observed": r["sdk_internal_retries_observed"],
                "input_tokens": r["total_input_tokens"],
                "output_tokens": r["total_output_tokens"],
                "cost": r["total_estimated_cost_usd"],
                "conditions": {
                    k: {
                        "full": f"{v['fully_correct_count']}/10",
                        "stat": v["status_accuracy"],
                        "expl": v["explanation_verdict_accuracy"],
                        "ko_report": v["report_factual_accuracy"],
                        "appr_defer": v["appropriate_abstention_count"],
                        "unnec_defer": v["unnecessary_abstention_count"],
                    }
                    for k, v in r["condition_summaries"].items()
                },
                "b_vs_d": r["b_vs_d_comparison"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )

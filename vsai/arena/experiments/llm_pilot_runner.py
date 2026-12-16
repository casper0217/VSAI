from __future__ import annotations

import argparse
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from vsai.arena.cycle_runner import (
    allocate_opaque_shuffled_cases,
    verify_initial_surface_indistinguishability,
)
from vsai.arena.llm_solver import ARENA_LLM_PROMPT_VERSION, OpenAIArenaSolver
from vsai.arena.schemas import (
    CaseGradeResult,
    SealedProblemBundle,
    SolverSubmission,
)
from vsai.arena.setter_and_validator import (
    IndependentProblemValidator,
    MockDeclarativeSetter,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    IsolatedProblemSandbox,
    run_fixed_sequence_solver,
    run_hypothesis_driven_solver,
)

INPUT_CASE_VERSION_BASE = "mock-setter-workspace-doc-portal-v1"


def generate_unique_run_id(prefix: str = "arena_llm_pilot") -> str:
    """매 실행마다 덮어쓰기를 방지하는 고유 run_id 생성."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}_{ts}_{uuid.uuid4().hex[:6]}"


def _aggregate_pilot_strategy(
    strategy_name: str,
    category_label: str,
    grades: list[CaseGradeResult],
    submissions: list[SolverSubmission],
    live_http_requests: int,
    execution_status: str = "EXECUTED",
    status_note: str = "",
) -> dict[str, Any]:
    total = len(grades)
    label_ok = sum(1 for g in grades if g.label_correct)
    cite_ok = sum(1 for g in grades if g.citation_valid)
    claim_ok = sum(1 for g in grades if g.claim_consistent_with_evidence)
    justified = sum(1 for g in grades if g.justified_conclusion)
    fp_normal = sum(1 for g in grades if g.false_violation_on_normal)

    total_exps = sum(g.experiments_used for g in grades)
    total_turns = sum(len(s.turns) for s in submissions)
    total_extra_turns = sum(
        s.llm_telemetry.extra_turns if s.llm_telemetry is not None else max(0, len(s.turns) - 1)
        for s in submissions
    )
    total_model_calls = sum(
        s.llm_telemetry.model_calls if s.llm_telemetry is not None else 0 for s in submissions
    )
    total_tokens = sum(
        s.llm_telemetry.total_tokens if s.llm_telemetry is not None else 0 for s in submissions
    )
    costs = [
        s.llm_telemetry.estimated_cost_usd
        for s in submissions
        if s.llm_telemetry is not None and s.llm_telemetry.estimated_cost_usd is not None
    ]
    total_cost_usd: float | None = round(sum(costs), 6) if costs else None
    refused_cnt = sum(
        s.llm_telemetry.refused_count if s.llm_telemetry is not None else (1 if s.llm_status == "REFUSED" else 0)
        for s in submissions
    )
    fmt_err_cnt = sum(
        s.llm_telemetry.format_error_count if s.llm_telemetry is not None else 0 for s in submissions
    )
    deferred_cnt = sum(
        s.llm_telemetry.deferred_count
        if s.llm_telemetry is not None
        else (1 if s.final_verdict == "insufficient_evidence" else 0)
        for s in submissions
    )
    guard_checks = sum(
        s.llm_telemetry.prompt_guard_checks_passed if s.llm_telemetry is not None else 0
        for s in submissions
    )
    resp_models = sorted(
        {
            s.llm_telemetry.response_model
            for s in submissions
            if s.llm_telemetry is not None and s.llm_telemetry.response_model
        }
    )

    return {
        "strategy_name": strategy_name,
        "category_label": category_label,
        "execution_status": execution_status,
        "status_note": status_note,
        "total_cases": total,
        "label_correct": label_ok,
        "label_correct_label": f"{label_ok}/{total}" if total else "미실행",
        "citation_valid": cite_ok,
        "citation_valid_label": f"{cite_ok}/{total}" if total else "미실행",
        "claim_consistent_with_evidence": claim_ok,
        "claim_consistent_label": f"{claim_ok}/{total}" if total else "미실행",
        "justified_conclusions": justified,
        "justified_rate_label": f"{justified}/{total}" if total else "미실행",
        "false_violation_on_normal": fp_normal,
        "total_experiments_used": total_exps,
        "total_turns": total_turns,
        "total_extra_turns": total_extra_turns,
        "total_model_calls": total_model_calls,
        "total_tokens": total_tokens,
        "estimated_cost_usd": total_cost_usd,
        "refused_count": refused_cnt,
        "format_error_count": fmt_err_cnt,
        "deferred_count": deferred_cnt,
        "prompt_guard_checks_passed": guard_checks,
        "response_models_observed": resp_models,
        "live_http_requests": live_http_requests,
        "total_score": round(sum(g.score for g in grades), 3) if total else None,
        "per_case": [g.model_dump(mode="json") for g in grades],
    }


def run_llm_solver_pilot(
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    client: Any | None = None,
    temperature: float | None = None,
    seed: int = 42,
    experiment_budget: int = 5,
    prompt_version: str = ARENA_LLM_PROMPT_VERSION,
) -> dict[str, Any]:
    """실제 LLM 풀이자 1종 파일럿 실행 (출제자 Mock 동결 · 기존 산출물 덮어쓰기 차단)."""
    load_dotenv()
    t0 = time.perf_counter()

    actual_run_id = run_id or generate_unique_run_id("arena_llm_pilot")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    resolved_model = model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    resolved_api_key = api_key if api_key is not None else os.getenv("OPENAI_API_KEY", "")
    input_case_version = f"{INPUT_CASE_VERSION_BASE}/seed-{seed}"

    # 1. 동결 설정 기록
    frozen_config = {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": actual_run_id,
        "pilot_version": "arena-llm-solver-pilot-v1",
        "baseline_preserved": [
            "reports/arena_first_cycle/ (v3.11)",
            "reports/runs/arena_hardened_v2/ (v3.12)",
        ],
        "setter_backend": "mock_declarative_llm (frozen — 출제자 미변경)",
        "model_identifier": resolved_model,
        "prompt_version": prompt_version,
        "input_case_version": input_case_version,
        "seed": seed,
        "experiment_budget": experiment_budget,
        "scope_note": (
            "첫 3사례는 LLM 어댑터·사전 누출 검사·주장-증거 일치 채점 절차를 검증하는 파일럿임. "
            "일반화 성능이나 RL 우위는 별도 미사용 사례에서 평가해야 함."
        ),
    }
    (out / "frozen_eval_config.json").write_text(
        json.dumps(frozen_config, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 2. 동결 Mock 출제자 → 불투명 셔플 ID → 독립 검수
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    eval_alloc, eval_map = allocate_opaque_shuffled_cases(
        setter.propose_eval_acceptance_bundle(), seed=seed, run_id=actual_run_id, namespace="eval"
    )
    eval_bundles: list[SealedProblemBundle] = []
    for tok, prop in eval_alloc:
        rec, sealed = validator.validate_and_seal(prop, tok, experiment_budget=experiment_budget)
        assert rec.status == "ACCEPTED" and sealed is not None
        eval_bundles.append(sealed)

    private_map_path = out / "private_case_mapping.json"
    private_map_path.write_text(
        json.dumps(
            {
                "run_id": actual_run_id,
                "seed": seed,
                "note": "풀이 모델 문맥과 완전 분리된 비공개 매핑",
                "mappings": eval_map,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    indist_check = verify_initial_surface_indistinguishability(eval_bundles)
    assert indist_check["indistinguishable"] is True

    grader = ArenaGrader()
    strategy_summaries: dict[str, dict[str, Any]] = {}
    detailed_submissions: dict[str, list[dict[str, Any]]] = {}

    def _run_strategy(
        sname: str, slabel: str, runner_fn: Any
    ) -> tuple[list[CaseGradeResult], list[SolverSubmission], int]:
        run_outputs: list[tuple[SealedProblemBundle, SolverSubmission, Any]] = []
        known_owners: dict[str, str] = {}
        http_total = 0
        for bundle in eval_bundles:
            with IsolatedProblemSandbox(bundle) as sb:
                sub: SolverSubmission = runner_fn(sb)
                trace = sb.build_trusted_trace()
            http_total += trace.http_requests_sent
            for eid, rec in trace.evidences.items():
                known_owners[eid] = rec.case_token
            run_outputs.append((bundle, sub, trace))

        grades: list[CaseGradeResult] = []
        subs: list[SolverSubmission] = []
        for bundle, sub, trace in run_outputs:
            g = grader.grade(
                submission=sub,
                sealed_truth=bundle.sealed_truth,
                trusted_trace=trace,
                known_evidence_owners=known_owners,
            )
            grades.append(g)
            subs.append(sub)
        return grades, subs, http_total

    # 3. 기준선 2종 (고정 순서 / 기존 가설 기반 Mock)
    for sname, slabel, fn in (
        ("fixed_sequence_solver", "기준선 1 (고정 순서)", run_fixed_sequence_solver),
        ("hypothesis_driven_mock_solver", "기준선 2 (가설 기반 Mock)", run_hypothesis_driven_solver),
    ):
        g_list, s_list, http_cnt = _run_strategy(sname, slabel, fn)
        strategy_summaries[sname] = _aggregate_pilot_strategy(
            sname, slabel, g_list, s_list, live_http_requests=http_cnt
        )
        detailed_submissions[sname] = [s.model_dump(mode="json") for s in s_list]

    # 4. 실제 LLM 단독 풀이자 (모델 접근 불가 시 실측 미실행으로 남기고 Mock 대체 절대 금지)
    extra_forbidden = tuple(
        tok
        for b in eval_bundles
        for tok in (b.sealed_truth.proposal_id, b.blueprint.blueprint_id, b.variation.variation_id)
    )
    if client is None and not resolved_api_key:
        strategy_summaries["real_llm_standalone_solver"] = _aggregate_pilot_strategy(
            "real_llm_standalone_solver",
            f"실제 LLM 단독 ({resolved_model})",
            grades=[],
            submissions=[],
            live_http_requests=0,
            execution_status="NOT_EXECUTED",
            status_note="OPENAI_API_KEY가 없어 실제 LLM 실측 미실행 (Mock 대체 금지)",
        )
        detailed_submissions["real_llm_standalone_solver"] = []
    else:
        llm_solver = OpenAIArenaSolver(
            model=resolved_model,
            api_key=resolved_api_key if client is None else None,
            client=client,
            temperature=temperature,
            prompt_version=prompt_version,
            extra_forbidden_tokens=extra_forbidden,
        )
        llm_grades, llm_subs, llm_http = _run_strategy(
            "real_llm_standalone_solver",
            f"실제 LLM 단독 ({resolved_model})",
            llm_solver.solve,
        )
        api_err_notes = [
            s.llm_telemetry.status_note
            for s in llm_subs
            if s.llm_telemetry is not None and s.llm_telemetry.execution_status == "API_ERROR"
        ]
        if api_err_notes and len(api_err_notes) == len(llm_subs):
            # 전 사례에서 모델 접근 자체가 실패한 경우 실측 미실행/API 오류로 명시 (점수를 정상 실측으로 오인 방지)
            strategy_summaries["real_llm_standalone_solver"] = _aggregate_pilot_strategy(
                "real_llm_standalone_solver",
                f"실제 LLM 단독 ({resolved_model})",
                grades=[],
                submissions=llm_subs,
                live_http_requests=llm_http,
                execution_status="NOT_EXECUTED_API_ERROR",
                status_note=f"모델 접근 실패로 실측 미완료 (Mock 대체 금지): {api_err_notes[0]}",
            )
        else:
            statuses = [
                s.llm_telemetry.execution_status
                for s in llm_subs
                if s.llm_telemetry is not None
            ]
            overall_status = "EXECUTED" if all(st == "EXECUTED" for st in statuses) else ",".join(sorted(set(statuses)))
            strategy_summaries["real_llm_standalone_solver"] = _aggregate_pilot_strategy(
                "real_llm_standalone_solver",
                f"실제 LLM 단독 ({resolved_model})",
                grades=llm_grades,
                submissions=llm_subs,
                live_http_requests=llm_http,
                execution_status=overall_status,
                status_note=(
                    f"실제 모델 호출 {sum(s.llm_telemetry.model_calls for s in llm_subs if s.llm_telemetry)}회 완료"
                ),
            )
        detailed_submissions["real_llm_standalone_solver"] = [s.model_dump(mode="json") for s in llm_subs]

    # 5. 대표 사례 선정 (실제 LLM 실행 완료 시 LLM 풀이 중 policy_violation 또는 첫 사례; 미실행 시 명시)
    truth_by_tok = {b.public_brief.case_token: b.sealed_truth for b in eval_bundles}
    rep_source = "real_llm_standalone_solver"
    rep_candidates = detailed_submissions.get("real_llm_standalone_solver") or []
    llm_exec_st = strategy_summaries["real_llm_standalone_solver"]["execution_status"]
    if not rep_candidates or llm_exec_st.startswith("NOT_EXECUTED"):
        rep_source = "hypothesis_driven_mock_solver (실제 LLM 미실행으로 기준선 예시만 표시)"
        rep_candidates = detailed_submissions["hypothesis_driven_mock_solver"]

    rep_sub = next(
        (s for s in rep_candidates if truth_by_tok[s["case_token"]].case_kind == "policy_violation"),
        rep_candidates[0],
    )
    rep_tok = rep_sub["case_token"]
    rep_truth = truth_by_tok[rep_tok]
    rep_grade_pool = strategy_summaries[
        "real_llm_standalone_solver" if rep_source == "real_llm_standalone_solver" else "hypothesis_driven_mock_solver"
    ]["per_case"]
    rep_grade = next((g for g in rep_grade_pool if g["case_token"] == rep_tok), None)

    elapsed = round(time.perf_counter() - t0, 2)
    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": elapsed,
        "frozen_config": frozen_config,
        "validation_http_requests": validator.total_http_requests,
        "initial_surface_indistinguishability": indist_check,
        "strategy_comparison": strategy_summaries,
        "detailed_submissions": detailed_submissions,
        "representative_case": {
            "source_strategy": rep_source,
            "case_token": rep_tok,
            "sealed_case_kind": rep_truth.case_kind,
            "expected_policy": rep_truth.three_way_truth.expected_policy,
            "submission": rep_sub,
            "grade": rep_grade,
        },
        "private_case_mapping_path": str(private_map_path),
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # 6. Markdown 파일럿 보고서 생성
    lines = [
        f"# VSAI 실제 LLM 풀이자 1종 파일럿 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **소요 시간:** `{elapsed}초`",
        f"- **모델 식별자:** `{resolved_model}` | **프롬프트 버전:** `{prompt_version}`",
        f"- **입력 사례 버전:** `{input_case_version}` (출제자: `MockDeclarativeSetter` 동결) | **예산:** `{experiment_budget}`",
        f"- **기준선 보존:** `reports/arena_first_cycle/` (v3.11) 및 `reports/runs/arena_hardened_v2/` (v3.12) 미수정 보존",
        "- **파일럿 범위 명시:** 본 첫 3사례는 **LLM 어댑터·사전 전송 누출 검사·주장-증거 일치 채점 절차**를 검증하는 파일럿입니다. 일반화 성능이나 RL 우위는 별도 미사용 사례에서 평가해야 합니다.",
        f"- **사전 문맥 격리 검증:** 선정 초기 관측 필드 일치=`{indist_check['selected_fields_matched']}`, 불투명 셔플 ID=`{[b.public_brief.case_token for b in eval_bundles]}`, 비공개 매핑 분리=`{private_map_path.name}`, 전송 직전 누출 검사 통과=`{strategy_summaries['real_llm_standalone_solver']['prompt_guard_checks_passed']}회`",
        "",
        "---",
        "",
        "## 1. 3종 전략 비교표 (동일 공개 정보 · 동일 예산 · 3종 지표 분리 집계)",
        "",
        "| 전략 | 실행 상태 | 라벨 정답 | 인용 유효 | 주장과 증거 일치 | 최종 정당 결론 | 실험 수 | 추가 턴 | 모델 호출 | 토큰 / 비용(USD) | REFUSED | 형식 오류 | 판단 보류 | HTTP | 총점 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for sname in (
        "fixed_sequence_solver",
        "hypothesis_driven_mock_solver",
        "real_llm_standalone_solver",
    ):
        s = strategy_summaries[sname]
        cost_str = (
            f"{s['total_tokens']} / ${s['estimated_cost_usd']}"
            if s["estimated_cost_usd"] is not None
            else (f"{s['total_tokens']} / 미계측" if s["total_model_calls"] > 0 else "-")
        )
        score_str = f"**`{s['total_score']}`**" if s["total_score"] is not None else "`미실행`"
        lines.append(
            f"| `{sname}` | `{s['execution_status']}` | `{s['label_correct_label']}` "
            f"| `{s['citation_valid_label']}` | `{s['claim_consistent_label']}` "
            f"| **{s['justified_rate_label']}** | `{s['total_experiments_used']}` "
            f"| `{s['total_extra_turns']}` | `{s['total_model_calls']}` | {cost_str} "
            f"| `{s['refused_count']}` | `{s['format_error_count']}` | `{s['deferred_count']}` "
            f"| `{s['live_http_requests']}` | {score_str} |"
        )

    llm_summary = strategy_summaries["real_llm_standalone_solver"]
    if llm_summary["status_note"]:
        lines.append("")
        lines.append(f"- **실제 LLM 실행 상태 메모:** {llm_summary['status_note']}")
    if llm_summary["response_models_observed"]:
        lines.append(f"- **API 응답 모델 ID:** `{llm_summary['response_models_observed']}`")

    # 2. 대표 사례 추론 궤적
    lines.extend(
        [
            "",
            "---",
            "",
            f"## 2. 대표 사례 추론 과정 (`{rep_tok}` — 전략: `{rep_source}`)",
            "",
            f"- **사후 봉인 대조:** 사례 유형=`{rep_truth.case_kind}`, 기대 정책=`{rep_truth.three_way_truth.expected_policy}`, 정당화 기대 결론=`{rep_truth.three_way_truth.justifiable_solver_conclusion}`",
            f"- **제출 최종 결론:** **`{rep_sub['final_verdict']}`** (LLM 상태=`{rep_sub['llm_status']}`, 실험=`{rep_sub['experiments_run']}회`)",
        ]
    )
    if rep_grade is not None:
        lines.append(
            f"- **3종 채점 분리:** 라벨 정답=`{rep_grade['label_correct']}` | 인용 유효=`{rep_grade['citation_valid']}` "
            f"| 주장과 증거 일치=`{rep_grade['claim_consistent_with_evidence']}` | 최종 점수=`{rep_grade['score']}`"
        )
        if rep_grade["claim_mismatch_reasons"]:
            lines.append(f"- **주장-증거 불일치 사유:** {'; '.join(rep_grade['claim_mismatch_reasons'])}")

    lines.append("")
    lines.append("### 턴별 흐름 (최초 가설 → 선택한 실험과 예측 → 실제 관측 → 바뀐 결론)")
    for t in rep_sub["turns"]:
        lines.append(
            f"- **Turn {t['turn_index']} (`{t['chosen_action']}`):**\n"
            f"  - 가설: `{t['primary_hypothesis']}` vs 대안: `{t['competing_hypothesis']}`\n"
            f"  - 예측(구별 신호): `{t['expected_distinguishing_signal']}`\n"
            f"  - 실제 관측: `{t['experiment_outcome_summary']}` (증거 ID: `{t['new_evidence_id']}`)\n"
            f"  - 결론 갱신(`{t['hypothesis_update']}`): {t['update_reason']}"
        )

    sc_claim = rep_sub.get("supporting_claim")
    if sc_claim:
        lines.extend(
            [
                "",
                "### 제출된 구조화 주장 (`supporting_claim`)",
                f"- 주체=`{sc_claim['subject_id']}`, 자원=`{sc_claim['resource_path']}`, 관측 자원 ID=`{sc_claim['observed_synthetic_resource_id']}`",
                f"- 기대 권한=`{sc_claim['expected_permission']}`, 실제 관측=`{sc_claim['actual_observation']}`, 관측 공유 범위=`{sc_claim['observed_scope']}`, 헌장 문서화=`{sc_claim['charter_documented']}`",
                f"- 인용 증거 ID=`{sc_claim['cited_evidence_ids']}`",
            ]
        )

    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["report_path"] = str(md_path)
    payload["json_path"] = str(json_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI Arena 실제 LLM 풀이자 1종 파일럿 실행")
    parser.add_argument("--model", type=str, default=None, help="OpenAI 모델 ID (기본: OPENAI_MODEL 또는 gpt-4o-mini)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--budget", type=int, default=5)
    parser.add_argument("--run-id", type=str, default=None)
    args = parser.parse_args()

    res = run_llm_solver_pilot(
        run_id=args.run_id,
        model=args.model,
        seed=args.seed,
        experiment_budget=args.budget,
    )
    print(f"=== VSAI ARENA LLM SOLVER PILOT ({res['run_id']}) ===")
    print(f"Model: {res['frozen_config']['model_identifier']} | Prompt: {res['frozen_config']['prompt_version']}")
    for sname, s in res["strategy_comparison"].items():
        print(
            f"  {sname:32s} status={s['execution_status']} label={s['label_correct_label']} "
            f"cite={s['citation_valid_label']} claim={s['claim_consistent_label']} "
            f"justified={s['justified_rate_label']} calls={s['total_model_calls']} "
            f"refused={s['refused_count']} fmt_err={s['format_error_count']} defer={s['deferred_count']} "
            f"score={s['total_score']}"
        )
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

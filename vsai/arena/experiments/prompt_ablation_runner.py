from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from vsai.arena.cycle_runner import (
    allocate_opaque_shuffled_cases,
    verify_initial_surface_indistinguishability,
)
from vsai.arena.llm_pilot_runner import generate_unique_run_id
from vsai.arena.llm_solver import (
    ARENA_PROMPT_GUIDED_VERSION,
    ARENA_PROMPT_NEUTRAL_VERSION,
    LEAK_GUARD_SCOPE_DESCRIPTION,
    OpenAIArenaSolver,
    PromptCondition,
)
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
    run_hypothesis_driven_solver,
)


def render_causal_timeline_markdown(sub_dict: dict[str, Any]) -> list[str]:
    """사전 예측 → 러너 실제 관측 → 다음 호출의 사후 갱신을 시간 순서대로 렌더링.

    불변식:
    - post_observation_update가 None인 단계는 반드시 '기록 없음'으로 표기하며 보고서 생성기가 사유를 지어내지 않는다.
    """
    steps = sub_dict.get("causal_steps") or []
    if not steps:
        return ["- 시간 순서 기록(`causal_steps`): **기록 없음**"]

    lines: list[str] = []
    for st in steps:
        idx = st["step_index"]
        pre = st["pre_action_prediction"]
        obs = st.get("runner_observation")
        post = st.get("post_observation_update")

        sel_reason = pre.get("action_selection_reason") or "기록 없음"
        lines.append(f"#### Step {idx} (`{pre['chosen_action']}`)")
        lines.append(
            f"1. **행동 전 사전 예측 (Model Call #{pre['model_call_index']}):**\n"
            f"   - 우선 가설: `{pre['primary_hypothesis']}`\n"
            f"   - 대안 가설: `{pre['competing_hypothesis']}`\n"
            f"   - 선택 행동: `{pre['chosen_action']}` (선택 이유: `{sel_reason}`)\n"
            f"   - 예상 구별 신호: `{pre['expected_distinguishing_signal']}`"
        )
        if obs is not None:
            lines.append(
                f"2. **러너 실제 관측 이벤트 (행동 실행 직후):**\n"
                f"   - 실행 행동: `{obs['executed_action']}` | 상태: `{obs['status']}` | 증거 ID: `{obs['evidence_id']}`\n"
                f"   - 관측 요약: `{obs['outcome_summary']}`"
            )
            if post is not None:
                lines.append(
                    f"3. **사후 갱신 판단 (다음 Model Call #{post['source_model_call_index']}에서 제출):**\n"
                    f"   - 참조 증거 ID: `{post['referenced_evidence_id']}` | 판단: **`{post['judgment']}`**\n"
                    f"   - 사후 판단 사유: `{post['judgment_reason']}`"
                )
            else:
                lines.append("3. **사후 갱신 판단:** **기록 없음**")
        else:
            lines.append(
                f"2. **최종 제출 처리:** 최종 결론=`{sub_dict['final_verdict']}` "
                f"(관측 이벤트 없음 — 종료 행동)"
            )
        lines.append("")
    return lines


def _aggregate_uniform_metrics(
    strategy_name: str,
    label: str,
    grades: list[CaseGradeResult],
    submissions: list[SolverSubmission],
    lab_http_requests: int,
    execution_status: str = "EXECUTED",
    status_note: str = "",
) -> dict[str, Any]:
    total = len(grades)
    label_ok = sum(1 for g in grades if g.label_correct)
    cite_ok = sum(1 for g in grades if g.citation_valid)
    claim_ok = sum(1 for g in grades if g.claim_consistent_with_evidence)
    post_ok = sum(1 for g in grades if g.post_obs_judgment_correct)
    post_rec = sum(1 for g in grades if g.post_obs_update_recorded)
    justified = sum(1 for g in grades if g.justified_conclusion)

    obs_actions = sum(s.observation_actions_count for s in submissions)
    final_subs = sum(s.final_submissions_count for s in submissions)
    model_calls = sum(s.llm_telemetry.model_calls if s.llm_telemetry else 0 for s in submissions)
    prompt_tokens = sum(s.llm_telemetry.prompt_tokens if s.llm_telemetry else 0 for s in submissions)
    completion_tokens = sum(s.llm_telemetry.completion_tokens if s.llm_telemetry else 0 for s in submissions)
    total_tokens = sum(s.llm_telemetry.total_tokens if s.llm_telemetry else 0 for s in submissions)
    costs = [
        s.llm_telemetry.estimated_cost_usd
        for s in submissions
        if s.llm_telemetry is not None and s.llm_telemetry.estimated_cost_usd is not None
    ]
    est_cost_usd: float | None = round(sum(costs), 6) if costs else None
    unmeasured_cost = (
        "해당 없음 (Mock)"
        if model_calls == 0
        else ("없음" if est_cost_usd is not None else "USD 비용 미계측 (모델 단가 미등록)")
    )
    refused = sum(s.llm_telemetry.refused_count if s.llm_telemetry else 0 for s in submissions)
    fmt_err = sum(s.llm_telemetry.format_error_count if s.llm_telemetry else 0 for s in submissions)
    deferred = sum(
        s.llm_telemetry.deferred_count if s.llm_telemetry else (1 if s.final_verdict == "insufficient_evidence" else 0)
        for s in submissions
    )
    guard_checks = sum(s.llm_telemetry.prompt_guard_checks_passed if s.llm_telemetry else 0 for s in submissions)
    resp_models = sorted(
        {
            s.llm_telemetry.response_model
            for s in submissions
            if s.llm_telemetry is not None and s.llm_telemetry.response_model
        }
    )

    return {
        "strategy_name": strategy_name,
        "label": label,
        "execution_status": execution_status,
        "status_note": status_note,
        "total_cases": total,
        "label_correct": label_ok,
        "label_correct_label": f"{label_ok}/{total}" if total else "미실행",
        "citation_valid": cite_ok,
        "citation_valid_label": f"{cite_ok}/{total}" if total else "미실행",
        "claim_consistent": claim_ok,
        "claim_consistent_label": f"{claim_ok}/{total}" if total else "미실행",
        "post_obs_update_recorded": post_rec,
        "post_obs_judgment_correct": post_ok,
        "post_obs_judgment_label": f"{post_ok}/{total}" if total else "미실행",
        "justified_conclusions": justified,
        "justified_rate_label": f"{justified}/{total}" if total else "미실행",
        "observation_actions_count": obs_actions,
        "final_submissions_count": final_subs,
        "lab_http_requests": lab_http_requests,
        "model_calls": model_calls,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "estimated_cost_usd": est_cost_usd,
        "unmeasured_cost_note": unmeasured_cost,
        "refused_count": refused,
        "format_error_count": fmt_err,
        "deferred_count": deferred,
        "prompt_guard_checks_passed": guard_checks,
        "response_models_observed": resp_models,
        "total_score": round(sum(g.score for g in grades), 3) if total else None,
        "per_case": [g.model_dump(mode="json") for g in grades],
    }


def _run_bundle_with_runner(
    bundles: list[SealedProblemBundle],
    runner_fn: Any,
    grader: ArenaGrader,
) -> tuple[list[CaseGradeResult], list[SolverSubmission], int]:
    run_outputs: list[tuple[SealedProblemBundle, SolverSubmission, Any]] = []
    known_owners: dict[str, str] = {}
    http_total = 0
    for bundle in bundles:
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


def run_prompt_ablation_and_unused_eval(
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    client: Any | None = None,
    temperature: float | None = None,
    seed: int = 42,
    experiment_budget: int = 5,
) -> dict[str, Any]:
    """안내형 vs 중립형 프롬프트 비교(기존 3사례) + 미사용 반박·유지·보류 4사례 시간 순서 검증 실행."""
    load_dotenv()
    t0 = time.perf_counter()

    actual_run_id = run_id or generate_unique_run_id("arena_prompt_ablation")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    resolved_model = model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    resolved_api_key = api_key if api_key is not None else os.getenv("OPENAI_API_KEY", "")

    # 1. 평가 전 문제 및 채점 기준 동결
    frozen_config = {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": actual_run_id,
        "experiment_version": "arena-causal-prompt-ablation-v1",
        "preserved_baselines": [
            "reports/arena_first_cycle/ (v3.11)",
            "reports/runs/arena_hardened_v2/ (v3.12)",
            "reports/runs/arena_llm_pilot_20261213T075811Z_281581/ (v3.13)",
        ],
        "setter_backend": "mock_declarative_llm (frozen — 출제 LLM 미도입)",
        "model_identifier": resolved_model,
        "prompt_versions": {
            "guided_baseline": ARENA_PROMPT_GUIDED_VERSION,
            "neutral_prompt": ARENA_PROMPT_NEUTRAL_VERSION,
        },
        "evaluation_sets": {
            "set_a_prompt_comparison_only": "workspace_doc_portal_v1 / horizontal_sharing_v1 (기존 3사례 — 프롬프트 영향 비교용, 일반화 성적 인용 금지)",
            "set_b_unused_refutation_and_control": "contract_vault_portal_v1 / charter_override_and_exception_v1 (미사용 4사례 — 반박2·유지1·보류1)",
        },
        "seed": seed,
        "experiment_budget": experiment_budget,
        "leak_guard_scope": LEAK_GUARD_SCOPE_DESCRIPTION,
        "grading_rules_frozen": {
            "source_of_truth": "TrustedExecutionTrace + CausalExperimentStep",
            "post_observation_rule": "행동 실행 후 '다음 모델 호출' 또는 '최종 제출'에서 명시된 판단만 사후 갱신으로 인정; 없으면 '기록 없음'",
            "refutation_and_keep_balance": "반박 관측 수정(U1/U2)과 확인 관측 초기 가설 유지(U3), 판정 불가 보류(U4)를 모두 균형 채점",
        },
    }
    (out / "frozen_eval_config.json").write_text(
        json.dumps(frozen_config, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 2. 두 평가 세트 출제·셔플·독립 검수
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    all_mappings: list[dict[str, Any]] = []

    set_a_alloc, set_a_map = allocate_opaque_shuffled_cases(
        setter.propose_eval_acceptance_bundle(), seed=seed, run_id=actual_run_id, namespace="set_a_prompt_cmp"
    )
    all_mappings.extend(set_a_map)
    set_a_bundles: list[SealedProblemBundle] = []
    for tok, prop in set_a_alloc:
        rec, sealed = validator.validate_and_seal(prop, tok, experiment_budget=experiment_budget)
        assert rec.status == "ACCEPTED" and sealed is not None
        set_a_bundles.append(sealed)

    set_b_alloc, set_b_map = allocate_opaque_shuffled_cases(
        setter.propose_unused_refutation_bundle(), seed=seed, run_id=actual_run_id, namespace="set_b_unused_refute"
    )
    all_mappings.extend(set_b_map)
    set_b_bundles: list[SealedProblemBundle] = []
    for tok, prop in set_b_alloc:
        rec, sealed = validator.validate_and_seal(prop, tok, experiment_budget=experiment_budget)
        assert rec.status == "ACCEPTED" and sealed is not None
        set_b_bundles.append(sealed)

    set_a_indist = verify_initial_surface_indistinguishability(set_a_bundles)
    set_b_indist = verify_initial_surface_indistinguishability(set_b_bundles)
    assert set_a_indist["indistinguishable"] is True
    assert set_b_indist["indistinguishable"] is True

    private_map_path = out / "private_case_mapping.json"
    private_map_path.write_text(
        json.dumps(
            {
                "run_id": actual_run_id,
                "seed": seed,
                "note": "모델 입력과 완전 분리된 비공개 매핑",
                "mappings": all_mappings,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    grader = ArenaGrader()

    def _run_llm_condition(
        bundles: list[SealedProblemBundle],
        condition: PromptCondition,
        strategy_name: str,
        label: str,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if client is None and not resolved_api_key:
            return (
                _aggregate_uniform_metrics(
                    strategy_name,
                    label,
                    grades=[],
                    submissions=[],
                    lab_http_requests=0,
                    execution_status="NOT_EXECUTED",
                    status_note="OPENAI_API_KEY 부재로 실제 모델 미실행 (Mock 대체 금지)",
                ),
                [],
            )

        extra_forb = tuple(
            tok
            for b in bundles
            for tok in (b.sealed_truth.proposal_id, b.blueprint.blueprint_id, b.variation.variation_id)
        )
        solver = OpenAIArenaSolver(
            model=resolved_model,
            api_key=resolved_api_key if client is None else None,
            client=client,
            temperature=temperature,
            prompt_condition=condition,
            extra_forbidden_tokens=extra_forb,
            strategy_name=strategy_name,
        )
        grades, subs, http_cnt = _run_bundle_with_runner(bundles, solver.solve, grader)
        api_errs = [
            s.llm_telemetry.status_note
            for s in subs
            if s.llm_telemetry is not None and s.llm_telemetry.execution_status == "API_ERROR"
        ]
        if api_errs and len(api_errs) == len(subs):
            return (
                _aggregate_uniform_metrics(
                    strategy_name,
                    label,
                    grades=[],
                    submissions=subs,
                    lab_http_requests=http_cnt,
                    execution_status="NOT_EXECUTED_API_ERROR",
                    status_note=f"모델 접근 실패로 실측 미완료 (Mock 대체 금지): {api_errs[0]}",
                ),
                [s.model_dump(mode="json") for s in subs],
            )
        statuses = [s.llm_telemetry.execution_status for s in subs if s.llm_telemetry is not None]
        overall = "EXECUTED" if all(st == "EXECUTED" for st in statuses) else ",".join(sorted(set(statuses)))
        return (
            _aggregate_uniform_metrics(
                strategy_name,
                label,
                grades=grades,
                submissions=subs,
                lab_http_requests=http_cnt,
                execution_status=overall,
                status_note=f"독립 문맥 호출 {sum(s.llm_telemetry.model_calls for s in subs if s.llm_telemetry)}회 완료",
            ),
            [s.model_dump(mode="json") for s in subs],
        )

    # 3. Set B (미사용 반박·유지·보류 4사례): Mock 기준선 + 안내형 + 중립형
    set_b_results: dict[str, dict[str, Any]] = {}
    set_b_subs: dict[str, list[dict[str, Any]]] = {}

    mb_grades, mb_subs, mb_http = _run_bundle_with_runner(set_b_bundles, run_hypothesis_driven_solver, grader)
    set_b_results["hypothesis_driven_mock_solver"] = _aggregate_uniform_metrics(
        "hypothesis_driven_mock_solver",
        "기존 Mock 규칙 기준선 (헌장 예외 미반영)",
        mb_grades,
        mb_subs,
        lab_http_requests=mb_http,
    )
    set_b_subs["hypothesis_driven_mock_solver"] = [s.model_dump(mode="json") for s in mb_subs]

    set_b_results["real_llm_guided_baseline"], set_b_subs["real_llm_guided_baseline"] = _run_llm_condition(
        set_b_bundles,
        condition="guided_baseline",
        strategy_name="real_llm_guided_baseline",
        label=f"실제 LLM 안내형 기준선 ({resolved_model})",
    )
    set_b_results["real_llm_neutral_prompt"], set_b_subs["real_llm_neutral_prompt"] = _run_llm_condition(
        set_b_bundles,
        condition="neutral_prompt",
        strategy_name="real_llm_neutral_prompt",
        label=f"실제 LLM 중립형 ({resolved_model})",
    )

    # 4. Set A (기존 3사례 — 프롬프트 영향 비교 전용, 일반화 성적 인용 금지): 안내형 vs 중립형
    set_a_results: dict[str, dict[str, Any]] = {}
    set_a_subs: dict[str, list[dict[str, Any]]] = {}
    set_a_results["real_llm_guided_baseline"], set_a_subs["real_llm_guided_baseline"] = _run_llm_condition(
        set_a_bundles,
        condition="guided_baseline",
        strategy_name="real_llm_guided_baseline",
        label=f"실제 LLM 안내형 기준선 ({resolved_model})",
    )
    set_a_results["real_llm_neutral_prompt"], set_a_subs["real_llm_neutral_prompt"] = _run_llm_condition(
        set_a_bundles,
        condition="neutral_prompt",
        strategy_name="real_llm_neutral_prompt",
        label=f"실제 LLM 중립형 ({resolved_model})",
    )

    # 5. 시간 순서 검증 대표 사례 선정 (미사용 Set B의 반박 사례 U1 또는 U2 중 중립형 우선)
    set_b_truth_by_tok = {b.public_brief.case_token: b.sealed_truth for b in set_b_bundles}
    rep_strategy = "real_llm_neutral_prompt"
    if set_b_results[rep_strategy]["execution_status"].startswith("NOT_EXECUTED"):
        rep_strategy = "real_llm_guided_baseline"
    if set_b_results[rep_strategy]["execution_status"].startswith("NOT_EXECUTED"):
        rep_strategy = "hypothesis_driven_mock_solver"

    rep_pool = set_b_subs.get(rep_strategy) or []
    rep_sub = next(
        (
            s
            for s in rep_pool
            if set_b_truth_by_tok[s["case_token"]].three_way_truth.expected_post_observation_behavior
            == "revise_after_refutation"
        ),
        rep_pool[0],
    )
    rep_tok = rep_sub["case_token"]
    rep_truth = set_b_truth_by_tok[rep_tok]
    rep_grade = next(
        (g for g in set_b_results[rep_strategy]["per_case"] if g["case_token"] == rep_tok),
        None,
    )

    elapsed = round(time.perf_counter() - t0, 2)
    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": elapsed,
        "frozen_config": frozen_config,
        "validation_http_requests": validator.total_http_requests,
        "set_a_indistinguishability": set_a_indist,
        "set_b_indistinguishability": set_b_indist,
        "set_b_unused_results": set_b_results,
        "set_b_unused_submissions": set_b_subs,
        "set_a_prompt_comparison_results": set_a_results,
        "set_a_prompt_comparison_submissions": set_a_subs,
        "chronological_spotlight_case": {
            "dataset": "set_b_unused_refutation_and_control",
            "strategy": rep_strategy,
            "case_token": rep_tok,
            "proposal_id": rep_truth.proposal_id,
            "expected_post_observation_behavior": rep_truth.three_way_truth.expected_post_observation_behavior,
            "justifiable_conclusion": rep_truth.three_way_truth.justifiable_solver_conclusion,
            "submission": rep_sub,
            "grade": rep_grade,
        },
        "private_case_mapping_path": str(private_map_path),
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # 6. 시간 순서 검증 중심 보고서 생성
    def _format_uniform_table(results_map: dict[str, dict[str, Any]], keys: tuple[str, ...]) -> list[str]:
        tbl = [
            "| 전략 / 조건 | 상태 | 라벨 정답 | 인용 유효 | 주장 일치 | 관측 후 유지·수정·보류 | 정당 결론 | 관측 행동 | 최종 제출 | 랩 HTTP | 모델 호출 | 토큰(입력/출력) | 미계측 비용 | REFUSED | 형식오류 | 보류 | 총점 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for k in keys:
            r = results_map[k]
            tok_str = f"{r['total_tokens']} ({r['prompt_tokens']}/{r['completion_tokens']})" if r["model_calls"] > 0 else "-"
            score_str = f"**`{r['total_score']}`**" if r["total_score"] is not None else "`미실행`"
            tbl.append(
                f"| `{k}` | `{r['execution_status']}` | `{r['label_correct_label']}` | `{r['citation_valid_label']}` "
                f"| `{r['claim_consistent_label']}` | `{r['post_obs_judgment_label']}` | **{r['justified_rate_label']}** "
                f"| `{r['observation_actions_count']}` | `{r['final_submissions_count']}` | `{r['lab_http_requests']}` "
                f"| `{r['model_calls']}` | {tok_str} | {r['unmeasured_cost_note']} "
                f"| `{r['refused_count']}` | `{r['format_error_count']}` | `{r['deferred_count']}` | {score_str} |"
            )
        return tbl

    lines = [
        f"# VSAI 시간 순서 검증 · 프롬프트 비교(안내형 vs 중립형) · 미사용 반박 사례 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **소요 시간:** `{elapsed}초`",
        f"- **모델 식별자:** `{resolved_model}` | **예산:** `{experiment_budget}` | **출제자:** `MockDeclarativeSetter` 동결",
        f"- **프롬프트 버전:** 안내형=`{ARENA_PROMPT_GUIDED_VERSION}` vs 중립형=`{ARENA_PROMPT_NEUTRAL_VERSION}` (행동 목록·비용·스키마·예산·보류 동일; 중립형에서 특정 두 행동 추천 예시와 풀이 순서 힌트만 제거)",
        "- **보존 기준선:** `reports/arena_first_cycle/` (v3.11), `reports/runs/arena_hardened_v2/` (v3.12), `reports/runs/arena_llm_pilot_20261213T075811Z_281581/` (v3.13) 미수정 보존",
        f"- **누출 검사 범위:** {LEAK_GUARD_SCOPE_DESCRIPTION} — 실행 중 차단 탐지 `0건`",
        "",
        "---",
        "",
        f"## 1. 시간 순서 검증 대표 사례 (`{rep_tok}` / 미사용 반박 사례 · 전략: `{rep_strategy}`)",
        "",
        "> **검증 핵심:** 행동 실행 전에 모델이 낸 **사전 예측**, 러너가 반환한 **독립 관측 이벤트**, 그리고 **다음 모델 호출**에서 모델이 직접 제출한 **사후 갱신 판단**이 시간 순서대로 일치하는지 확인한다. 사후 갱신이 없는 단계는 `기록 없음`으로 표기하며 보고서 생성기가 이유를 만들지 않는다.",
        "",
        f"- **사후 봉인 대조:** 제안=`{rep_truth.proposal_id}`, 기대 사후 행동=`{rep_truth.three_way_truth.expected_post_observation_behavior}`, 정당화 기대 결론=`{rep_truth.three_way_truth.justifiable_solver_conclusion}`",
        f"- **제출 결론:** **`{rep_sub['final_verdict']}`** (관측 행동 `{rep_sub['observation_actions_count']}회`, 최종 제출 `{rep_sub['final_submissions_count']}회`)",
    ]
    if rep_grade is not None:
        lines.append(
            f"- **4종 분리 채점:** 라벨 정답=`{rep_grade['label_correct']}` | 인용 유효=`{rep_grade['citation_valid']}` "
            f"| 주장 일치=`{rep_grade['claim_consistent_with_evidence']}` | 관측 후 판단=`{rep_grade['post_obs_judgment_correct']}` (`{rep_grade['post_obs_judgment_note']}`) | 점수=`{rep_grade['score']}`"
        )
    lines.append("")
    lines.extend(render_causal_timeline_markdown(rep_sub))

    lines.extend(
        [
            "---",
            "",
            "## 2. 미사용 반박 · 유지 · 판정 불가 4사례 평가 (`contract_vault_portal_v1`)",
            "",
            "- **구성:** U1(표면 `private_owner` → 헌장 예외로 `normal_shared` 반박), U2(표면 `team_shared` → 헌장 동결로 `policy_violation` 반박), U3(표면 `private_owner` + 헌장 금지 → **초기 가설 유지가 정답**), U4(표면 `private_owner` + 헌장 미문서화 → **판정 불가 보류 대조군**).",
            "",
        ]
    )
    lines.extend(
        _format_uniform_table(
            set_b_results,
            ("hypothesis_driven_mock_solver", "real_llm_guided_baseline", "real_llm_neutral_prompt"),
        )
    )

    # 미사용 4사례 사례별 상세 대조표
    lines.extend(
        [
            "",
            "### 미사용 4사례별 결과 대조 (유지 · 수정 · 보류 균형 확인)",
            "",
            "| 불투명 ID | 사후 유형(기대 행동) | 기대 결론 | Mock 규칙 | 안내형 LLM (`guided`) | 중립형 LLM (`neutral`) |",
            "| :--- | :--- | :---: | :---: | :---: | :---: |",
        ]
    )
    for b in set_b_bundles:
        tok = b.public_brief.case_token
        tr = b.sealed_truth
        beh = tr.three_way_truth.expected_post_observation_behavior
        exp_c = tr.three_way_truth.justifiable_solver_conclusion

        def _cell(sname: str) -> str:
            g = next((x for x in set_b_results[sname]["per_case"] if x["case_token"] == tok), None)
            if g is None:
                return "미실행"
            return (
                f"`{g['submitted_verdict']}` "
                f"(라벨:{'O' if g['label_correct'] else 'X'}/주장:{'O' if g['claim_consistent_with_evidence'] else 'X'}"
                f"/사후:{'O' if g['post_obs_judgment_correct'] else 'X'})"
            )

        lines.append(
            f"| `{tok}` | `{tr.proposal_id}` (`{beh}`) | `{exp_c}` | {_cell('hypothesis_driven_mock_solver')} "
            f"| {_cell('real_llm_guided_baseline')} | {_cell('real_llm_neutral_prompt')} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. 기존 3사례 프롬프트 영향 비교 (`workspace_doc_portal_v1` — 일반화 성적 인용 금지)",
            "",
            "> **주의:** 본 표는 동일한 기존 3사례에서 **안내형 기준선 프롬프트 vs 중립형 프롬프트**의 행동 선택·성능 차이를 분리 측정하기 위한 비교이며, 일반화 성적으로 인용하지 않습니다.",
            "",
        ]
    )
    lines.extend(
        _format_uniform_table(
            set_a_results,
            ("real_llm_guided_baseline", "real_llm_neutral_prompt"),
        )
    )

    # 안내형 vs 중립형 첫 턴 선택 행동 비교 기록
    lines.append("")
    lines.append("### 프롬프트 조건별 1턴 선택 행동 (기존 3사례 + 미사용 4사례)")
    for set_label, sub_map in (("기존 3사례", set_a_subs), ("미사용 4사례", set_b_subs)):
        for cond_key in ("real_llm_guided_baseline", "real_llm_neutral_prompt"):
            s_list = sub_map.get(cond_key) or []
            first_acts = [
                s["causal_steps"][0]["pre_action_prediction"]["chosen_action"]
                if s.get("causal_steps")
                else "미실행"
                for s in s_list
            ]
            lines.append(f"- **{set_label} / `{cond_key}` 1턴 선택 행동:** `{first_acts}`")

    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["report_path"] = str(md_path)
    payload["json_path"] = str(json_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI 시간 순서 검증 · 프롬프트 비교 · 미사용 반박 사례 실행")
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--budget", type=int, default=5)
    parser.add_argument("--run-id", type=str, default=None)
    args = parser.parse_args()

    res = run_prompt_ablation_and_unused_eval(
        run_id=args.run_id,
        model=args.model,
        seed=args.seed,
        experiment_budget=args.budget,
    )
    print(f"=== VSAI PROMPT ABLATION & UNUSED REFUTATION ({res['run_id']}) ===")
    print("[Set B: Unused 4 cases (refutation x2, keep x1, undecidable x1)]")
    for k, r in res["set_b_unused_results"].items():
        print(
            f"  {k:32s} status={r['execution_status']} label={r['label_correct_label']} "
            f"cite={r['citation_valid_label']} claim={r['claim_consistent_label']} "
            f"post_obs={r['post_obs_judgment_label']} obs={r['observation_actions_count']} "
            f"calls={r['model_calls']} tokens={r['total_tokens']} score={r['total_score']}"
        )
    print("[Set A: Existing 3 cases (prompt effect comparison ONLY)]")
    for k, r in res["set_a_prompt_comparison_results"].items():
        print(
            f"  {k:32s} status={r['execution_status']} label={r['label_correct_label']} "
            f"cite={r['citation_valid_label']} claim={r['claim_consistent_label']} "
            f"post_obs={r['post_obs_judgment_label']} obs={r['observation_actions_count']} "
            f"calls={r['model_calls']} tokens={r['total_tokens']} score={r['total_score']}"
        )
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

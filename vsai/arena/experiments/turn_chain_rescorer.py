from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsai.arena.llm_pilot_runner import generate_unique_run_id
from vsai.arena.schemas import CaseTurnChainEvaluation
from vsai.arena.turn_chain_evaluator import (
    _classify_observation_signal,
    _compute_evidence_implied_verdict,
    _compute_supported_direction_for_aux,
    _infer_direction_from_text,
    evaluate_submission_turn_chain,
)

__all__ = [
    "DEFAULT_PRIOR_RESCORE_PATH",
    "DEFAULT_V314_MAPPING_PATH",
    "DEFAULT_V314_RESULT_PATH",
    "_classify_observation_signal",
    "_compute_evidence_implied_verdict",
    "_compute_supported_direction_for_aux",
    "_infer_direction_from_text",
    "evaluate_submission_turn_chain",
    "rescore_v314_offline",
]

DEFAULT_V314_RESULT_PATH = Path(
    "reports/runs/arena_prompt_ablation_20261213T121431Z_535b1d/arena_prompt_ablation_20261213T121431Z_535b1d_result.json"
)
DEFAULT_V314_MAPPING_PATH = Path(
    "reports/runs/arena_prompt_ablation_20261213T121431Z_535b1d/private_case_mapping.json"
)
DEFAULT_PRIOR_RESCORE_PATH = Path(
    "reports/runs/arena_rescore_v315_20261213T130134Z_9c4079/arena_rescore_v315_20261213T130134Z_9c4079_result.json"
)


def _count_first_actions(subs: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(subs)
    counts: dict[str, int] = {}
    for s in subs:
        steps = s.get("causal_steps") or []
        if steps:
            act = str(steps[0]["pre_action_prediction"]["chosen_action"])
        elif s.get("turns"):
            act = str(s["turns"][0]["chosen_action"])
        else:
            act = "미기록"
        counts[act] = counts.get(act, 0) + 1
    return {
        "denominator": total,
        "counts": counts,
        "formatted": ", ".join(f"`{k}` {v}/{total}" for k, v in sorted(counts.items())),
    }


def _aggregate_turn_chain(evals: list[CaseTurnChainEvaluation]) -> dict[str, Any]:
    n = len(evals)
    return {
        "total_cases": n,
        "temporal_pass": sum(1 for e in evals if e.temporal_order_status == "PASS"),
        "temporal_unrecorded": sum(1 for e in evals if e.temporal_order_status == "UNRECORDED"),
        "temporal_fail": sum(1 for e in evals if e.temporal_order_status == "FAIL"),
        "link_model_explicit": sum(1 for e in evals if e.evidence_linkage_status == "MODEL_EXPLICIT_MATCH"),
        "link_runner_auto_only": sum(1 for e in evals if e.evidence_linkage_status == "RUNNER_AUTO_LINKED_ONLY"),
        "link_fail": sum(1 for e in evals if e.evidence_linkage_status == "FAIL_UNRELATED_OR_INVALID"),
        "link_unrecorded": sum(1 for e in evals if e.evidence_linkage_status == "UNRECORDED"),
        "judgment_pass": sum(1 for e in evals if e.judgment_validity_status == "PASS"),
        "judgment_fail": sum(1 for e in evals if e.judgment_validity_status == "FAIL"),
        "judgment_unrecorded": sum(1 for e in evals if e.judgment_validity_status == "UNRECORDED"),
        "judgment_unscorable": sum(1 for e in evals if e.judgment_validity_status == "UNSCORABLE"),
        "final_pass": sum(1 for e in evals if e.final_conclusion_status == "PASS"),
        "final_fail": sum(1 for e in evals if e.final_conclusion_status == "FAIL"),
    }


def rescore_v314_offline(
    v314_result_path: str | Path = DEFAULT_V314_RESULT_PATH,
    v314_mapping_path: str | Path = DEFAULT_V314_MAPPING_PATH,
    prior_rescore_path: str | Path | None = DEFAULT_PRIOR_RESCORE_PATH,
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
) -> dict[str, Any]:
    """보존된 v3.14 실행 기록을 유료 모델 재호출 없이 오프라인 재채점하고 정정 보고서를 새 run_id로 생성."""
    src_path = Path(v314_result_path)
    map_path = Path(v314_mapping_path)
    raw = json.loads(src_path.read_text(encoding="utf-8"))
    mapping_raw = json.loads(map_path.read_text(encoding="utf-8"))
    prop_by_tok = {m["public_case_token"]: m["proposal_id"] for m in mapping_raw.get("mappings", [])}

    actual_run_id = run_id or generate_unique_run_id("arena_rescore_v315b")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    # 1. 첫 행동 집계 분모 정정 (Set A / Set B / 전체 분리)
    set_a_subs = raw["set_a_prompt_comparison_submissions"]
    set_b_subs = raw["set_b_unused_submissions"]
    first_action_breakdown: dict[str, dict[str, Any]] = {}
    for cond in ("real_llm_guided_baseline", "real_llm_neutral_prompt"):
        sa = set_a_subs.get(cond) or []
        sb = set_b_subs.get(cond) or []
        first_action_breakdown[cond] = {
            "set_a_existing_3": _count_first_actions(sa),
            "set_b_dev_regression_4": _count_first_actions(sb),
            "combined_total_7": _count_first_actions(sa + sb),
        }

    # 2. Set B & Set A 전 사례 오프라인 턴 사슬 재채점 + 수정 전후 변경 목록 추출
    changed_verdicts: list[dict[str, Any]] = []
    all_unscorable: list[dict[str, Any]] = []

    def _rescore_section(
        section_name: str,
        res_map: dict[str, Any],
        sub_map: dict[str, list[dict[str, Any]]],
    ) -> dict[str, Any]:
        section_out: dict[str, Any] = {}
        for sname, subs in sub_map.items():
            old_per_case = {g["case_token"]: g for g in res_map[sname].get("per_case", [])}
            evals: list[CaseTurnChainEvaluation] = []
            for sub in subs:
                tok = sub["case_token"]
                old_g = old_per_case[tok]
                ev = evaluate_submission_turn_chain(
                    submission=sub,
                    final_justified=bool(old_g.get("justified_conclusion", False)),
                    proposal_id=prop_by_tok.get(tok),
                    final_conclusion_source="inherited_v314_justified_conclusion",
                )
                evals.append(ev)
                if ev.unscorable_reasons:
                    all_unscorable.append(
                        {
                            "section": section_name,
                            "strategy": sname,
                            "case_token": tok,
                            "proposal_id": ev.proposal_id,
                            "reasons": ev.unscorable_reasons,
                        }
                    )

                old_post = old_g.get("post_obs_judgment_correct")
                old_rec = old_g.get("post_obs_update_recorded")
                old_label = "미기록" if not old_rec else ("PASS" if old_post else "FAIL")
                new_label = ev.judgment_validity_status
                if (not old_rec and sname == "hypothesis_driven_mock_solver") or (old_label != new_label):
                    changed_verdicts.append(
                        {
                            "section": section_name,
                            "strategy": sname,
                            "case_token": tok,
                            "proposal_id": ev.proposal_id,
                            "before_v314": f"post_obs_recorded={old_rec}, post_obs_correct={old_post} ({old_g.get('post_obs_judgment_note')})",
                            "after_v315": ev.summary_note,
                            "reason": (
                                "Mock 전략은 사후 갱신 추적 자체가 없으므로 '0/4 오판'이 아닌 '미기록(UNRECORDED)'으로 분리"
                                if sname == "hypothesis_driven_mock_solver"
                                else "; ".join(f"Step {s.step_index}:{s.reason}" for s in ev.step_scores)
                            ),
                        }
                    )

            section_out[sname] = {
                "summary": _aggregate_turn_chain(evals),
                "per_case": [e.model_dump(mode="json") for e in evals],
            }
        return section_out

    set_b_rescored = _rescore_section("Set B (U1~U4, 현 개발·회귀 세트)", raw["set_b_unused_results"], set_b_subs)
    set_a_rescored = _rescore_section("Set A (기존 3사례, 프롬프트 비교용)", raw["set_a_prompt_comparison_results"], set_a_subs)

    # 3. 직전 v3.15 1차 재채점본(보존)과의 턴 단위 · 사례 단위 · 집계 단위 비교
    prior_run_id: str | None = None
    changed_turns_vs_prior: list[dict[str, Any]] = []
    changed_cases_vs_prior: list[dict[str, Any]] = []
    aggregate_diff_vs_prior: list[dict[str, Any]] = []

    if prior_rescore_path is not None and Path(prior_rescore_path).exists():
        prior_raw = json.loads(Path(prior_rescore_path).read_text(encoding="utf-8"))
        prior_run_id = str(prior_raw.get("run_id", ""))
        for sec_key, sec_label, cur_sec in (
            ("set_b_rescored", "Set B (U1~U4)", set_b_rescored),
            ("set_a_rescored", "Set A (기존 3사례)", set_a_rescored),
        ):
            prior_sec = prior_raw.get(sec_key, {})
            for sname, cur_data in cur_sec.items():
                if sname not in prior_sec:
                    continue
                p_data = prior_sec[sname]
                aggregate_diff_vs_prior.append(
                    {
                        "section": sec_label,
                        "strategy": sname,
                        "before_summary": p_data["summary"],
                        "after_summary": cur_data["summary"],
                        "aggregate_changed": p_data["summary"] != cur_data["summary"],
                    }
                )
                p_cases = {c["case_token"]: c for c in p_data.get("per_case", [])}
                for c_case in cur_data.get("per_case", []):
                    tok = c_case["case_token"]
                    p_case = p_cases.get(tok)
                    if p_case is None:
                        continue
                    if p_case["judgment_validity_status"] != c_case["judgment_validity_status"]:
                        changed_cases_vs_prior.append(
                            {
                                "section": sec_label,
                                "strategy": sname,
                                "case_token": tok,
                                "proposal_id": c_case.get("proposal_id"),
                                "before_case_status": p_case["judgment_validity_status"],
                                "after_case_status": c_case["judgment_validity_status"],
                            }
                        )
                    p_steps = {s["step_index"]: s for s in p_case.get("step_scores", [])}
                    for c_st in c_case.get("step_scores", []):
                        p_st = p_steps.get(c_st["step_index"])
                        if p_st is None:
                            continue
                        if (
                            p_st["judgment_validity_status"] != c_st["judgment_validity_status"]
                            or p_st["reason"] != c_st["reason"]
                        ):
                            changed_turns_vs_prior.append(
                                {
                                    "section": sec_label,
                                    "strategy": sname,
                                    "case_token": tok,
                                    "proposal_id": c_case.get("proposal_id"),
                                    "step_index": c_st["step_index"],
                                    "executed_action": c_st["executed_action"],
                                    "before_status": p_st["judgment_validity_status"],
                                    "after_status": c_st["judgment_validity_status"],
                                    "before_reason": p_st["reason"],
                                    "after_reason": c_st["reason"],
                                }
                            )

    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_v314_run_id": raw["run_id"],
        "source_v314_result_path": str(src_path),
        "prior_v315_rescore_run_id": prior_run_id,
        "new_paid_llm_calls": 0,
        "cost_comparison_caveat": "Set A/Set B의 토큰·관측·HTTP 비용 차이는 단일 실행(n=1, seed=42) 비교에서 관측된 수치임.",
        "inherited_conclusion_note": (
            "표의 'v3.14에서 승계한 정당화 결론'은 이번에 새로 계산한 지표가 아니라 v3.14 원본의 "
            "justified_conclusion(라벨 정답·인용 유효·주장과 증거 일치를 모두 포함한 기존 판정)을 그대로 승계한 값임."
        ),
        "first_action_breakdown": first_action_breakdown,
        "set_b_rescored": set_b_rescored,
        "set_a_rescored": set_a_rescored,
        "changed_verdicts": changed_verdicts,
        "changed_turns_vs_prior_rescore": changed_turns_vs_prior,
        "changed_cases_vs_prior_rescore": changed_cases_vs_prior,
        "aggregate_diff_vs_prior_rescore": aggregate_diff_vs_prior,
        "unscorable_items": all_unscorable,
        "pending_unmeasured_items": [
            "v3.14 원본 JSON에는 턴별 모델 명시 증거 ID 필드(model_cited_evidence_id)가 없어, 러너 자동 연결 증거(RUNNER_AUTO_LINKED_ONLY)를 모델 명시 인용(MODEL_EXPLICIT_MATCH)으로 소급 승격할 수 없음",
            "신규 대조군 U5(헌장 부재·독립 IAM 정책 레지스트리)는 로컬 회귀 테스트 검증 완료 상태이며 실제 LLM 실행은 미수행(실행 후에만 성능 기재)",
        ],
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # Markdown 정정·재채점 보고서
    lines = [
        f"# VSAI v3.14 기존 기록 오프라인 재채점 및 보완 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **신규 유료 LLM 호출:** `0회` (오프라인 재채점 전용)",
        f"- **원본 보존 확인:** v3.14 원본(`{raw['run_id']}`) 및 v3.15 1차 재채점본(`{prior_run_id or '없음'}`) 미수정 보존",
        f"- **비교 범위 주의:** {payload['cost_comparison_caveat']} 또한 `U1~U4`는 **개발·회귀용**으로 분류하며, `U5`는 로컬 회귀 검증 완료·실제 LLM 미실행 상태다.",
        f"- **지표 출처 구분:** `시간 순서 확인` · `증거 연결` · `판단 내용 타당성`은 본 오프라인 재채점에서 새로 계산한 턴 사슬 지표다. {payload['inherited_conclusion_note']}",
        "",
        "---",
        "",
        "## 1. 첫 행동 집계 분모 정정 (Set A · Set B · 전체 분리)",
        "",
        "| 프롬프트 조건 | Set A (기존 3사례) | Set B (U1~U4, 4사례) | 전체 합산 (7사례) |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for cond in ("real_llm_guided_baseline", "real_llm_neutral_prompt"):
        fa = first_action_breakdown[cond]
        lines.append(
            f"| `{cond}` | {fa['set_a_existing_3']['formatted']} | {fa['set_b_dev_regression_4']['formatted']} | {fa['combined_total_7']['formatted']} |"
        )

    def _render_rescore_table(title: str, rescored: dict[str, Any]) -> list[str]:
        out_l = [
            "",
            f"## {title}",
            "",
            "> **열 구분:** 앞 3열(`시간 순서 확인`, `증거 연결`, `판단 내용 타당성`) = 이번 턴 사슬 재계산 지표 / 마지막 열(`v3.14에서 승계한 정당화 결론`) = v3.14 원본의 `justified_conclusion`(라벨·인용·주장 일치 포함) 승계값.",
            "",
            "| 전략 / 조건 | 시간 순서 확인 (재계산) | 증거 연결 (재계산: 모델명시/러너자동/실패/미기록) | 판단 내용 타당성 (재계산: 통과/오판/미기록/재채점불가) | v3.14에서 승계한 정당화 결론 (라벨·인용·주장 포함) |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        for sname, data in rescored.items():
            sm = data["summary"]
            n = sm["total_cases"]
            temp_str = f"통과 {sm['temporal_pass']}/{n} (미기록 {sm['temporal_unrecorded']}, 실패 {sm['temporal_fail']})"
            link_str = f"명시 {sm['link_model_explicit']} / 자동 {sm['link_runner_auto_only']} / 실패 {sm['link_fail']} / 미기록 {sm['link_unrecorded']}"
            judg_str = f"통과 {sm['judgment_pass']}/{n} / 오판 {sm['judgment_fail']} / 미기록 {sm['judgment_unrecorded']} / 불가 {sm['judgment_unscorable']}"
            fin_str = f"**{sm['final_pass']}/{n}** (실패 {sm['final_fail']})"
            out_l.append(f"| `{sname}` | {temp_str} | {link_str} | {judg_str} | {fin_str} |")
        return out_l

    lines.extend(_render_rescore_table("2. Set B (U1~U4 개발·회귀 세트) 기존 기록 턴 사슬 재채점표", set_b_rescored))
    lines.extend(_render_rescore_table("3. Set A (기존 3사례 프롬프트 비교용) 기존 기록 턴 사슬 재채점표", set_a_rescored))

    if prior_run_id:
        lines.extend(
            [
                "",
                "---",
                "",
                f"## 4. `aux_` 보완 전(`{prior_run_id}`) vs 보완 후(`{actual_run_id}`) 비교 (턴 · 사례 · 집계 3수준)",
                "",
                "### 4.1 턴 단위 변화 (`aux_` 분기 보완으로 판정 또는 근거가 달라진 턴)",
                "",
                "| 세트 | 전략 | 사례 (`proposal_id`) | Step (행동) | 수정 전 | 수정 후 | 수정 후 판단 근거 |",
                "| :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
            ]
        )
        if changed_turns_vs_prior:
            for ct in changed_turns_vs_prior:
                lines.append(
                    f"| {ct['section']} | `{ct['strategy']}` | `{ct['case_token']}` (`{ct['proposal_id']}`) "
                    f"| Step {ct['step_index']} (`{ct['executed_action']}`) | `{ct['before_status']}` | **`{ct['after_status']}`** | {ct['after_reason']} |"
                )
        else:
            lines.append("| - | - | - | - | - | - | 달라진 턴 없음 |")

        lines.extend(
            [
                "",
                "### 4.2 사례 단위 변화",
                "",
            ]
        )
        if changed_cases_vs_prior:
            for cc in changed_cases_vs_prior:
                lines.append(
                    f"- `{cc['section']}` / `{cc['strategy']}` / `{cc['case_token']}` (`{cc['proposal_id']}`): "
                    f"`{cc['before_case_status']}` → **`{cc['after_case_status']}`**"
                )
        else:
            lines.append("- 사례 단위 최종 `judgment_validity_status` 변화: `0건` (턴 단위 판정이 `PASS → UNSCORABLE` 또는 사유 강화로 바뀌었더라도 동일 사례의 다른 턴이 이미 `UNSCORABLE`이어서 사례 집계가 유지됨)")

        lines.extend(
            [
                "",
                "### 4.3 집계 단위 비교 (통과 / 오판 / 미기록 / 재채점불가)",
                "",
                "| 세트 | 전략 | 수정 전 판단타당 집계 | 수정 후 판단타당 집계 | 변화 여부 |",
                "| :--- | :--- | :---: | :---: | :---: |",
            ]
        )
        for ad in aggregate_diff_vs_prior:
            bs = ad["before_summary"]
            as_ = ad["after_summary"]
            b_str = f"통과 {bs['judgment_pass']} / 오판 {bs['judgment_fail']} / 미기록 {bs['judgment_unrecorded']} / 불가 {bs['judgment_unscorable']}"
            a_str = f"통과 {as_['judgment_pass']} / 오판 {as_['judgment_fail']} / 미기록 {as_['judgment_unrecorded']} / 불가 {as_['judgment_unscorable']}"
            lines.append(
                f"| {ad['section']} | `{ad['strategy']}` | {b_str} | {a_str} | `{'변경' if ad['aggregate_changed'] else '동일'}` |"
            )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. `v3.14` 원판정 vs 이번 턴 사슬 재채점 달라진 판정 및 사유",
            "",
            "| 세트 | 전략 | 사례 (`proposal_id`) | v3.14 원판정 | v3.15 턴 사슬 재채점 | 변경 사유 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for ch in changed_verdicts:
        lines.append(
            f"| {ch['section']} | `{ch['strategy']}` | `{ch['case_token']}` (`{ch['proposal_id']}`) "
            f"| {ch['before_v314']} | {ch['after_v315']} | {ch['reason']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 6. 아직 판정할 수 없는 항목 (`재채점 불가` 및 미실행 항목)",
            "",
        ]
    )
    if all_unscorable:
        for u in all_unscorable:
            lines.append(
                f"- **[자유서술 재채점 불가]** `{u['section']}` / `{u['strategy']}` / `{u['case_token']}` (`{u['proposal_id']}`): {'; '.join(u['reasons'])}"
            )
    else:
        lines.append("- 기존 v3.14 자유서술 턴 중 방향 모호로 `재채점 불가(UNSCORABLE)` 처리된 사례: `0건`")
    for p in payload["pending_unmeasured_items"]:
        lines.append(f"- **[미계측 / 미실행]** {p}")
    lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["report_path"] = str(md_path)
    payload["json_path"] = str(json_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI v3.14 기존 기록 오프라인 턴 사슬 재채점 (유료 API 호출 0회)")
    parser.add_argument("--v314-result", type=str, default=str(DEFAULT_V314_RESULT_PATH))
    parser.add_argument("--v314-mapping", type=str, default=str(DEFAULT_V314_MAPPING_PATH))
    parser.add_argument("--run-id", type=str, default=None)
    args = parser.parse_args()

    res = rescore_v314_offline(
        v314_result_path=args.v314_result,
        v314_mapping_path=args.v314_mapping,
        run_id=args.run_id,
    )
    print(f"=== VSAI OFFLINE TURN-CHAIN RESCORE ({res['run_id']}) ===")
    print(f"New paid LLM calls: {res['new_paid_llm_calls']}")
    for sname, data in res["set_b_rescored"].items():
        print(f"  Set B {sname:30s}: {data['summary']}")
    for sname, data in res["set_a_rescored"].items():
        print(f"  Set A {sname:30s}: {data['summary']}")
    print(f"Changed verdicts: {len(res['changed_verdicts'])} | Unscorable: {len(res['unscorable_items'])}")
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

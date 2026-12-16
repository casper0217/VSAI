from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsai.research.triage_benchmark import (
    DVWA_REFERENCE_TARGETS,
    JUICE_SHOP_REFERENCE_TARGETS,
    ReferenceReviewTarget,
    normalize_eval_path,
)
from vsai.research.triage_experiments_ab import (
    CollectionRunResult,
    collect_app_with_metrics,
)


@dataclass(frozen=True)
class CollectorAblationStep:
    step_id: str
    label: str
    filter_malformed_syntax: bool
    dedup_query_params: bool
    diversify_arms: bool


ABLATION_STEPS: tuple[CollectorAblationStep, ...] = (
    CollectorAblationStep("step0_baseline", "0. 기준선", False, False, False),
    CollectorAblationStep("step1_syntax_filter", "1. +구문 잡음 필터", True, False, False),
    CollectorAblationStep("step2_query_dedup", "2. +쿼리 중복 억제", True, True, False),
    CollectorAblationStep("step3_arm_diversity", "3. +경로 그룹 다양성", True, True, True),
)


def summarize_ablation_sequence(
    app_name: str,
    runs: list[tuple[CollectorAblationStep, CollectionRunResult]],
    reference_targets: tuple[ReferenceReviewTarget, ...],
) -> dict[str, Any]:
    """단계별(기준선 → 구문필터 → 쿼리중복억제 → 경로다양성) 순증·손실·비용을 정직하게 비교."""
    ref_paths = {normalize_eval_path(r.path) for r in reference_targets}
    step_summaries: list[dict[str, Any]] = []

    prev_paths: set[str] | None = None
    prev_cat_paths: set[str] | None = None
    prev_max_depth: int | None = None

    for step, run in runs:
        curr_paths = {it.norm_path for it in run.pool}
        curr_cat_paths = curr_paths & ref_paths
        max_depth = max((it.depth for it in run.pool), default=0)

        newly_visited = sorted(curr_paths - prev_paths) if prev_paths is not None else []
        newly_visited_cat = sorted(curr_cat_paths - prev_cat_paths) if prev_cat_paths is not None else []
        newly_missed = sorted(prev_paths - curr_paths) if prev_paths is not None else []
        newly_missed_cat = sorted(prev_cat_paths - curr_cat_paths) if prev_cat_paths is not None else []

        # 잘못 제거된 정상(카탈로그) 경로 검사
        falsely_filtered_syntax = [
            x["url"] for x in run.filtered_malformed_urls if normalize_eval_path(x["url"]) in ref_paths
        ]
        falsely_deduped_query = [
            x["url"]
            for x in run.deduped_query_urls
            if normalize_eval_path(x["url"]) in ref_paths
            and normalize_eval_path(x["url"]) not in curr_paths
        ]

        unvisited_set = set(run.queued_unvisited_paths)
        queued_unvisited_cat = sorted(p for p in ref_paths if p not in curr_paths and p in unvisited_set)
        never_disc_cat = sorted(p for p in ref_paths if p not in curr_paths and p not in unvisited_set)

        step_summaries.append(
            {
                "step_id": step.step_id,
                "label": step.label,
                "config": {
                    "filter_malformed_syntax": step.filter_malformed_syntax,
                    "dedup_query_params": step.dedup_query_params,
                    "diversify_arms": step.diversify_arms,
                },
                "unique_visited_count": len(curr_paths),
                "catalog_visited_count": len(curr_cat_paths),
                "catalog_visited_paths": sorted(curr_cat_paths),
                "max_depth_visited": max_depth,
                "depth_change_vs_prev": (max_depth - prev_max_depth) if prev_max_depth is not None else 0,
                "newly_visited_vs_prev": newly_visited,
                "newly_visited_catalog_vs_prev": newly_visited_cat,
                "newly_missed_vs_prev": newly_missed,
                "newly_missed_catalog_vs_prev": newly_missed_cat,
                "filtered_malformed_count": len(run.filtered_malformed_urls),
                "deduped_query_count": len(run.deduped_query_urls),
                "deduped_query_samples": run.deduped_query_urls[:6],
                "falsely_filtered_syntax": falsely_filtered_syntax,
                "falsely_deduped_query": falsely_deduped_query,
                "queued_unvisited_catalog_count": len(queued_unvisited_cat),
                "queued_unvisited_catalog": queued_unvisited_cat,
                "never_discovered_catalog_count": len(never_disc_cat),
                "never_discovered_catalog": never_disc_cat,
                "http_costs": run.http_costs.model_dump(mode="json"),
                "elapsed_seconds": run.elapsed_seconds,
            }
        )
        prev_paths = curr_paths
        prev_cat_paths = curr_cat_paths
        prev_max_depth = max_depth

    return {
        "app_name": app_name,
        "reference_catalog_size": len(ref_paths),
        "steps": step_summaries,
    }


async def run_dev_collector_ablation(
    crawl_budget: int = 25,
    output_dir: str | Path = "reports",
) -> dict[str, Any]:
    """Juice Shop · DVWA(Dev 앱)에서 수집기 개선을 한 번에 하나씩 순차 실행해 비교."""
    app_specs = [
        ("OWASP Juice Shop", "http://127.0.0.1:3000", "roles.json", True, JUICE_SHOP_REFERENCE_TARGETS),
        ("DVWA", "http://127.0.0.1:8081", "roles_dvwa.json", False, DVWA_REFERENCE_TARGETS),
    ]

    app_results: list[dict[str, Any]] = []
    for app_name, base_url, roles_file, use_browser, refs in app_specs:
        slug = app_name.lower().replace(" ", "_")
        runs: list[tuple[CollectorAblationStep, CollectionRunResult]] = []
        for step in ABLATION_STEPS:
            run = await collect_app_with_metrics(
                app_name=app_name,
                base_url=base_url,
                crawl_budget=crawl_budget,
                roles_path=roles_file,
                use_browser=use_browser,
                filter_malformed_syntax=step.filter_malformed_syntax,
                dedup_query_params=step.dedup_query_params,
                diversify_arms=step.diversify_arms,
                db_path=f"logs/dev_ablation_{slug}_{step.step_id}.db",
                audit_log_path=f"logs/dev_ablation_{slug}_{step.step_id}_audit.jsonl",
            )
            runs.append((step, run))
        app_results.append(summarize_ablation_sequence(app_name, runs, refs))

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "crawl_budget": crawl_budget,
        "execution_mode": "sequential_single_worker",
        "apps": app_results,
    }

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "dev_collector_ablation.json"
    md_path = out / "dev_collector_ablation_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# VSAI Dev 앱 수집기 단계별 개선(Ablation) 실측 보고서",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']}",
        f"- **조건:** Juice Shop(`127.0.0.1:3000`) · DVWA(`127.0.0.1:8081`), 동일 예산(`crawl_budget={crawl_budget}`), 동일 역할·시작 URL·신규 초기 DB, 순차 실행.",
        "- **비교 단계:** `0. 기준선` → `1. +구문 잡음 필터` → `2. +쿼리 중복 억제` → `3. +경로 그룹 다양성` (한 번에 하나씩 누적 추가).",
        "",
    ]
    for app in app_results:
        lines.extend(
            [
                "---",
                "",
                f"## {app['app_name']} (기준 카탈로그 `{app['reference_catalog_size']}건`)",
                "",
                "| 단계 | 고유 방문 | 카탈로그 방문 | 신규 방문(직전 대비) | 새로 놓친 경로(직전 대비) | 잡음제거 / 쿼리중복절약 | 페이지방문 / `httpx`송신 | 브라우저 이동/XHR | 최대깊이 |",
                "| :--- | :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: |",
            ]
        )
        for s in app["steps"]:
            c = s["http_costs"]
            new_s = (
                f"{len(s['newly_visited_vs_prev'])}건 (카탈로그 +{len(s['newly_visited_catalog_vs_prev'])})"
                if s["step_id"] != "step0_baseline"
                else "-"
            )
            lost_s = (
                f"{len(s['newly_missed_vs_prev'])}건 (카탈로그 -{len(s['newly_missed_catalog_vs_prev'])})"
                if s["step_id"] != "step0_baseline"
                else "-"
            )
            lines.append(
                f"| `{s['label']}` | `{s['unique_visited_count']}` | **`{s['catalog_visited_count']}`** "
                f"| {new_s} | {lost_s} | `{s['filtered_malformed_count']} / {s['deduped_query_count']}` "
                f"| `{c['collection_page_visits']} / {c['httpx_collection_requests_sent']}` "
                f"| `{c['browser_page_navigations']} / {c['browser_observed_xhr_fetch']}` | `{s['max_depth_visited']}` |"
            )

        lines.append("")
        for s in app["steps"]:
            if s["step_id"] == "step0_baseline":
                continue
            lines.append(f"- **{s['label']} 상세:**")
            lines.append(
                f"  - 직전 대비 새로 방문한 경로: {', '.join(f'`{p}`' for p in s['newly_visited_vs_prev']) or '없음'}"
                + (
                    f" (카탈로그: {', '.join(f'`{p}`' for p in s['newly_visited_catalog_vs_prev'])})"
                    if s["newly_visited_catalog_vs_prev"]
                    else ""
                )
            )
            lines.append(
                f"  - 직전 대비 새로 놓친 경로: {', '.join(f'`{p}`' for p in s['newly_missed_vs_prev'][:8]) or '없음'}"
                + (
                    f" (카탈로그 손실: {', '.join(f'`{p}`' for p in s['newly_missed_catalog_vs_prev'])})"
                    if s["newly_missed_catalog_vs_prev"]
                    else ""
                )
            )
            if s["deduped_query_count"] > 0:
                samples = ", ".join(f"`{x['url']}`" for x in s["deduped_query_samples"])
                lines.append(f"  - 쿼리 중복 억제 절약({s['deduped_query_count']}건): {samples}")
            lines.append(
                f"  - 정상 경로 오제거: 구문필터 `{len(s['falsely_filtered_syntax'])}건`, 쿼리억제 `{len(s['falsely_deduped_query'])}건`"
            )
        lines.append(
            f"- **계측 한계:** {app['steps'][-1]['http_costs']['browser_subresource_http_note']}"
        )
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["report_path"] = str(md_path)
    payload["json_path"] = str(json_path)
    return payload


def main() -> None:
    res = asyncio.run(run_dev_collector_ablation())
    for app in res["apps"]:
        print(f"\n=== {app['app_name']} ===")
        for s in app["steps"]:
            c = s["http_costs"]
            print(
                f"  {s['label']:20s} uniq={s['unique_visited_count']:2d} cat={s['catalog_visited_count']:2d} "
                f"new_cat={len(s['newly_visited_catalog_vs_prev'])} lost_cat={len(s['newly_missed_catalog_vs_prev'])} "
                f"syn_flt={s['filtered_malformed_count']:2d} q_dedup={s['deduped_query_count']:2d} "
                f"visits={c['collection_page_visits']} httpx={c['httpx_collection_requests_sent']} depth={s['max_depth_visited']}"
            )
    print(f"\nReport: {res['report_path']}")


if __name__ == "__main__":
    main()

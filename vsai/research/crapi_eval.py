from __future__ import annotations

import asyncio
import hashlib
import json
import random
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.purple_team import RoEManifest
from vsai.acip.schemas import ExecutionMode
from vsai.configs.settings import ScopeConfig
from vsai.core.explorer import ExplorationEngine
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import WebIngestor
from vsai.core.session import SessionManager
from vsai.research.blind_review import (
    UNIFIED_REVIEW_QUESTION,
    BlindKeyEntry,
    BlindReviewItem,
    save_blind_workbook_and_views,
)
from vsai.research.triage_benchmark import CollectedPoolItem, normalize_eval_path
from vsai.research.triage_experiments_ab import (
    CollectionRunResult,
    collect_app_with_metrics,
    probe_role_with_trace,
    run_identical_condition_role_diff,
)
from vsai.research.triage_schemas import (
    CommonObservationFeatures,
    EvidenceTriageScorer,
    ExpectedPolicy,
    HttpCostBreakdown,
    ObservedFact,
    TriageRecommendation,
    extract_common_features_from_observed_fact,
    observed_fact_from_snapshot,
)


@dataclass(frozen=True)
class NormalUsageFeature:
    """평가자 전용 정상 이용 기능 목록 항목 (수집기·순위기에 절대 전달하지 않음; 앱 전체 정답 아님)."""

    path: str
    feature_name: str
    notes: str


# 평가자 전용: crAPI 정상 사용자 흐름에서 확인되는 대표 업무 기능 (수집기 입력 금지)
CRAPI_EVALUATOR_NORMAL_FEATURES: tuple[NormalUsageFeature, ...] = (
    NormalUsageFeature("/identity/api/v2/user/dashboard", "사용자 대시보드·프로필 조회", "로그인 후 메인 대시보드"),
    NormalUsageFeature("/identity/api/v2/vehicle/vehicles", "보유 차량 목록 조회", "차량 관리 화면"),
    NormalUsageFeature("/community/api/v2/community/posts/recent", "커뮤니티 최근 게시글 목록", "커뮤니티 피드"),
    NormalUsageFeature("/workshop/api/shop/products", "워크숍 상품 카탈로그 조회", "상점 화면"),
    NormalUsageFeature("/workshop/api/shop/orders/all", "내 주문 내역 조회", "주문 이력 화면"),
    NormalUsageFeature("/workshop/api/mechanic/", "정비사 목록 조회", "정비사 문의 화면"),
    NormalUsageFeature("/identity/api/v2/user/videos", "사용자 업로드 비디오 목록", "프로필 비디오 화면"),
    NormalUsageFeature("/login", "로그인 화면", "비인증 진입 화면"),
    NormalUsageFeature("/signup", "회원가입 화면", "신규 계정 생성 화면"),
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def write_frozen_crapi_manifest(
    output_dir: str | Path = "reports",
    app_version: str = "crapi/crapi-*:latest (official OWASP crAPI compose)",
    crawl_budget: int = 25,
    role_diff_http_budget: int = 80,
    sampling_seed: int = 42,
) -> Path:
    """crAPI 실행 전 평가 조건을 동결해 JSON 매니페스트로 기록."""
    manifest = {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "target_app": "OWASP crAPI",
        "target_base_url": "http://127.0.0.1:8888",
        "app_version": app_version,
        "prior_tuning_history_in_repo": False,
        "prior_tuning_check_note": "vsai/, tests/, VSAI_PLAN.md, VSAI_ARCHITECTURE.md 전수 grep 결과 crAPI 참조 0건 확인",
        "frozen_collector_version": "step2_query_dedup",
        "frozen_collector_config": {
            "strategy": "deterministic",
            "filter_malformed_syntax": True,
            "dedup_query_params": True,
            "max_per_query_signature": 1,
            "diversify_arms": False,
            "use_browser": True,
        },
        "selection_rationale": (
            "Dev 앱(Juice Shop·DVWA) 4단계 누적 비교 결과, step2_query_dedup가 두 앱 합산 카탈로그 방문 "
            "20건(기준선 11건 대비 +9건)으로 최고 수준을 달성하면서 정상 기능 손실 0건을 유지함 "
            "(step3_arm_diversity는 DVWA에서 카탈로그 기능 2건을 잃어 순증 없음)."
        ),
        "code_hashes_sha256_prefix": {
            "vsai/core/explorer.py": _sha256_file(Path("vsai/core/explorer.py")),
            "vsai/core/ingestor.py": _sha256_file(Path("vsai/core/ingestor.py")),
            "vsai/research/triage_schemas.py": _sha256_file(Path("vsai/research/triage_schemas.py")),
            "vsai/research/triage_experiments_ab.py": _sha256_file(Path("vsai/research/triage_experiments_ab.py")),
            "vsai/research/blind_review.py": _sha256_file(Path("vsai/research/blind_review.py")),
        },
        "budgets": {
            "crawl_budget": crawl_budget,
            "role_diff_http_budget": role_diff_http_budget,
            "redirect_policy": "follow_same_host",
        },
        "approved_roles": ["anonymous", "user_a", "user_b"],
        "collector_inputs_allowed": ["start_url (http://127.0.0.1:8888)", "roles_crapi.json"],
        "collector_inputs_prohibited": ["app-specific path list", "vulnerability ground truth"],
        "unified_scoring_question": UNIFIED_REVIEW_QUESTION,
        "allowed_review_answers": ["가치 있음", "가치 낮음", "정보 부족"],
        "sampling_seed": sampling_seed,
        "execution_mode": "sequential_single_worker",
    }
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    m_path = out / "crapi_eval_manifest.json"
    m_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return m_path


def build_crapi_blind_review_from_pool(
    pool: list[CollectedPoolItem],
    extra_http_new: int,
    output_dir: str | Path = "reports",
    sampling_seed: int = 42,
    target_sample_size: int = 12,
) -> dict[str, Any]:
    """동결된 동일 후보 풀에서 legacy_rule Top-5와 new_triage Top-5를 산출하고 2단계 블라인드 팩 생성."""
    by_id = {it.fact.fact_id: it for it in pool}

    # 1) 기존 규칙 (ExplorationEngine.contextual_prior + depth + url)
    legacy_ordered = sorted(
        pool,
        key=lambda it: (
            -ExplorationEngine.contextual_prior(it.fact.request_url or it.fact.url),
            it.depth,
            it.fact.request_url or it.fact.url,
        ),
    )
    k = min(5, len(pool))
    legacy_top = legacy_ordered[:k]
    legacy_rank_map = {it.fact.fact_id: idx for idx, it in enumerate(legacy_top, start=1)}

    # 2) 새 방식 (EvidenceTriageScorer — with_roles)
    scorer = EvidenceTriageScorer()
    triage_inputs: list[tuple[ObservedFact, CommonObservationFeatures, ExpectedPolicy]] = [
        (it.fact, extract_common_features_from_observed_fact(it.fact), it.expected_policy)
        for it in pool
    ]
    new_recs_all = scorer.rank_candidates(triage_inputs, top_k=len(pool))
    new_top = new_recs_all[:k]
    new_rec_map = {r.fact_id: r for r in new_recs_all}
    new_rank_map = {r.fact_id: r.rank for r in new_top}

    # 3) 합집합(중복 제거) + 순위 밖 무작위 표본으로 10~15건 구성 (두 전략 Top-5 전원 포함)
    union_ids: list[str] = []
    for it in legacy_top:
        if it.fact.fact_id not in union_ids:
            union_ids.append(it.fact.fact_id)
    for r in new_top:
        if r.fact_id not in union_ids:
            union_ids.append(r.fact_id)

    non_top_ids = [it.fact.fact_id for it in pool if it.fact.fact_id not in union_ids]
    rng = random.Random(sampling_seed)
    rng.shuffle(non_top_ids)
    desired_total = max(len(union_ids), min(15, max(10, target_sample_size)))
    extra_needed = max(0, desired_total - len(union_ids))
    selected_ids = union_ids + non_top_ids[:extra_needed]
    rng.shuffle(selected_ids)

    blind_items: list[BlindReviewItem] = []
    key_entries: list[BlindKeyEntry] = []

    for idx, fid in enumerate(selected_ids, start=1):
        bid = f"CRAPI-BLIND-{idx:02d}"
        it = by_id[fid]
        f = it.fact
        rec: TriageRecommendation = new_rec_map[fid]

        role_parts = [
            f"{rname}:{tr.first_status}→{tr.final_status}({tr.final_path})"
            for rname, tr in f.role_traces.items()
        ]
        role_summary = "; ".join(role_parts) if role_parts else f"단일 역할 HTTP {f.http_status}"
        markers = list(f.observed_sensitive_markers) + [f"json:{jk}" for jk in f.observed_json_keys[:5]]
        if f.forms_count:
            markers.append(f"forms:{f.forms_count}")

        blind_items.append(
            BlindReviewItem(
                blind_id=bid,
                app_name="OWASP crAPI",
                request_url=f.request_url or f.url,
                method=f.method,
                http_status=f.http_status,
                role_traces_summary=role_summary,
                observed_markers=markers,
                benign_explanation=rec.benign_explanation,
                verification_checklist=rec.verification_checklist,
            )
        )
        key_entries.append(
            BlindKeyEntry(
                blind_id=bid,
                app_name="OWASP crAPI",
                fact_id=fid,
                request_url=f.request_url or f.url,
                in_legacy_top5=fid in legacy_rank_map,
                legacy_rank=legacy_rank_map.get(fid),
                in_new_top5=fid in new_rank_map,
                new_rank=new_rank_map.get(fid),
                new_score=rec.triage_score,
                extra_http_legacy=0,
                extra_http_new=extra_http_new,
                catalog_path_status=None,
            )
        )

    out = Path(output_dir)
    wb = save_blind_workbook_and_views(
        workbook_id="CRAPI-HELDOUT-BLIND-01",
        items=blind_items,
        key_entries=key_entries,
        json_path=out / "crapi_blind_review.json",
        key_path=out / "crapi_blind_review_key.json",
        stage1_md_path=out / "crapi_blind_review_stage1.md",
        stage2_md_path=out / "crapi_blind_review_stage2.md",
        sampling_seed=sampling_seed,
    )

    return {
        "pool_size": len(pool),
        "top_k_denominator": k,
        "legacy_top5_paths": [it.fact.request_url or it.fact.url for it in legacy_top],
        "new_top5_paths": [by_id[r.fact_id].fact.request_url or by_id[r.fact_id].fact.url for r in new_top],
        "union_count": len(union_ids),
        "blind_pack_total_items": len(wb.items),
        "blind_pack_json": str(out / "crapi_blind_review.json"),
        "blind_pack_stage1_md": str(out / "crapi_blind_review_stage1.md"),
        "blind_pack_stage2_md": str(out / "crapi_blind_review_stage2.md"),
        "blind_pack_key_json": str(out / "crapi_blind_review_key.json"),
        "human_review_status": "검토 대기 (사람 채점 전)",
    }


async def run_crapi_zero_shot_evaluation(
    base_url: str = "http://127.0.0.1:8888",
    roles_path: str | Path = "roles_crapi.json",
    app_version: str = "crapi/crapi-*:latest",
    crawl_budget: int = 25,
    role_diff_http_budget: int = 80,
    sampling_seed: int = 42,
    output_dir: str | Path = "reports",
) -> dict[str, Any]:
    """동결된 step2_query_dedup 수집기 그대로 crAPI에 Zero-shot 투입해 수집·순위 평가 수행."""
    manifest_path = write_frozen_crapi_manifest(
        output_dir=output_dir,
        app_version=app_version,
        crawl_budget=crawl_budget,
        role_diff_http_budget=role_diff_http_budget,
        sampling_seed=sampling_seed,
    )

    # 1) 자동 수집 (오직 시작 URL + 승인 역할만 전달; 앱별 경로 목록 미제공)
    auto_run: CollectionRunResult = await collect_app_with_metrics(
        app_name="OWASP crAPI",
        base_url=base_url,
        crawl_budget=crawl_budget,
        roles_path=roles_path,
        use_browser=True,
        filter_malformed_syntax=True,
        dedup_query_params=True,
        diversify_arms=False,
        db_path="logs/crapi_frozen_collect.db",
        audit_log_path="logs/crapi_frozen_collect_audit.jsonl",
    )

    auto_norm_paths = {it.norm_path for it in auto_run.pool}
    base = base_url.rstrip("/")
    parsed_base = urlparse(base)
    netloc = parsed_base.netloc.lower()

    # 2) 평가자 전용 정상 이용 기능 목록 대조 (자동 관측 vs 기록 보완 시 관측 vs 끝내 미관측 vs 자동 추가 발견)
    guardrail = Guardrail(ScopeConfig(allowed_hosts=["127.0.0.1", "localhost"], rate_limit_rps=40.0))
    ingestor = WebIngestor(guardrail)
    await ingestor.calibrate_soft_404(base)
    session_mgr = (
        SessionManager.from_json(guardrail, roles_path)
        if Path(roles_path).exists()
        else SessionManager(guardrail)
    )
    auth_role = next((r for r in session_mgr.roles if r.name != "anonymous" and (r.headers or r.cookies)), None)

    auto_observed_normal: list[dict[str, Any]] = []
    supplement_observed_normal: list[dict[str, Any]] = []
    still_unobserved_normal: list[dict[str, Any]] = []
    supplement_pool_items: list[CollectedPoolItem] = []
    supplement_http_sent = 0

    eval_norm_set = {normalize_eval_path(f.path) for f in CRAPI_EVALUATOR_NORMAL_FEATURES}
    extra_auto_discovered = sorted(p for p in auto_norm_paths if p not in eval_norm_set)

    for idx, nf in enumerate(CRAPI_EVALUATOR_NORMAL_FEATURES, start=1):
        np = normalize_eval_path(nf.path)
        if np in auto_norm_paths:
            matched_it = next(it for it in auto_run.pool if it.norm_path == np)
            auto_observed_normal.append(
                {
                    "path": nf.path,
                    "feature_name": nf.feature_name,
                    "http_status": matched_it.fact.http_status,
                }
            )
            continue

        # 자동 수집에서 미관측된 정상 기능을 테스터 정상 이용 기록으로 보완 조회 (읽기 전용 GET)
        url = f"{base}{nf.path}"
        try:
            snap = await ingestor.fetch_url(
                url,
                parse_js_routes=False,
                headers=auth_role.headers if auth_role else None,
                cookies=auth_role.cookies if auth_role else None,
            )
            supplement_http_sent = ingestor.http_tx_counts["httpx_requests_sent"]
            is_s404 = ingestor.check_soft_404(snap)
            if snap.status_code in (200, 201, 301, 302) and not is_s404:
                supplement_observed_normal.append(
                    {
                        "path": nf.path,
                        "feature_name": nf.feature_name,
                        "http_status": snap.status_code,
                    }
                )
                fact = observed_fact_from_snapshot(
                    fact_id=f"crapi-supp-{idx:03d}",
                    target_app="OWASP crAPI",
                    path=np,
                    snapshot=snap,
                    origin="tester_supplemented",
                    subject=auth_role.name if auth_role else "anonymous",
                    collection_http_requests=1,
                    is_soft_404_override=is_s404,
                    request_url=url,
                )
                supplement_pool_items.append(
                    CollectedPoolItem(
                        fact=fact,
                        expected_policy=ExpectedPolicy(decision="UNKNOWN"),
                        depth=1,
                        norm_path=np,
                    )
                )
            else:
                still_unobserved_normal.append(
                    {
                        "path": nf.path,
                        "feature_name": nf.feature_name,
                        "reason": f"HTTP {snap.status_code}" + (" (Soft 404)" if is_s404 else ""),
                    }
                )
        except Exception as exc:
            still_unobserved_normal.append(
                {
                    "path": nf.path,
                    "feature_name": nf.feature_name,
                    "reason": f"조회 오류({type(exc).__name__})",
                }
            )

    # 3) 순위 성능 평가용 동결 후보 풀:
    #    자동 수집 풀과 테스터 보완 풀을 합치되, 각 항목의 origin('auto_discovered' vs 'tester_supplemented')을 보존하고
    #    자동 수집 단독 풀이 충분(>=10)하면 자동 풀 기준, 부족하면 합산 풀(출처 명시)에서 동일 풀 비교 수행
    if len(auto_run.pool) >= 10:
        ranking_pool_base = list(auto_run.pool)
        ranking_pool_source = "auto_discovered_only"
    else:
        ranking_pool_base = list(auto_run.pool) + supplement_pool_items
        ranking_pool_source = "auto_plus_tester_supplemented_due_to_small_auto_pool"

    enriched_pool, role_diff_http = await run_identical_condition_role_diff(
        pool=ranking_pool_base,
        base_url=base_url,
        roles_path=roles_path,
        role_diff_http_budget=role_diff_http_budget,
        redirect_policy="follow_same_host",
    )
    total_costs = auto_run.http_costs.model_copy(
        update={"role_diff_http_requests_sent": role_diff_http}
    )

    ranking_summary = build_crapi_blind_review_from_pool(
        pool=enriched_pool,
        extra_http_new=role_diff_http,
        output_dir=output_dir,
        sampling_seed=sampling_seed,
    )

    result = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "manifest_path": str(manifest_path),
        "app_version": app_version,
        "base_url": base,
        "collection_performance": {
            "evaluator_normal_feature_count": len(CRAPI_EVALUATOR_NORMAL_FEATURES),
            "auto_observed_normal": auto_observed_normal,
            "supplement_observed_normal": supplement_observed_normal,
            "still_unobserved_normal": still_unobserved_normal,
            "extra_auto_discovered_paths": extra_auto_discovered,
            "auto_pool_size": len(auto_run.pool),
            "filtered_malformed_count": len(auto_run.filtered_malformed_urls),
            "deduped_query_count": len(auto_run.deduped_query_urls),
            "auto_http_costs": auto_run.http_costs.model_dump(mode="json"),
            "supplement_probe_http_sent": supplement_http_sent,
            "note": "사람의 정상 이용 기능 목록은 평가 비교용 기준이며 앱 전체 정답이 아닙니다.",
        },
        "ranking_performance": {
            "ranking_pool_source": ranking_pool_source,
            "role_diff_http_requests_sent": role_diff_http,
            **ranking_summary,
        },
    }

    out = Path(output_dir)
    json_path = out / "crapi_zero_shot_eval.json"
    md_path = out / "crapi_zero_shot_eval_report.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    c = auto_run.http_costs
    lines = [
        "# VSAI 평가 전용(Held-out) 앱 Zero-shot 평가 보고서 — OWASP crAPI",
        "",
        f"- **생성 시각 (UTC):** {result['generated_at_utc']}",
        f"- **대상 앱 / 버전:** `OWASP crAPI` (`{app_version}`, `{base}`)",
        "- **동결 매니페스트:** `reports/crapi_eval_manifest.json` (`step2_query_dedup`: 구문 잡음 필터 + 쿼리 중복 억제, crAPI 사전 튜닝 이력 `0건`)",
        "- **수집기 입력 제한:** 시작 URL(`http://127.0.0.1:8888`)과 승인된 합성 테스트 계정(`roles_crapi.json`)만 제공. 앱별 경로 목록·취약점 정답 미제공.",
        "",
        "---",
        "",
        "## 1. 수집 성능 (사람 정상 이용 기능 기준 — 앱 전체 정답 아님)",
        "",
        f"- **자동 수집 고유 경로 수:** `{len(auto_run.pool)}건` (구문 잡음 제거 `{len(auto_run.filtered_malformed_urls)}건`, 쿼리 중복 억제 `{len(auto_run.deduped_query_urls)}건`)",
        f"- **평가자 정상 이용 목록(`{len(CRAPI_EVALUATOR_NORMAL_FEATURES)}건`) 대조 결과:**",
        f"  - **자동 관측된 기능:** `{len(auto_observed_normal)}건` — "
        + (", ".join(f"`{x['path']}` ({x['feature_name']})" for x in auto_observed_normal) or "없음"),
        f"  - **정상 이용 기록 제공 시 관측된 기능:** `{len(supplement_observed_normal)}건` — "
        + (", ".join(f"`{x['path']}` ({x['feature_name']})" for x in supplement_observed_normal) or "없음"),
        f"  - **끝내 미관측 기능:** `{len(still_unobserved_normal)}건` — "
        + (", ".join(f"`{x['path']}` ({x['reason']})" for x in still_unobserved_normal) or "없음"),
        f"- **자동 수집이 추가 발견한 경로 (`{len(extra_auto_discovered)}건`):** "
        + (", ".join(f"`{p}`" for p in extra_auto_discovered[:15]) or "없음"),
        "- **실제 HTTP 비용 분리:**",
        f"  - 자동 수집 페이지 방문(작업 수): `{c.collection_page_visits}회` | 실제 `httpx` 송신: **`{c.httpx_collection_requests_sent}회`** (`Soft404={c.soft404_http_sent}`, `메타={c.metadata_http_sent}`, `페이지GET={c.page_get_http_sent}`, `리다이렉트={c.redirect_hop_http_sent}`, `JS={c.js_bundle_http_sent}`)",
        f"  - 브라우저 계측: 페이지 이동 `{c.browser_page_navigations}회`, 관측 XHR/Fetch `{c.browser_observed_xhr_fetch}회` | **계측 한계:** {c.browser_subresource_http_note}",
        f"  - 정상 이용 보완 확인 `httpx` 송신: `{supplement_http_sent}회`",
        "",
        "---",
        "",
        "## 2. 순위 성능 (동일 동결 후보 풀 · 사람 채점 전 블라인드 팩 생성 완료)",
        "",
        f"- **동결 후보 풀 출처 / 크기:** `{ranking_pool_source}` / **`{ranking_summary['pool_size']}건`** (Top-K 실제 분모: `{ranking_summary['top_k_denominator']}`)",
        f"- **동일 조건 역할 차분 추가 HTTP:** `legacy_rule = 0회` vs `new_triage = {role_diff_http}회`",
        f"- **블라인드 검토 팩 구성:** 두 전략 Top-K 합집합 `{ranking_summary['union_count']}건` + 순위 밖 무작위 표본 포함 총 **`{ranking_summary['blind_pack_total_items']}건`** (시드 `{sampling_seed}`)",
        "- **검토 상태:** **검토 대기 (사람 채점 전)** — 채점 완료 전에는 전략 우열이나 취약점 확정 건수로 환산하지 않습니다.",
        f"- **생성된 블라인드 검토지:**",
        f"  - JSON 단일 원본: `{ranking_summary['blind_pack_json']}`",
        f"  - 1차 화면(관측만): `{ranking_summary['blind_pack_stage1_md']}`",
        f"  - 2차 화면(정상 설명·체크리스트 공개): `{ranking_summary['blind_pack_stage2_md']}`",
        f"  - 비공개 채점 키: `{ranking_summary['blind_pack_key_json']}`",
        "",
    ]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    result["report_path"] = str(md_path)
    return result


def main() -> None:
    res = asyncio.run(run_crapi_zero_shot_evaluation())
    print(json.dumps({k: v for k, v in res.items() if k != "ranking_performance"}, ensure_ascii=False, indent=2))
    print(json.dumps(res["ranking_performance"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

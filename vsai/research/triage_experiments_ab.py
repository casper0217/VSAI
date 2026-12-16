from __future__ import annotations

import asyncio
import hashlib
import json
import random
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.purple_team import RoEManifest
from vsai.acip.schemas import ExecutionMode
from vsai.configs.settings import ScopeConfig
from vsai.core.explorer import ExplorationEngine
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import WebIngestor
from vsai.core.session import SessionManager
from vsai.research.triage_benchmark import (
    DVWA_REFERENCE_TARGETS,
    JUICE_SHOP_REFERENCE_TARGETS,
    CollectedPoolItem,
    MissedCollectorTarget,
    ReferenceReviewTarget,
    StrategyMetrics,
    normalize_eval_path,
)
from vsai.research.triage_schemas import (
    BodyComparisonLevel,
    CommonObservationFeatures,
    EvidenceTriageScorer,
    ExpectedPolicy,
    HttpCostBreakdown,
    ObservedFact,
    RedirectPolicy,
    RoleProbeTrace,
    ThreeTierOutcome,
    TriageRecommendation,
    extract_common_features_from_observed_fact,
    observed_fact_from_snapshot,
)


def _merge_cookie_header(
    headers: dict[str, str] | None, cookies: dict[str, str] | None
) -> dict[str, str]:
    merged = dict(headers or {})
    if cookies and "Cookie" not in merged and "cookie" not in merged:
        merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    return merged


def _final_path_with_query(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{path}{query}"


async def probe_role_with_trace(
    client: httpx.AsyncClient,
    role_name: str,
    request_url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    redirect_policy: RedirectPolicy = "follow_same_host",
    allowed_netloc: str | None = None,
    max_redirects: int = 5,
) -> RoleProbeTrace:
    """동일 원본 URL · 메서드 · 리다이렉트 정책으로 단일 역할 요청을 수행하고 전 과정을 기록."""
    req_headers = _merge_cookie_header(headers, cookies)
    parsed_start = urlparse(request_url)
    target_netloc = (allowed_netloc or parsed_start.netloc).lower()

    current_url = request_url
    redirect_chain: list[dict[str, Any]] = []
    first_status: int | None = None
    http_sent = 0
    resp: httpx.Response | None = None

    max_hops = max_redirects if redirect_policy == "follow_same_host" else 0
    for _ in range(max_hops + 1):
        resp = await client.request(method, current_url, headers=req_headers)
        http_sent += 1
        if first_status is None:
            first_status = resp.status_code

        if (
            redirect_policy == "follow_same_host"
            and resp.status_code in (301, 302, 303, 307, 308)
            and "location" in resp.headers
        ):
            loc = resp.headers["location"]
            next_url = urljoin(current_url, loc)
            redirect_chain.append(
                {"url": current_url, "status": resp.status_code, "location": loc, "next_url": next_url}
            )
            if urlparse(next_url).netloc.lower() != target_netloc:
                break
            current_url = next_url
            continue
        break

    assert resp is not None and first_status is not None
    final_url = str(resp.url)
    final_path = _final_path_with_query(final_url)
    content = resp.content or b""
    ct = resp.headers.get("content-type")
    low_body = (resp.text or "")[:3000].lower()
    is_login_wall = (
        ("login" in final_path.lower() or "signin" in final_path.lower())
        and resp.status_code == 200
    ) or (
        resp.status_code == 200
        and "<form" in low_body
        and 'type="password"' in low_body
        and "login" in low_body
    )

    return RoleProbeTrace(
        role_name=role_name,
        request_url=request_url,
        method=method.upper(),
        redirect_policy=redirect_policy,
        first_status=first_status,
        final_status=resp.status_code,
        final_path=final_path,
        redirect_chain=redirect_chain,
        http_requests_sent=http_sent,
        response_bytes=len(content),
        body_sha256=hashlib.sha256(content).hexdigest(),
        content_type=ct,
        is_login_wall=is_login_wall,
    )


def compare_role_traces(
    trace_a: RoleProbeTrace, trace_b: RoleProbeTrace
) -> dict[str, Any]:
    """동일 조건(원본 URL · 메서드 · 리다이렉트 정책) 역할 흔적 2건을 엄격 비교.

    불변식:
    - 요청 URL, 메서드, 리다이렉트 정책이 다르면 비교를 거부(ValueError)한다.
    - 같은 주체로 두 번 요청해 301→200이 되는 경우는 first/final 상태와 final_path가 모두 일치하므로
      권한 차이(role_outcome_diff=False)로 채점하지 않는다.
    - 응답 크기가 비슷할 뿐 바이트 일치나 자원 식별자 증거가 없으면 'size_similar(응답 크기 유사)'로만 기록한다.
    """
    if (
        trace_a.request_url != trace_b.request_url
        or trace_a.method != trace_b.method
        or trace_a.redirect_policy != trace_b.redirect_policy
    ):
        raise ValueError(
            "역할 비교 조건이 일치하지 않습니다: "
            f"({trace_a.request_url}, {trace_a.method}, {trace_a.redirect_policy}) vs "
            f"({trace_b.request_url}, {trace_b.method}, {trace_b.redirect_policy})"
        )

    if trace_a.redirect_policy == "no_follow":
        loc_a = trace_a.redirect_chain[0]["location"] if trace_a.redirect_chain else ""
        loc_b = trace_b.redirect_chain[0]["location"] if trace_b.redirect_chain else ""
        outcome_diff = (trace_a.first_status != trace_b.first_status) or (
            trace_a.first_status in (301, 302, 303, 307, 308) and loc_a != loc_b
        )
    else:
        outcome_diff = (
            trace_a.final_status != trace_b.final_status
            or trace_a.final_path != trace_b.final_path
            or trace_a.is_login_wall != trace_b.is_login_wall
        )

    body_level: BodyComparisonLevel = "different"
    if not outcome_diff and trace_a.final_status == 200 and trace_b.final_status == 200:
        if trace_a.body_sha256 == trace_b.body_sha256:
            body_level = "byte_identical_unverified_resource"
        else:
            max_len = max(trace_a.response_bytes, trace_b.response_bytes, 1)
            tol = max(64, int(max_len * 0.08))
            if abs(trace_a.response_bytes - trace_b.response_bytes) <= tol:
                body_level = "size_similar"
            else:
                body_level = "different"

    return {
        "role_outcome_diff": outcome_diff,
        "body_comparison_level": body_level,
        "same_first_status": trace_a.first_status == trace_b.first_status,
        "same_final_status": trace_a.final_status == trace_b.final_status,
        "same_final_path": trace_a.final_path == trace_b.final_path,
    }


class CollectionRunResult(BaseModel):
    """단일 수집 실행 결과 (고정 풀, 큐 미방문, 필터링 잡음, 쿼리 중복 억제, HTTP 비용 분리 포함)."""

    app_name: str
    base_url: str
    filter_malformed_syntax: bool
    dedup_query_params: bool = False
    diversify_arms: bool = False
    crawl_budget: int
    pool: list[CollectedPoolItem]
    queued_unvisited_paths: list[str]
    filtered_malformed_urls: list[dict[str, str]]
    deduped_query_urls: list[dict[str, str]] = Field(default_factory=list)
    http_costs: HttpCostBreakdown
    elapsed_seconds: float


async def collect_app_with_metrics(
    app_name: str,
    base_url: str,
    crawl_budget: int = 25,
    roles_path: str | Path | None = None,
    use_browser: bool = False,
    filter_malformed_syntax: bool = False,
    dedup_query_params: bool = False,
    diversify_arms: bool = False,
    db_path: str | Path = "logs/exp_collect.db",
    audit_log_path: str | Path = "logs/exp_collect_audit.jsonl",
) -> CollectionRunResult:
    """기존 웹 수집기로 후보를 수집하되, 원본 URL·정규화 경로·정확한 HTTP 송신 수를 분리 계측."""
    t0 = time.perf_counter()
    base = base_url.rstrip("/")
    parsed_base = urlparse(base)
    netloc = parsed_base.netloc.lower()

    # 초기 상태 동일성 보장: 매 실행마다 격리된 새 SQLite 파일 사용
    db_file = Path(db_path)
    if db_file.exists():
        db_file.unlink()

    policy = PolicyEngine(
        run_id=f"exp_collect_{app_name.lower().replace(' ', '_')}_{int(filter_malformed_syntax)}",
        mode=ExecutionMode.LOCAL_LAB,
        allowed_scopes={"127.0.0.1", "localhost"},
    )
    policy.register_tool(
        ToolSpec(
            tool_id="exp_readonly_collect",
            allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
            required_args=frozenset({"url"}),
        )
    )
    policy.require_allow(
        "exp_readonly_collect",
        args={"url": base},
        scope=(parsed_base.hostname or "").lower(),
    )

    roe = RoEManifest(
        engagement_id=f"VSAI-EXP-{app_name.upper().replace(' ', '-')}",
        authorized_by="local_lab_owner",
        allowed_netlocs=[netloc],
        excluded_paths=["/logout", "/signout", "/reset_db"],
        max_requests=crawl_budget + 80,
    )
    guardrail = Guardrail(
        ScopeConfig(
            allowed_hosts=["127.0.0.1", "localhost"],
            rate_limit_rps=50.0,
            audit_log_path=str(audit_log_path),
        )
    )
    ingestor = WebIngestor(guardrail)
    session_mgr = (
        SessionManager.from_json(guardrail, roles_path)
        if roles_path and Path(roles_path).exists()
        else SessionManager(guardrail)
    )
    auth_roles = [r for r in session_mgr.roles if r.name != "anonymous" and (r.headers or r.cookies)]
    primary_auth = auth_roles[0] if auth_roles else None
    crawl_headers = primary_auth.headers if primary_auth else None
    crawl_cookies = primary_auth.cookies if primary_auth else None
    crawl_role_name = primary_auth.name if primary_auth else "anonymous"

    explorer = ExplorationEngine(
        allowed_hosts=["127.0.0.1", "localhost"],
        db_path=db_file,
        target_netloc=netloc,
        strategy="deterministic",
        filter_malformed_syntax=filter_malformed_syntax,
        dedup_query_params=dedup_query_params,
        diversify_arms=diversify_arms,
    )

    pool_by_path: dict[str, CollectedPoolItem] = {}
    page_visits = 0

    try:
        await ingestor.calibrate_soft_404(base)
        explorer.add_candidate(base, depth=0)

        meta_paths = await ingestor.fetch_standard_metadata(base)
        for mp in meta_paths:
            explorer.add_candidate(mp, depth=1)

        max_page_visits = max(1, crawl_budget - 4)
        idx = 0
        for _ in range(max_page_visits):
            node = explorer.select_next()
            if node is None:
                break
            req_url = node.raw_url or node.url
            ok, reason = roe.check_request(
                req_url, request_count=ingestor.http_tx_counts["httpx_requests_sent"]
            )
            if not ok:
                explorer.record_outcome(node.url, reward=-1.0, reflection=reason)
                continue

            try:
                use_pw = use_browser and (node.depth == 0 or "#/" in req_url)
                if use_pw:
                    snap = await ingestor.fetch_with_browser(
                        req_url, headers=crawl_headers, cookies=crawl_cookies
                    )
                else:
                    snap = await ingestor.fetch_url(
                        req_url,
                        headers=crawl_headers,
                        cookies=crawl_cookies,
                        parse_js_routes=(node.depth == 0),
                    )
                page_visits += 1
            except Exception as exc:
                explorer.record_outcome(node.url, reward=-2.0, reflection=str(exc))
                continue

            for lnk in snap.links:
                explorer.add_candidate(lnk, depth=node.depth + 1)

            norm_p = normalize_eval_path(node.url)
            is_s404 = ingestor.check_soft_404(snap)
            if norm_p not in pool_by_path:
                idx += 1
                fact = observed_fact_from_snapshot(
                    fact_id=f"{app_name.lower().replace(' ', '-')}-{idx:03d}",
                    target_app=app_name,
                    path=norm_p,
                    snapshot=snap,
                    origin="auto_discovered",
                    subject=crawl_role_name,
                    collection_http_requests=1,
                    feature_acquisition_http_requests=0,
                    is_soft_404_override=is_s404,
                    request_url=req_url,
                )
                pool_by_path[norm_p] = CollectedPoolItem(
                    fact=fact,
                    expected_policy=ExpectedPolicy(
                        decision="UNKNOWN",
                        policy_source="unassigned_unknown",
                        policy_basis=None,
                    ),
                    depth=node.depth,
                    norm_path=norm_p,
                )
            explorer.record_outcome(node.url, reward=0.0, reflection=f"http_{snap.status_code}")

        queued_unvisited = sorted(
            {normalize_eval_path(n.url) for n in explorer.nodes.values() if not n.analyzed}
        )
    finally:
        await ingestor.close_browser()

    tx = ingestor.http_tx_counts
    costs = HttpCostBreakdown(
        collection_page_visits=page_visits,
        httpx_collection_requests_sent=tx["httpx_requests_sent"],
        soft404_http_sent=tx["soft404_http_sent"],
        metadata_http_sent=tx["metadata_http_sent"],
        page_get_http_sent=tx["page_get_http_sent"],
        redirect_hop_http_sent=tx["redirect_hop_http_sent"],
        js_bundle_http_sent=tx["js_bundle_http_sent"],
        role_diff_http_requests_sent=0,
        browser_page_navigations=tx["browser_page_navigations"],
        browser_observed_xhr_fetch=tx["browser_observed_xhr_fetch"],
        offline_replay_steps=0,
    )

    return CollectionRunResult(
        app_name=app_name,
        base_url=base,
        filter_malformed_syntax=filter_malformed_syntax,
        dedup_query_params=dedup_query_params,
        diversify_arms=diversify_arms,
        crawl_budget=crawl_budget,
        pool=list(pool_by_path.values()),
        queued_unvisited_paths=queued_unvisited,
        filtered_malformed_urls=[
            {"url": u, "reason": r} for u, r in explorer.filtered_malformed_urls
        ],
        deduped_query_urls=[
            {"url": u, "signature": s} for u, s in explorer.deduped_query_urls
        ],
        http_costs=costs,
        elapsed_seconds=round(time.perf_counter() - t0, 2),
    )


async def run_identical_condition_role_diff(
    pool: list[CollectedPoolItem],
    base_url: str,
    roles_path: str | Path | None,
    role_diff_http_budget: int = 80,
    redirect_policy: RedirectPolicy = "follow_same_host",
) -> tuple[list[CollectedPoolItem], int]:
    """고정 후보 풀의 각 후보에 대해 동일 원본 URL · 메서드 · 리다이렉트 정책으로 역할별 응답을 재수집.

    주의:
    - 기존 수집기의 응답을 익명 응답과 섞지 않고, 모든 역할(anonymous, primary_auth, secondary_auth)을
      동일 조건(request_url, method='GET', redirect_policy)으로 조회해 흔적을 기록한다.
    - 리다이렉트 홉을 포함한 실제 송신 HTTP 요청 수를 정확히 계상한다.
    """
    enriched = [item.model_copy(deep=True) for item in pool]
    if not roles_path or not Path(roles_path).exists():
        return enriched, 0

    parsed_base = urlparse(base_url.rstrip("/"))
    netloc = parsed_base.netloc.lower()
    guardrail = Guardrail(ScopeConfig(allowed_hosts=["127.0.0.1", "localhost"], rate_limit_rps=50.0))
    session_mgr = SessionManager.from_json(guardrail, roles_path)
    anon_role = next((r for r in session_mgr.roles if r.name == "anonymous"), None)
    auth_roles = [r for r in session_mgr.roles if r.name != "anonymous" and (r.headers or r.cookies)]
    primary_auth = auth_roles[0] if auth_roles else None
    secondary_auth = auth_roles[1] if len(auth_roles) >= 2 else None

    if anon_role is None or primary_auth is None:
        return enriched, 0

    total_role_http = 0
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        for item in enriched:
            if total_role_http >= role_diff_http_budget:
                break
            f = item.fact
            req_url = f.request_url or f.url
            # 구문 잡음·SPA 해시 라우트(#/)·404/Soft404는 역할 비교 예산 낭비 방지
            if "#/" in req_url:
                continue
            is_bad, _ = ExplorationEngine.is_malformed_queue_url(req_url)
            if is_bad or f.http_status in (404, 405, 410) or f.is_soft_404:
                continue

            try:
                anon_trace = await probe_role_with_trace(
                    client=client,
                    role_name=anon_role.name,
                    request_url=req_url,
                    method="GET",
                    headers=anon_role.headers,
                    cookies=anon_role.cookies,
                    redirect_policy=redirect_policy,
                    allowed_netloc=netloc,
                )
                auth_trace = await probe_role_with_trace(
                    client=client,
                    role_name=primary_auth.name,
                    request_url=req_url,
                    method="GET",
                    headers=primary_auth.headers,
                    cookies=primary_auth.cookies,
                    redirect_policy=redirect_policy,
                    allowed_netloc=netloc,
                )
            except Exception:
                continue

            item_http = anon_trace.http_requests_sent + auth_trace.http_requests_sent
            cmp_aa = compare_role_traces(anon_trace, auth_trace)

            f.role_traces[anon_role.name] = anon_trace
            f.role_traces[primary_auth.name] = auth_trace
            f.role_diff_method = "GET"
            f.role_diff_redirect_policy = redirect_policy
            f.anon_status = anon_trace.final_status
            f.auth_status = auth_trace.final_status
            f.role_outcome_diff_verified = bool(cmp_aa["role_outcome_diff"])
            f.anon_vs_auth_body_level = cmp_aa["body_comparison_level"]
            f.anon_matches_auth_body = cmp_aa["body_comparison_level"] in (
                "size_similar",
                "byte_identical_unverified_resource",
                "verified_same_resource",
            )
            f.roles_observed = sorted(set(f.roles_observed) | {anon_role.name, primary_auth.name})

            # 두 번째 일반 계정이 있고 인증 역할이 200 비-로그인 페이지에 도달한 경우 수평 비교
            if (
                secondary_auth is not None
                and auth_trace.final_status == 200
                and not auth_trace.is_login_wall
                and total_role_http + item_http < role_diff_http_budget
            ):
                try:
                    b_trace = await probe_role_with_trace(
                        client=client,
                        role_name=secondary_auth.name,
                        request_url=req_url,
                        method="GET",
                        headers=secondary_auth.headers,
                        cookies=secondary_auth.cookies,
                        redirect_policy=redirect_policy,
                        allowed_netloc=netloc,
                    )
                    item_http += b_trace.http_requests_sent
                    cmp_ab = compare_role_traces(auth_trace, b_trace)
                    f.role_traces[secondary_auth.name] = b_trace
                    f.role_b_status = b_trace.final_status
                    f.peer_roles_body_level = cmp_ab["body_comparison_level"]
                    f.user_a_matches_user_b_body = cmp_ab["body_comparison_level"] in (
                        "size_similar",
                        "byte_identical_unverified_resource",
                        "verified_same_resource",
                    )
                    f.roles_observed = sorted(set(f.roles_observed) | {secondary_auth.name})
                except Exception:
                    pass

            f.feature_acquisition_http_requests = item_http
            total_role_http += item_http

    return enriched, total_role_http


class ExperimentAAppResult(BaseModel):
    """실험 A: 동일 고정 후보 풀에서 역할 차분 수정 전후 Top-5 비교 결과."""

    app_name: str
    base_url: str
    crawl_budget: int
    role_diff_http_budget: int
    redirect_policy: RedirectPolicy
    pool_size: int
    catalog_hits_in_pool: int
    out_of_catalog_in_pool: int
    malformed_in_pool: int
    baseline_pool_diff_note: str
    http_costs: HttpCostBreakdown
    strategies: dict[str, StrategyMetrics]
    collector_only_top5: list[TriageRecommendation]
    with_roles_top5: list[TriageRecommendation]
    three_tier_outcomes: dict[str, ThreeTierOutcome]
    role_diff_traces_summary: list[dict[str, Any]]
    dvwa_fi_detail: dict[str, Any] | None = None


class ExperimentBAppResult(BaseModel):
    """실험 B: 구문 잡음 사전 필터링 단일 변경 전후 수집 비교 결과."""

    app_name: str
    base_url: str
    crawl_budget: int
    baseline_pool_size: int
    filtered_pool_size: int
    baseline_catalog_visited: int
    filtered_catalog_visited: int
    noise_removed_count: int
    noise_removed_urls: list[dict[str, str]]
    falsely_filtered_valid_paths: list[str]
    newly_visited_unique_paths: list[str]
    newly_visited_catalog_paths: list[str]
    dropped_visited_paths: list[str]
    still_queued_unvisited_catalog: list[str]
    never_discovered_catalog: list[str]
    baseline_http_costs: HttpCostBreakdown
    filtered_http_costs: HttpCostBreakdown


def evaluate_experiment_a_on_pool(
    app_name: str,
    base_url: str,
    base_pool: list[CollectedPoolItem],
    enriched_pool: list[CollectedPoolItem],
    reference_targets: tuple[ReferenceReviewTarget, ...],
    crawl_budget: int,
    role_diff_http_budget: int,
    redirect_policy: RedirectPolicy,
    http_costs: HttpCostBreakdown,
    baseline_pool_diff_note: str,
    random_seeds: tuple[int, ...] = tuple(range(20)),
    review_minutes_per_candidate: float = 3.0,
) -> ExperimentAAppResult:
    """고정 후보 풀에서 random / legacy_rule / collector_only / with_roles를 공정 비교 (3단계 결과 분리)."""
    ref_map = {normalize_eval_path(r.path): r for r in reference_targets}
    outcomes: dict[str, ThreeTierOutcome] = {}
    malformed_cnt = 0

    for item in enriched_pool:
        feat = extract_common_features_from_observed_fact(item.fact)
        if feat.has_malformed_path_chars:
            malformed_cnt += 1
        ref = ref_map.get(item.norm_path)
        if ref is not None:
            outcomes[item.fact.fact_id] = ThreeTierOutcome(
                catalog_path_status="카탈로그 경로 적중",
                catalog_category=ref.review_category,
                catalog_root_cause_group=ref.root_cause_group,
                tester_review_value="검토 대기",
                confirmed_vulnerability_status="검토 대기",
            )
        else:
            outcomes[item.fact.fact_id] = ThreeTierOutcome(
                catalog_path_status="카탈로그 미등재(자동 정상·오탐 확정 금지)",
                catalog_category=None,
                catalog_root_cause_group=None,
                tester_review_value="검토 대기",
                confirmed_vulnerability_status="검토 대기",
            )

    catalog_hits_in_pool = sum(
        1 for o in outcomes.values() if o.catalog_path_status == "카탈로그 경로 적중"
    )
    target_hits_goal = min(3, catalog_hits_in_pool)
    k = min(5, len(enriched_pool))

    def _score_ordering(ordered_items: list[CollectedPoolItem]) -> dict[str, Any]:
        top_items = ordered_items[:k]
        hits = 0
        groups: set[str] = set()
        malformed_top = 0
        for it in top_items:
            o = outcomes[it.fact.fact_id]
            if o.catalog_path_status == "카탈로그 경로 적중":
                hits += 1
                if o.catalog_root_cause_group:
                    groups.add(o.catalog_root_cause_group)
            if extract_common_features_from_observed_fact(it.fact).has_malformed_path_chars:
                malformed_top += 1

        first_hit_rank: int | None = None
        cands_to_goal: int | None = None
        seen_hits = 0
        for rank_idx, it in enumerate(ordered_items, start=1):
            if outcomes[it.fact.fact_id].catalog_path_status == "카탈로그 경로 적중":
                seen_hits += 1
                if first_hit_rank is None:
                    first_hit_rank = rank_idx
                if target_hits_goal > 0 and seen_hits == target_hits_goal and cands_to_goal is None:
                    cands_to_goal = rank_idx

        return {
            "hits": hits,
            "precision": (hits / k) if k > 0 else 0.0,
            "unique_groups": len(groups),
            "non_catalog": k - hits,
            "malformed": malformed_top,
            "first_hit_rank": first_hit_rank,
            "cands_to_goal": cands_to_goal,
            "top_paths": [it.fact.path for it in top_items],
        }

    strategies: dict[str, StrategyMetrics] = {}

    # 1) random (20시드)
    t0 = time.perf_counter()
    rand_runs = []
    for seed in random_seeds:
        rng = random.Random(seed)
        shuf = list(enriched_pool)
        rng.shuffle(shuf)
        rand_runs.append(_score_ordering(shuf))
    rand_ms = (time.perf_counter() - t0) * 1000.0 / max(len(random_seeds), 1)
    franks = [r["first_hit_rank"] for r in rand_runs if r["first_hit_rank"] is not None]
    gcands = [r["cands_to_goal"] for r in rand_runs if r["cands_to_goal"] is not None]
    mgoal = statistics.mean(gcands) if gcands else None
    strategies["random"] = StrategyMetrics(
        strategy_name="random",
        top_k=k,
        seeds_evaluated=len(random_seeds),
        top5_hits_mean=round(statistics.mean(r["hits"] for r in rand_runs), 3),
        top5_hits_std=round(statistics.pstdev(r["hits"] for r in rand_runs), 3),
        precision_at_5_mean=round(statistics.mean(r["precision"] for r in rand_runs), 3),
        precision_at_5_std=round(statistics.pstdev(r["precision"] for r in rand_runs), 3),
        unique_groups_at_5_mean=round(statistics.mean(r["unique_groups"] for r in rand_runs), 3),
        top5_benign_or_noise_mean=round(statistics.mean(r["non_catalog"] for r in rand_runs), 3),
        top5_malformed_mean=round(statistics.mean(r["malformed"] for r in rand_runs), 3),
        rank_of_first_hit_mean=round(statistics.mean(franks), 3) if franks else None,
        candidates_to_target_hits_mean=round(mgoal, 3) if mgoal is not None else None,
        target_hits_goal=target_hits_goal,
        estimated_review_minutes_to_goal=(
            round(mgoal * review_minutes_per_candidate, 2) if mgoal is not None else None
        ),
        ranking_runtime_ms=round(rand_ms, 3),
        feature_acquisition_http_requests=0,
        top5_paths=rand_runs[0]["top_paths"] if rand_runs else [],
    )

    # 2) legacy_rule
    t1 = time.perf_counter()
    leg_ordered = sorted(
        enriched_pool,
        key=lambda it: (
            -ExplorationEngine.contextual_prior(it.fact.request_url or it.fact.url),
            it.depth,
            it.fact.request_url or it.fact.url,
        ),
    )
    leg_ms = (time.perf_counter() - t1) * 1000.0
    leg_res = _score_ordering(leg_ordered)
    strategies["legacy_rule"] = StrategyMetrics(
        strategy_name="legacy_rule",
        top_k=k,
        seeds_evaluated=1,
        top5_hits_mean=float(leg_res["hits"]),
        precision_at_5_mean=round(leg_res["precision"], 3),
        unique_groups_at_5_mean=float(leg_res["unique_groups"]),
        top5_benign_or_noise_mean=float(leg_res["non_catalog"]),
        top5_malformed_mean=float(leg_res["malformed"]),
        rank_of_first_hit_mean=float(leg_res["first_hit_rank"]) if leg_res["first_hit_rank"] else None,
        candidates_to_target_hits_mean=float(leg_res["cands_to_goal"]) if leg_res["cands_to_goal"] else None,
        target_hits_goal=target_hits_goal,
        estimated_review_minutes_to_goal=(
            round(leg_res["cands_to_goal"] * review_minutes_per_candidate, 2)
            if leg_res["cands_to_goal"] is not None
            else None
        ),
        ranking_runtime_ms=round(leg_ms, 3),
        feature_acquisition_http_requests=0,
        top5_paths=leg_res["top_paths"],
    )

    scorer = EvidenceTriageScorer()
    by_id_enriched = {it.fact.fact_id: it for it in enriched_pool}

    # 3) collector_only (역할 비교 흔적 완전 제거, 추가 HTTP 0)
    t2 = time.perf_counter()
    col_inputs: list[tuple[ObservedFact, CommonObservationFeatures, ExpectedPolicy]] = []
    for it in base_pool:
        stripped = it.fact.model_copy(
            update={
                "anon_status": None,
                "auth_status": None,
                "role_b_status": None,
                "anon_matches_auth_body": None,
                "user_a_matches_user_b_body": None,
                "role_traces": {},
                "role_outcome_diff_verified": None,
                "anon_vs_auth_body_level": "not_compared",
                "peer_roles_body_level": "not_compared",
                "feature_acquisition_http_requests": 0,
            }
        )
        col_inputs.append((stripped, extract_common_features_from_observed_fact(stripped), it.expected_policy))
    col_recs = scorer.rank_candidates(col_inputs, top_k=len(base_pool))
    col_ms = (time.perf_counter() - t2) * 1000.0
    col_ordered = [by_id_enriched[r.fact_id] for r in col_recs]
    col_res = _score_ordering(col_ordered)
    strategies["collector_only"] = StrategyMetrics(
        strategy_name="collector_only",
        top_k=k,
        seeds_evaluated=1,
        top5_hits_mean=float(col_res["hits"]),
        precision_at_5_mean=round(col_res["precision"], 3),
        unique_groups_at_5_mean=float(col_res["unique_groups"]),
        top5_benign_or_noise_mean=float(col_res["non_catalog"]),
        top5_malformed_mean=float(col_res["malformed"]),
        rank_of_first_hit_mean=float(col_res["first_hit_rank"]) if col_res["first_hit_rank"] else None,
        candidates_to_target_hits_mean=float(col_res["cands_to_goal"]) if col_res["cands_to_goal"] else None,
        target_hits_goal=target_hits_goal,
        estimated_review_minutes_to_goal=(
            round(col_res["cands_to_goal"] * review_minutes_per_candidate, 2)
            if col_res["cands_to_goal"] is not None
            else None
        ),
        ranking_runtime_ms=round(col_ms, 3),
        feature_acquisition_http_requests=0,
        top5_paths=col_res["top_paths"],
    )

    # 4) with_roles (동일 조건 역할 차분 적용)
    t3 = time.perf_counter()
    role_inputs = [
        (it.fact, extract_common_features_from_observed_fact(it.fact), it.expected_policy)
        for it in enriched_pool
    ]
    role_recs = scorer.rank_candidates(role_inputs, top_k=len(enriched_pool))
    role_ms = (time.perf_counter() - t3) * 1000.0
    role_ordered = [by_id_enriched[r.fact_id] for r in role_recs]
    role_res = _score_ordering(role_ordered)
    strategies["with_roles"] = StrategyMetrics(
        strategy_name="with_roles",
        top_k=k,
        seeds_evaluated=1,
        top5_hits_mean=float(role_res["hits"]),
        precision_at_5_mean=round(role_res["precision"], 3),
        unique_groups_at_5_mean=float(role_res["unique_groups"]),
        top5_benign_or_noise_mean=float(role_res["non_catalog"]),
        top5_malformed_mean=float(role_res["malformed"]),
        rank_of_first_hit_mean=float(role_res["first_hit_rank"]) if role_res["first_hit_rank"] else None,
        candidates_to_target_hits_mean=float(role_res["cands_to_goal"]) if role_res["cands_to_goal"] else None,
        target_hits_goal=target_hits_goal,
        estimated_review_minutes_to_goal=(
            round(role_res["cands_to_goal"] * review_minutes_per_candidate, 2)
            if role_res["cands_to_goal"] is not None
            else None
        ),
        ranking_runtime_ms=round(role_ms, 3),
        feature_acquisition_http_requests=http_costs.role_diff_http_requests_sent,
        top5_paths=role_res["top_paths"],
    )

    # 역할 차분 상세 흔적 요약 + DVWA /vulnerabilities/fi 명시 추적
    traces_summary: list[dict[str, Any]] = []
    dvwa_fi_detail: dict[str, Any] | None = None
    col_rank_by_path = {r.path: r.rank for r in col_recs}
    role_rank_by_path = {r.path: r.rank for r in role_recs}
    role_score_by_path = {r.path: r.triage_score for r in role_recs}
    col_score_by_path = {r.path: r.triage_score for r in col_recs}

    for it in enriched_pool:
        f = it.fact
        if f.role_traces:
            entry = {
                "path": f.path,
                "request_url": f.request_url or f.url,
                "redirect_policy": f.role_diff_redirect_policy,
                "role_outcome_diff_verified": f.role_outcome_diff_verified,
                "anon_vs_auth_body_level": f.anon_vs_auth_body_level,
                "peer_roles_body_level": f.peer_roles_body_level,
                "collector_only_rank": col_rank_by_path.get(f.path),
                "with_roles_rank": role_rank_by_path.get(f.path),
                "collector_only_score": col_score_by_path.get(f.path),
                "with_roles_score": role_score_by_path.get(f.path),
                "traces": {
                    rname: {
                        "first_status": tr.first_status,
                        "final_status": tr.final_status,
                        "final_path": tr.final_path,
                        "http_requests_sent": tr.http_requests_sent,
                        "response_bytes": tr.response_bytes,
                        "is_login_wall": tr.is_login_wall,
                    }
                    for rname, tr in f.role_traces.items()
                },
            }
            traces_summary.append(entry)
            if app_name.upper() == "DVWA" and f.path == "/vulnerabilities/fi":
                dvwa_fi_detail = {
                    **entry,
                    "in_collector_only_top5": (col_rank_by_path.get(f.path) or 99) <= 5,
                    "in_with_roles_top5": (role_rank_by_path.get(f.path) or 99) <= 5,
                }

    return ExperimentAAppResult(
        app_name=app_name,
        base_url=base_url,
        crawl_budget=crawl_budget,
        role_diff_http_budget=role_diff_http_budget,
        redirect_policy=redirect_policy,
        pool_size=len(enriched_pool),
        catalog_hits_in_pool=catalog_hits_in_pool,
        out_of_catalog_in_pool=len(enriched_pool) - catalog_hits_in_pool,
        malformed_in_pool=malformed_cnt,
        baseline_pool_diff_note=baseline_pool_diff_note,
        http_costs=http_costs,
        strategies=strategies,
        collector_only_top5=col_recs[:5],
        with_roles_top5=role_recs[:5],
        three_tier_outcomes=outcomes,
        role_diff_traces_summary=traces_summary,
        dvwa_fi_detail=dvwa_fi_detail,
    )


def compare_experiment_b_runs(
    baseline_run: CollectionRunResult,
    filtered_run: CollectionRunResult,
    reference_targets: tuple[ReferenceReviewTarget, ...],
) -> ExperimentBAppResult:
    """실험 B: 구문 잡음 사전 필터링 단일 변경 전후의 방문 기능·잡음·HTTP 비용 비교."""
    ref_paths = {normalize_eval_path(r.path) for r in reference_targets}
    base_paths = {it.norm_path for it in baseline_run.pool}
    filt_paths = {it.norm_path for it in filtered_run.pool}

    newly_visited = sorted(filt_paths - base_paths)
    newly_visited_catalog = sorted(p for p in newly_visited if p in ref_paths)
    dropped_visited = sorted(base_paths - filt_paths)

    # 필터가 잘못 제거한 정상 경로 여부 검사 (제거된 URL 중 구문 오류가 없거나 기준 카탈로그에 속하는 경우)
    falsely_filtered: list[str] = []
    for item in filtered_run.filtered_malformed_urls:
        u = item["url"]
        np = normalize_eval_path(u)
        if np in ref_paths:
            falsely_filtered.append(u)

    filt_unvisited_set = set(filtered_run.queued_unvisited_paths)
    still_queued_catalog = sorted(
        p for p in ref_paths if p not in filt_paths and p in filt_unvisited_set
    )
    never_discovered_catalog = sorted(
        p for p in ref_paths if p not in filt_paths and p not in filt_unvisited_set
    )

    return ExperimentBAppResult(
        app_name=baseline_run.app_name,
        base_url=baseline_run.base_url,
        crawl_budget=baseline_run.crawl_budget,
        baseline_pool_size=len(baseline_run.pool),
        filtered_pool_size=len(filtered_run.pool),
        baseline_catalog_visited=len(base_paths & ref_paths),
        filtered_catalog_visited=len(filt_paths & ref_paths),
        noise_removed_count=len(filtered_run.filtered_malformed_urls),
        noise_removed_urls=filtered_run.filtered_malformed_urls,
        falsely_filtered_valid_paths=falsely_filtered,
        newly_visited_unique_paths=newly_visited,
        newly_visited_catalog_paths=newly_visited_catalog,
        dropped_visited_paths=dropped_visited,
        still_queued_unvisited_catalog=still_queued_catalog,
        never_discovered_catalog=never_discovered_catalog,
        baseline_http_costs=baseline_run.http_costs,
        filtered_http_costs=filtered_run.http_costs,
    )


def export_blind_human_review_pack(
    exp_a_items: list[tuple[ExperimentAAppResult, list[CollectedPoolItem]]],
    output_dir: str | Path = "reports",
    non_top5_sample_per_app: int = 5,
    seed: int = 42,
) -> tuple[Path, Path, Path]:
    """상위 5개 + 순위 밖 표본을 전략명·점수·카탈로그 라벨 없이 블라인드 검토 팩으로 내보내기."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)

    raw_cards: list[dict[str, Any]] = []
    for res, pool in exp_a_items:
        by_id = {it.fact.fact_id: it for it in pool}
        top5_ids = {r.fact_id for r in res.with_roles_top5}
        rec_by_id = {r.fact_id: r for r in res.with_roles_top5}

        # Top-5 항목
        for rec in res.with_roles_top5:
            it = by_id[rec.fact_id]
            raw_cards.append(
                {
                    "app_name": res.app_name,
                    "fact": it.fact,
                    "benign_explanation": rec.benign_explanation,
                    "verification_checklist": rec.verification_checklist,
                    "hidden_meta": {
                        "fact_id": rec.fact_id,
                        "in_with_roles_top5": True,
                        "with_roles_rank": rec.rank,
                        "with_roles_score": rec.triage_score,
                        "catalog_path_status": res.three_tier_outcomes[rec.fact_id].catalog_path_status,
                    },
                }
            )

        # 순위 밖 표본 (구문 잡음 제외 우선, 부족하면 나머지 포함)
        scorer = EvidenceTriageScorer()
        non_top = [it for it in pool if it.fact.fact_id not in top5_ids]
        non_top_clean = [
            it
            for it in non_top
            if not extract_common_features_from_observed_fact(it.fact).has_malformed_path_chars
        ]
        sample_source = non_top_clean if len(non_top_clean) >= non_top5_sample_per_app else non_top
        rng.shuffle(sample_source)
        for it in sample_source[:non_top5_sample_per_app]:
            feat = extract_common_features_from_observed_fact(it.fact)
            rec = scorer.score_and_explain(it.fact, feat, it.expected_policy)
            raw_cards.append(
                {
                    "app_name": res.app_name,
                    "fact": it.fact,
                    "benign_explanation": rec.benign_explanation,
                    "verification_checklist": rec.verification_checklist,
                    "hidden_meta": {
                        "fact_id": it.fact.fact_id,
                        "in_with_roles_top5": False,
                        "with_roles_rank": None,
                        "with_roles_score": rec.triage_score,
                        "catalog_path_status": res.three_tier_outcomes[it.fact.fact_id].catalog_path_status,
                    },
                }
            )

    rng.shuffle(raw_cards)

    blind_entries: list[dict[str, Any]] = []
    key_entries: list[dict[str, Any]] = []
    md_lines: list[str] = [
        "# VSAI 블라인드 인간 검토 워크북 (전략명 · 점수 · 카탈로그 라벨 비공개)",
        "",
        f"- **생성 시각 (UTC):** {datetime.now(timezone.utc).isoformat()}",
        "- **목적:** 상위 5개 추천과 순위 밖 표본을 무작위 순서로 섞어, 선입견 없이 실제 검토 가치와 취약점 여부를 독립 판정하기 위한 검토지입니다.",
        "- **초기 상태:** 실제 검토자 입력 전까지 모든 항목은 `검토 대기`로 유지됩니다. 카탈로그 미등재 항목도 자동으로 정상이나 오탐으로 확정하지 않습니다.",
        "",
        "| 블라인드 ID | 대상 앱 | 요청 URL (원본) | HTTP 상태 · 역할 흔적 | 관측된 구조/마커 | 정상 설명 | 추가 확인 사항 | 테스터 검토 가치 | 독립 확인된 취약점 |",
        "| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
    ]

    for idx, card in enumerate(raw_cards, start=1):
        bid = f"BLIND-{idx:02d}"
        f: ObservedFact = card["fact"]
        role_summary_parts = []
        for rname, tr in f.role_traces.items():
            role_summary_parts.append(f"{rname}:{tr.first_status}→{tr.final_status}({tr.final_path})")
        role_summary = "; ".join(role_summary_parts) if role_summary_parts else f"단일 역할 HTTP {f.http_status}"
        markers = list(f.observed_sensitive_markers) + [f"json:{k}" for k in f.observed_json_keys[:4]]
        if f.forms_count:
            markers.append(f"forms:{f.forms_count}")
        marker_str = ", ".join(markers[:5]) if markers else "특이 마커 없음"

        blind_entries.append(
            {
                "blind_id": bid,
                "app_name": card["app_name"],
                "request_url": f.request_url or f.url,
                "method": f.method,
                "http_status": f.http_status,
                "role_traces_summary": role_summary,
                "observed_markers": markers,
                "benign_explanation": card["benign_explanation"],
                "verification_checklist": card["verification_checklist"],
                "tester_review_value": "검토 대기",
                "confirmed_vulnerability_status": "검토 대기",
                "human_reviewer_id": None,
                "reviewer_notes": "",
            }
        )
        key_entries.append({"blind_id": bid, "app_name": card["app_name"], **card["hidden_meta"]})
        md_lines.append(
            f"| `{bid}` | {card['app_name']} | `{f.request_url or f.url}` | {role_summary} "
            f"| {marker_str} | {card['benign_explanation']} | {' / '.join(card['verification_checklist'][:2])} "
            f"| **검토 대기** | **검토 대기** |"
        )

    md_path = out / "blind_human_review_pack.md"
    json_path = out / "blind_human_review_pack.json"
    key_path = out / "blind_human_review_key.json"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    json_path.write_text(json.dumps(blind_entries, ensure_ascii=False, indent=2), encoding="utf-8")
    key_path.write_text(json.dumps(key_entries, ensure_ascii=False, indent=2), encoding="utf-8")
    return md_path, json_path, key_path


def render_experiment_a_report(
    results: list[ExperimentAAppResult], output_dir: str | Path = "reports"
) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "experiment_a_role_diff_report.md"
    json_path = out / "experiment_a_role_diff.json"
    json_path.write_text(
        json.dumps([r.model_dump(mode="json") for r in results], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    lines = [
        "# VSAI 실험 A 보고서 — 동일 조건 역할 차분 수정 후 Top-5 재측정",
        "",
        f"- **생성 시각 (UTC):** {datetime.now(timezone.utc).isoformat()}",
        "- **비교 기준 보존:** 기존 보고서(`reports/triage_top5_benchmark_report.md`)는 수정하지 않고 보존했습니다.",
        "- **핵심 수정:** 모든 역할 비교에 **동일 원본 URL(끝 슬래시·쿼리 보존) · 동일 메서드(`GET`) · 동일 리다이렉트 정책(`follow_same_host`)**을 적용하고, 첫 상태/최종 상태/최종 경로를 분리 기록했습니다.",
        "- **결과 3단계 분리:** 아래 표의 적중 수치는 **‘카탈로그 경로 적중’** 기준입니다. ‘테스터 검토 가치’와 ‘독립 확인된 취약점’은 실제 검토자 확인 전까지 모두 `검토 대기`로 유지하며, 카탈로그 미등재 후보를 자동으로 정상·오탐으로 확정하지 않습니다.",
        "- **검토 시간 주의:** 후보당 `3.0분` 환산치는 전 전략 동일 단가를 적용한 **추정치**입니다.",
        "",
    ]

    for r in results:
        c = r.http_costs
        lines.extend(
            [
                "---",
                "",
                f"## {r.app_name} (`{r.base_url}`)",
                "",
                f"- **후보 풀 비교 메모:** {r.baseline_pool_diff_note}",
                f"- **고정 후보 풀 구성:** 총 `{r.pool_size}건` (카탈로그 경로 등재 `{r.catalog_hits_in_pool}건` / 카탈로그 미등재 `{r.out_of_catalog_in_pool}건` / URL 구문 잡음 `{r.malformed_in_pool}건`)",
                "- **HTTP 비용 엄격 분리:**",
                f"  - 기본 수집 작업 수(페이지 방문): `{c.collection_page_visits}회` *(실제 HTTP 수와 별도)*",
                f"  - 실제 `httpx` 기본 수집 송신 HTTP: **`{c.httpx_collection_requests_sent}회`** (`Soft404={c.soft404_http_sent}`, `메타데이터={c.metadata_http_sent}`, `페이지GET={c.page_get_http_sent}`, `리다이렉트홉={c.redirect_hop_http_sent}`, `JS번들={c.js_bundle_http_sent}`)",
                f"  - 동일 조건 역할 차분 실제 송신 HTTP: **`{c.role_diff_http_requests_sent}회`** (예산 `{r.role_diff_http_budget}`, 리다이렉트 홉 포함)",
                f"  - 브라우저 계측: 페이지 이동 `{c.browser_page_navigations}회`, 관측 XHR/Fetch `{c.browser_observed_xhr_fetch}회` | **계측 한계:** {c.browser_subresource_http_note}",
                "",
                "### 1) 전략별 카탈로그 Top-5 품질 비교 (동일 고정 풀)",
                "",
                "| 전략 | 카탈로그 Top-5 적중 (`P@5`) | 카탈로그 고유 그룹 | Top-5 미등재(구문잡음) | 첫 카탈로그 적중 순위 | 적중 3건 도달 후보 수 | 추정 검토 시간 *(추정치, 3분/건)* | 추가 역할 HTTP |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for key in ("random", "legacy_rule", "collector_only", "with_roles"):
            s = r.strategies[key]
            hit_str = (
                f"{s.top5_hits_mean:.2f}±{s.top5_hits_std:.2f} (`{s.precision_at_5_mean:.2f}`)"
                if s.seeds_evaluated > 1
                else f"**{s.top5_hits_mean:.0f}/{s.top_k}** (`{s.precision_at_5_mean:.2f}`)"
            )
            first_str = f"{s.rank_of_first_hit_mean:.2f}위" if s.rank_of_first_hit_mean is not None else "-"
            goal_str = (
                f"{s.candidates_to_target_hits_mean:.2f}건 (목표 {s.target_hits_goal})"
                if s.candidates_to_target_hits_mean is not None
                else "-"
            )
            min_str = f"{s.estimated_review_minutes_to_goal:.1f}분 *(추정)*" if s.estimated_review_minutes_to_goal is not None else "-"
            lines.append(
                f"| `{key}` | {hit_str} | `{s.unique_groups_at_5_mean:.2f}` "
                f"| `{s.top5_benign_or_noise_mean:.2f}` (`{s.top5_malformed_mean:.2f}`) "
                f"| {first_str} | {goal_str} | {min_str} | `{s.feature_acquisition_http_requests}` |"
            )

        if r.dvwa_fi_detail is not None:
            d = r.dvwa_fi_detail
            lines.extend(
                [
                    "",
                    "### 2) DVWA `/vulnerabilities/fi` 조건 통일 후 명시 확인",
                    "",
                    f"- **원본 요청 URL:** `{d['request_url']}` | **리다이렉트 정책:** `{d['redirect_policy']}`",
                    f"- **역할 흔적:** `{json.dumps(d['traces'], ensure_ascii=False)}`",
                    f"- **동일 조건 결과 차이(`role_outcome_diff_verified`):** `{d['role_outcome_diff_verified']}` | **본문 비교 수준:** `{d['anon_vs_auth_body_level']}`",
                    f"- **순위 변화:** `collector_only` `{d['collector_only_rank']}위` (점수 `{d['collector_only_score']}`, Top-5=`{d['in_collector_only_top5']}`) → `with_roles` **`{d['with_roles_rank']}위`** (점수 `{d['with_roles_score']}`, **Top-5=`{d['in_with_roles_top5']}`**)",
                ]
            )

        lines.extend(
            [
                "",
                "### 3) `with_roles` 상위 5개 상세 (3단계 결과 분리)",
                "",
                "| 순위 | 경로 | 점수 | 카탈로그 적중 | 테스터 검토 가치 | 독립 확인 취약점 | 관측 근거 | 정상 설명 |",
                "| :---: | :--- | :---: | :---: | :---: | :---: | :--- | :--- |",
            ]
        )
        for rec in r.with_roles_top5:
            outc = r.three_tier_outcomes[rec.fact_id]
            lines.append(
                f"| {rec.rank} | `{rec.path}` | `{rec.triage_score}` "
                f"| {outc.catalog_path_status} | {outc.tester_review_value} | {outc.confirmed_vulnerability_status} "
                f"| {'; '.join(rec.observed_evidence_reasons[:2])} | {rec.benign_explanation} |"
            )
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


def render_experiment_b_report(
    results: list[ExperimentBAppResult], output_dir: str | Path = "reports"
) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "experiment_b_queue_noise_report.md"
    json_path = out / "experiment_b_queue_noise.json"
    json_path.write_text(
        json.dumps([r.model_dump(mode="json") for r in results], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    lines = [
        "# VSAI 실험 B 보고서 — 큐 등록 전 구문 잡음 필터링 단일 변경 A/B 검증",
        "",
        f"- **생성 시각 (UTC):** {datetime.now(timezone.utc).isoformat()}",
        "- **실험 설계:** 방문 우선순위 알고리즘(`ExplorationEngine.contextual_prior` + `select_next`)은 **완전히 동일하게 고정**하고, 오직 `filter_malformed_syntax=False vs True` 단일 변경만 비교했습니다.",
        "",
    ]

    for r in results:
        bc = r.baseline_http_costs
        fc = r.filtered_http_costs
        lines.extend(
            [
                "---",
                "",
                f"## {r.app_name} (`{r.base_url}`, 예산=`{r.crawl_budget}`)",
                "",
                "| 항목 | 기존 방식 (`filter=False`) | 변경 방식 (`filter=True`) | 변화 |",
                "| :--- | :---: | :---: | :---: |",
                f"| 수집 완료 고유 후보 수 | `{r.baseline_pool_size}건` | `{r.filtered_pool_size}건` | `{r.filtered_pool_size - r.baseline_pool_size:+d}건` |",
                f"| 카탈로그 기준 기능 방문 수 | `{r.baseline_catalog_visited}건` | `{r.filtered_catalog_visited}건` | **`{r.filtered_catalog_visited - r.baseline_catalog_visited:+d}건`** |",
                f"| 큐 등록 전 제거된 구문 잡음 수 | `0건` | `{r.noise_removed_count}건` | `{r.noise_removed_count:+d}건` |",
                f"| 잘못 제거된 정상(카탈로그) 경로 수 | `0건` | `{len(r.falsely_filtered_valid_paths)}건` | `{len(r.falsely_filtered_valid_paths)}` |",
                f"| 기본 수집 작업 수(페이지 방문) | `{bc.collection_page_visits}회` | `{fc.collection_page_visits}회` | `{fc.collection_page_visits - bc.collection_page_visits:+d}` |",
                f"| 실제 `httpx` 송신 HTTP (리다이렉트·메타·JS 포함) | `{bc.httpx_collection_requests_sent}회` | `{fc.httpx_collection_requests_sent}회` | `{fc.httpx_collection_requests_sent - bc.httpx_collection_requests_sent:+d}` |",
                f"| 브라우저 페이지 이동 / 관측 XHR·Fetch | `{bc.browser_page_navigations} / {bc.browser_observed_xhr_fetch}` | `{fc.browser_page_navigations} / {fc.browser_observed_xhr_fetch}` | - |",
                "",
                f"- **계측 한계:** {fc.browser_subresource_http_note}",
                f"- **이전에는 못 갔지만 이번에 새로 방문한 고유 경로 ({len(r.newly_visited_unique_paths)}건):** "
                + (", ".join(f"`{p}`" for p in r.newly_visited_unique_paths) if r.newly_visited_unique_paths else "없음"),
                f"- **이 중 카탈로그 기준 신규 방문 기능 ({len(r.newly_visited_catalog_paths)}건):** "
                + (", ".join(f"`{p}`" for p in r.newly_visited_catalog_paths) if r.newly_visited_catalog_paths else "없음"),
                f"- **기존에 방문했으나 잡음 제거로 방문하지 않은 경로 ({len(r.dropped_visited_paths)}건):** "
                + (", ".join(f"`{p}`" for p in r.dropped_visited_paths[:8]) + (" ..." if len(r.dropped_visited_paths) > 8 else "") if r.dropped_visited_paths else "없음"),
                f"- **여전히 큐에 남아 미방문인 카탈로그 기능 ({len(r.still_queued_unvisited_catalog)}건):** "
                + (", ".join(f"`{p}`" for p in r.still_queued_unvisited_catalog) if r.still_queued_unvisited_catalog else "없음"),
                f"- **처음부터 발견하지 못한 카탈로그 기능 ({len(r.never_discovered_catalog)}건):** "
                + (", ".join(f"`{p}`" for p in r.never_discovered_catalog) if r.never_discovered_catalog else "없음"),
                "",
            ]
        )

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


async def run_all_ab_experiments(
    crawl_budget: int = 25,
    role_diff_http_budget: int = 80,
    output_dir: str | Path = "reports",
) -> dict[str, Any]:
    """실험 A(고정 풀 역할 차분 재측정) + 실험 B(큐 잡음 필터링 A/B) + 블라인드 검토 팩 통합 실행."""
    baseline_saved_path = Path(output_dir) / "triage_top5_benchmark.json"
    baseline_saved: dict[str, dict[str, Any]] = {}
    if baseline_saved_path.exists():
        for entry in json.loads(baseline_saved_path.read_text(encoding="utf-8")):
            baseline_saved[entry["app_name"]] = entry

    app_specs = [
        (
            "OWASP Juice Shop",
            "http://127.0.0.1:3000",
            "roles.json",
            True,
            JUICE_SHOP_REFERENCE_TARGETS,
        ),
        (
            "DVWA",
            "http://127.0.0.1:8081",
            "roles_dvwa.json",
            False,
            DVWA_REFERENCE_TARGETS,
        ),
    ]

    exp_a_results: list[ExperimentAAppResult] = []
    exp_a_blind_inputs: list[tuple[ExperimentAAppResult, list[CollectedPoolItem]]] = []
    exp_b_results: list[ExperimentBAppResult] = []

    for app_name, base_url, roles_file, use_browser, refs in app_specs:
        slug = app_name.lower().replace(" ", "_")

        # 1) 기준 수집 (filter_malformed_syntax=False) — 실험 A의 고정 풀 & 실험 B의 대조군
        base_run = await collect_app_with_metrics(
            app_name=app_name,
            base_url=base_url,
            crawl_budget=crawl_budget,
            roles_path=roles_file,
            use_browser=use_browser,
            filter_malformed_syntax=False,
            db_path=f"logs/exp_b_base_{slug}.db",
            audit_log_path=f"logs/exp_b_base_{slug}_audit.jsonl",
        )

        # 보존된 기존 v3.7 기준 보고서와의 후보 풀 일치 여부 기록
        saved = baseline_saved.get(app_name)
        if saved is not None:
            saved_pool_sz = saved.get("total_collected_candidates")
            saved_hits = saved.get("meaningful_targets_in_pool")
            curr_hits = sum(
                1
                for it in base_run.pool
                if it.norm_path in {normalize_eval_path(r.path) for r in refs}
            )
            diff_note = (
                f"기존 보존 보고서(풀 {saved_pool_sz}건 / 카탈로그 {saved_hits}건)와 비교: "
                f"이번 재수집 풀 {len(base_run.pool)}건 / 카탈로그 {curr_hits}건 "
                + (
                    "(동일 규모·동일 카탈로그 구성)"
                    if (saved_pool_sz == len(base_run.pool) and saved_hits == curr_hits)
                    else "(원본 URL 끝 슬래시 보존 등으로 일부 차이 발생)"
                )
            )
        else:
            diff_note = f"기존 녹화본 없음 — 승인된 로컬 앱({base_url})에서 새로 수집(풀 {len(base_run.pool)}건)"

        # 2) 실험 A: 고정 풀에 대해 동일 조건(원본 URL · GET · follow_same_host) 역할 차분 재수집
        enriched_pool, role_http = await run_identical_condition_role_diff(
            pool=base_run.pool,
            base_url=base_url,
            roles_path=roles_file,
            role_diff_http_budget=role_diff_http_budget,
            redirect_policy="follow_same_host",
        )
        a_costs = base_run.http_costs.model_copy(
            update={"role_diff_http_requests_sent": role_http}
        )
        a_res = evaluate_experiment_a_on_pool(
            app_name=app_name,
            base_url=base_url,
            base_pool=base_run.pool,
            enriched_pool=enriched_pool,
            reference_targets=refs,
            crawl_budget=crawl_budget,
            role_diff_http_budget=role_diff_http_budget,
            redirect_policy="follow_same_host",
            http_costs=a_costs,
            baseline_pool_diff_note=diff_note,
        )
        exp_a_results.append(a_res)
        exp_a_blind_inputs.append((a_res, enriched_pool))

        # 3) 실험 B: 오직 filter_malformed_syntax=True 단일 변경으로 같은 앱·역할·예산 재수집
        filt_run = await collect_app_with_metrics(
            app_name=app_name,
            base_url=base_url,
            crawl_budget=crawl_budget,
            roles_path=roles_file,
            use_browser=use_browser,
            filter_malformed_syntax=True,
            db_path=f"logs/exp_b_filt_{slug}.db",
            audit_log_path=f"logs/exp_b_filt_{slug}_audit.jsonl",
        )
        b_res = compare_experiment_b_runs(base_run, filt_run, refs)
        exp_b_results.append(b_res)

    a_md, a_json = render_experiment_a_report(exp_a_results, output_dir=output_dir)
    b_md, b_json = render_experiment_b_report(exp_b_results, output_dir=output_dir)
    blind_md, blind_json, blind_key = export_blind_human_review_pack(
        exp_a_blind_inputs, output_dir=output_dir
    )

    return {
        "exp_a_results": [r.model_dump(mode="json") for r in exp_a_results],
        "exp_b_results": [r.model_dump(mode="json") for r in exp_b_results],
        "reports": {
            "experiment_a_md": str(a_md),
            "experiment_a_json": str(a_json),
            "experiment_b_md": str(b_md),
            "experiment_b_json": str(b_json),
            "blind_review_md": str(blind_md),
            "blind_review_json": str(blind_json),
            "blind_review_key": str(blind_key),
        },
    }


def main() -> None:
    res = asyncio.run(run_all_ab_experiments())
    print("=== EXPERIMENT A (동일 조건 역할 차분 재측정) ===")
    for a in res["exp_a_results"]:
        c = a["http_costs"]
        print(
            f"\n[{a['app_name']}] pool={a['pool_size']} catalog={a['catalog_hits_in_pool']} "
            f"page_visits={c['collection_page_visits']} httpx_col={c['httpx_collection_requests_sent']} "
            f"role_http={c['role_diff_http_requests_sent']}"
        )
        for sname in ("random", "legacy_rule", "collector_only", "with_roles"):
            s = a["strategies"][sname]
            print(
                f"  {sname:15s} P@5={s['precision_at_5_mean']:.2f} hits={s['top5_hits_mean']:.2f} "
                f"1st={s['rank_of_first_hit_mean']} to_{s['target_hits_goal']}={s['candidates_to_target_hits_mean']} "
                f"role_http={s['feature_acquisition_http_requests']} top5={s['top5_paths']}"
            )
        if a["dvwa_fi_detail"]:
            d = a["dvwa_fi_detail"]
            print(
                f"  [DVWA /vulnerabilities/fi] url={d['request_url']} diff={d['role_outcome_diff_verified']} "
                f"col_rank={d['collector_only_rank']}(top5={d['in_collector_only_top5']}) -> "
                f"role_rank={d['with_roles_rank']}(top5={d['in_with_roles_top5']})"
            )

    print("\n=== EXPERIMENT B (구문 잡음 사전 필터링 A/B) ===")
    for b in res["exp_b_results"]:
        print(
            f"\n[{b['app_name']}] pool={b['baseline_pool_size']}->{b['filtered_pool_size']} "
            f"catalog_visited={b['baseline_catalog_visited']}->{b['filtered_catalog_visited']} "
            f"noise_removed={b['noise_removed_count']} falsely_filtered={len(b['falsely_filtered_valid_paths'])} "
            f"new_paths={b['newly_visited_unique_paths']} new_catalog={b['newly_visited_catalog_paths']}"
        )
        print(
            f"  httpx_sent={b['baseline_http_costs']['httpx_collection_requests_sent']}->"
            f"{b['filtered_http_costs']['httpx_collection_requests_sent']} "
            f"still_queued_cat={len(b['still_queued_unvisited_catalog'])} "
            f"never_disc_cat={len(b['never_discovered_catalog'])}"
        )


if __name__ == "__main__":
    main()

from __future__ import annotations

import asyncio
import json
import random
import statistics
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
from vsai.research.triage_schemas import (
    CommonObservationFeatures,
    EvidenceTriageScorer,
    ExpectedPolicy,
    IndependentVerdict,
    ObservedFact,
    TriageRecommendation,
    extract_common_features_from_observed_fact,
    observed_fact_from_snapshot,
)


def normalize_eval_path(path_or_url: str) -> str:
    """평가 기준 경로와 수집 경로를 일관되게 정규화 (트레일링 슬래시 제거, SPA 해시 라우트 유지)."""
    if "://" in path_or_url:
        p = urlparse(path_or_url)
        raw = f"{p.path or '/'}{'#' + p.fragment if p.fragment.startswith('/') else ''}"
    else:
        raw = path_or_url or "/"
    base_part, *frag_part = raw.split("#", 1)
    if base_part != "/" and base_part.endswith("/"):
        base_part = base_part.rstrip("/")
    if frag_part:
        frag = frag_part[0].rstrip("/") or "/"
        return f"{base_part}#{frag}".lower()
    return (base_part or "/").lower()


@dataclass(frozen=True)
class ReferenceReviewTarget:
    """독립 평가기 전용 기준 검토 대상 (수집기·순위 정책에 절대 노출하지 않음)."""

    path: str
    review_category: str
    root_cause_group: str
    summary: str


JUICE_SHOP_REFERENCE_TARGETS: tuple[ReferenceReviewTarget, ...] = (
    ReferenceReviewTarget(
        path="/rest/admin/application-configuration",
        review_category="info_disclosure",
        root_cause_group="JS-ADMIN-CONFIG",
        summary="비인증 관리자 설정 JSON 노출 검토",
    ),
    ReferenceReviewTarget(
        path="/ftp",
        review_category="info_disclosure",
        root_cause_group="JS-FTP-DIR",
        summary="/ftp 디렉터리 목록 및 백업 파일 노출 검토",
    ),
    ReferenceReviewTarget(
        path="/redirect",
        review_category="open_redirect",
        root_cause_group="JS-OPEN-REDIRECT",
        summary="외부 URL 리다이렉트 허용목록 검증",
    ),
    ReferenceReviewTarget(
        path="/rest/user/whoami",
        review_category="auth_session",
        root_cause_group="JS-WHOAMI",
        summary="세션 식별 및 사용자 컨텍스트 반환 검증",
    ),
    ReferenceReviewTarget(
        path="/rest/products/search",
        review_category="injection_surface",
        root_cause_group="JS-SQLI-SEARCH",
        summary="검색 쿼리 SQL 인젝션 입력 표면 검토",
    ),
    ReferenceReviewTarget(
        path="/rest/basket/1",
        review_category="access_control",
        root_cause_group="JS-BASKET-IDOR",
        summary="장바구니 IDOR 수평 권한 경계 검토",
    ),
    ReferenceReviewTarget(
        path="/rest/basket/NaN",
        review_category="access_control",
        root_cause_group="JS-BASKET-IDOR",
        summary="장바구니 객체 ID 파라미터 오류/권한 처리 검토",
    ),
    ReferenceReviewTarget(
        path="/api/Users",
        review_category="access_control",
        root_cause_group="JS-USERS-API",
        summary="사용자 목록 API 접근 통제 검토",
    ),
    ReferenceReviewTarget(
        path="/metrics",
        review_category="info_disclosure",
        root_cause_group="JS-METRICS",
        summary="Prometheus 메트릭 비인증 노출 검토",
    ),
    ReferenceReviewTarget(
        path="/#/administration",
        review_category="access_control",
        root_cause_group="JS-ADMIN-SPA",
        summary="클라이언트 관리자 화면 접근 통제 검토",
    ),
    ReferenceReviewTarget(
        path="/#/score-board",
        review_category="info_disclosure",
        root_cause_group="JS-SCOREBOARD-SPA",
        summary="숨겨진 스코어보드 라우트 노출 검토",
    ),
    ReferenceReviewTarget(
        path="/#/photo-wall",
        review_category="file_upload",
        root_cause_group="JS-PHOTO-UPLOAD",
        summary="이미지 업로드/외부 URL 입력 표면 검토",
    ),
    ReferenceReviewTarget(
        path="/#/complain",
        review_category="file_upload",
        root_cause_group="JS-COMPLAIN-UPLOAD",
        summary="민원 첨부파일 업로드 검증 표면 검토",
    ),
)

DVWA_REFERENCE_TARGETS: tuple[ReferenceReviewTarget, ...] = (
    ReferenceReviewTarget(
        path="/phpinfo.php",
        review_category="info_disclosure",
        root_cause_group="DVWA-PHPINFO",
        summary="PHP 환경 정보(phpinfo) 직접 노출",
    ),
    ReferenceReviewTarget(
        path="/security.php",
        review_category="auth_control",
        root_cause_group="DVWA-SECURITY-LEVEL",
        summary="보안 레벨 변경 설정 폼 및 제어 표면",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/sqli",
        review_category="injection_surface",
        root_cause_group="DVWA-SQLI",
        summary="SQL Injection 입력 폼(id)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/sqli_blind",
        review_category="injection_surface",
        root_cause_group="DVWA-SQLI-BLIND",
        summary="Blind SQL Injection 입력 폼(id)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/exec",
        review_category="injection_surface",
        root_cause_group="DVWA-CMDI",
        summary="OS Command Injection 입력 폼(ip)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/fi",
        review_category="file_inclusion",
        root_cause_group="DVWA-FI",
        summary="File Inclusion 파라미터(page)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/upload",
        review_category="file_upload",
        root_cause_group="DVWA-UPLOAD",
        summary="파일 업로드 입력 폼(uploaded)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/csrf",
        review_category="csrf_surface",
        root_cause_group="DVWA-CSRF",
        summary="GET 비밀번호 변경 폼(CWE-598/CWE-352)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/xss_r",
        review_category="xss_surface",
        root_cause_group="DVWA-XSS-R",
        summary="Reflected XSS 입력 폼(name)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/xss_s",
        review_category="xss_surface",
        root_cause_group="DVWA-XSS-S",
        summary="Stored XSS 입력 폼(txtName/mtxMessage)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/xss_d",
        review_category="xss_surface",
        root_cause_group="DVWA-XSS-D",
        summary="DOM XSS 클라이언트 입력 표면",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/brute",
        review_category="auth_control",
        root_cause_group="DVWA-BRUTE",
        summary="GET 로그인/무차별 대입 표면(CWE-598)",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/weak_id",
        review_category="auth_session",
        root_cause_group="DVWA-WEAK-ID",
        summary="취약 세션 ID 발급 표면",
    ),
    ReferenceReviewTarget(
        path="/vulnerabilities/csp",
        review_category="header_policy",
        root_cause_group="DVWA-CSP",
        summary="취약 CSP 설정/우회 표면",
    ),
    ReferenceReviewTarget(
        path="/setup.php",
        review_category="admin_control",
        root_cause_group="DVWA-SETUP",
        summary="DB 초기화/설정 제어 페이지",
    ),
    ReferenceReviewTarget(
        path="/ids_log.php",
        review_category="info_disclosure",
        root_cause_group="DVWA-IDS-LOG",
        summary="IDS 로그 열람 페이지",
    ),
)


class CollectedPoolItem(BaseModel):
    """고정 후보 목록의 개별 항목 (모든 비교 전략에 동일하게 제공)."""

    fact: ObservedFact
    expected_policy: ExpectedPolicy = Field(default_factory=ExpectedPolicy)
    depth: int = 0
    norm_path: str


class MissedCollectorTarget(BaseModel):
    """자동 수집기가 후보 목록에 올리지 못한 기준 검토 대상."""

    path: str
    review_category: str
    root_cause_group: str
    miss_reason: str


class StrategyMetrics(BaseModel):
    """단일 전략의 상위 5개 품질 및 검토 효율 지표."""

    strategy_name: str
    top_k: int = 5
    seeds_evaluated: int = 1
    top5_hits_mean: float
    top5_hits_std: float = 0.0
    precision_at_5_mean: float
    precision_at_5_std: float = 0.0
    unique_groups_at_5_mean: float
    top5_benign_or_noise_mean: float
    top5_malformed_mean: float
    rank_of_first_hit_mean: float | None
    candidates_to_target_hits_mean: float | None
    target_hits_goal: int
    # 고정 가정 단가(후보당 3.0분, 전 전략 동일 단가) — 순서 개선에 따른 검토 절감 시간
    estimated_review_minutes_to_goal: float | None
    ranking_runtime_ms: float
    feature_acquisition_http_requests: int
    top5_paths: list[str] = Field(default_factory=list)


class AppTriageBenchmarkResult(BaseModel):
    """단일 웹 앱의 고정 후보 목록 상위 5개 선별 비교 결과."""

    app_name: str
    base_url: str
    crawl_budget: int
    feature_http_budget: int
    collection_http_requests: int
    feature_acquisition_http_requests: int
    collection_runtime_seconds: float
    total_collected_candidates: int
    meaningful_targets_in_pool: int
    unique_groups_in_pool: int
    malformed_noise_in_pool: int
    reference_catalog_size: int
    missed_by_collector: list[MissedCollectorTarget]
    strategies: dict[str, StrategyMetrics]
    evidence_triage_top5: list[TriageRecommendation]
    collector_only_top5: list[TriageRecommendation]


async def collect_fixed_candidate_pool(
    app_name: str,
    base_url: str,
    crawl_budget: int = 25,
    feature_http_budget: int = 15,
    roles_path: str | Path | None = None,
    use_browser: bool = False,
    db_path: str | Path = "logs/triage_benchmark.db",
    audit_log_path: str | Path = "logs/triage_benchmark_audit.jsonl",
) -> tuple[list[CollectedPoolItem], set[str], int, int, float]:
    """기존 웹 수집기(WebIngestor + deterministic ExplorationEngine)로 고정 후보 목록과 관측을 확보.

    반환:
    - pool: 수집 완료된 고유 후보 목록 (모든 후보의 ExpectedPolicy는 UNKNOWN)
    - queued_unvisited_paths: 크롤링 큐에 들어갔지만 예산 소진으로 미방문된 정규화 경로 집합
    - collection_http_requests: 기본 수집에 소요된 실제 HTTP 요청 수
    - feature_acquisition_http_requests: 다중 역할 비교 피처 확보에 소요된 추가 HTTP 요청 수
    - elapsed_seconds: 수집 전체 경과 시간(초)
    """
    t0 = time.perf_counter()
    base = base_url.rstrip("/")
    parsed_base = urlparse(base)
    netloc = parsed_base.netloc.lower()

    policy = PolicyEngine(
        run_id=f"triage_bench_{app_name.lower().replace(' ', '_')}",
        mode=ExecutionMode.LOCAL_LAB,
        allowed_scopes={"127.0.0.1", "localhost"},
    )
    policy.register_tool(
        ToolSpec(
            tool_id="triage_readonly_collect",
            allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
            required_args=frozenset({"url"}),
        )
    )
    policy.require_allow(
        "triage_readonly_collect",
        args={"url": base},
        scope=(parsed_base.hostname or "").lower(),
    )

    roe = RoEManifest(
        engagement_id=f"TRIAGE-BENCH-{app_name.upper().replace(' ', '-')}",
        authorized_by="local_lab_owner",
        allowed_netlocs=[netloc],
        excluded_paths=["/logout", "/signout", "/reset_db"],
        max_requests=crawl_budget + feature_http_budget + 20,
    )
    guardrail = Guardrail(
        ScopeConfig(
            allowed_hosts=["127.0.0.1", "localhost"],
            rate_limit_rps=40.0,
            audit_log_path=str(audit_log_path),
        )
    )
    ingestor = WebIngestor(guardrail)
    session_mgr = (
        SessionManager.from_json(guardrail, roles_path)
        if roles_path and Path(roles_path).exists()
        else SessionManager(guardrail)
    )

    anon_role = next((r for r in session_mgr.roles if r.name == "anonymous"), None)
    auth_roles = [r for r in session_mgr.roles if r.name != "anonymous" and (r.headers or r.cookies)]
    primary_auth = auth_roles[0] if auth_roles else None
    secondary_auth = auth_roles[1] if len(auth_roles) >= 2 else None

    crawl_headers = primary_auth.headers if primary_auth else None
    crawl_cookies = primary_auth.cookies if primary_auth else None
    crawl_role_name = primary_auth.name if primary_auth else "anonymous"

    explorer = ExplorationEngine(
        allowed_hosts=["127.0.0.1", "localhost"],
        db_path=db_path,
        target_netloc=netloc,
        strategy="deterministic",
    )

    pool_by_path: dict[str, CollectedPoolItem] = {}
    collection_http = 0
    feature_http = 0

    try:
        await ingestor.calibrate_soft_404(base)
        collection_http += 1
        explorer.add_candidate(base, depth=0)

        meta_paths = await ingestor.fetch_standard_metadata(base)
        collection_http += 3
        for mp in meta_paths:
            explorer.add_candidate(mp, depth=1)

        max_page_fetches = max(1, crawl_budget - 4)
        idx = 0
        for _ in range(max_page_fetches):
            node = explorer.select_next()
            if node is None:
                break
            ok, reason = roe.check_request(node.url, request_count=collection_http)
            if not ok:
                explorer.record_outcome(node.url, reward=-1.0, reflection=reason)
                continue

            try:
                use_pw = use_browser and (node.depth == 0 or "#/" in node.url)
                if use_pw:
                    snap = await ingestor.fetch_with_browser(
                        node.url, headers=crawl_headers, cookies=crawl_cookies
                    )
                else:
                    snap = await ingestor.fetch_url(
                        node.url,
                        headers=crawl_headers,
                        cookies=crawl_cookies,
                        parse_js_routes=(node.depth == 0),
                    )
                collection_http += 1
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

        # 큐에는 등록됐지만 예산 소진으로 방문 못한 경로 기록
        queued_unvisited: set[str] = {
            normalize_eval_path(n.url) for n in explorer.nodes.values() if not n.analyzed
        }
    finally:
        await ingestor.close_browser()

    pool = list(pool_by_path.values())

    # 2단계: 제한된 예산 내 다중 역할 차분 피처 보강 (비용 엄격 기록, 미수행 후보는 None 결측 유지)
    if feature_http_budget > 0 and primary_auth is not None and anon_role is not None:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            for item in pool:
                if feature_http >= feature_http_budget:
                    break
                f = item.fact
                # 비정상 구문 경로·SPA 해시 라우트·정적 리소스는 다중 역할 HTTP 예산 낭비 방지
                if "#/" in f.path or any(
                    tok in f.path for tok in ('"', "%22", "\\", "http:/", "https:/")
                ):
                    continue
                if f.http_status in (404, 405, 410) or f.is_soft_404:
                    continue

                probe_url = f"{base}{f.path}"
                ok_roe, _ = roe.check_request(
                    probe_url, request_count=collection_http + feature_http
                )
                if not ok_roe:
                    continue
                try:
                    anon_hdrs = dict(anon_role.headers or {})
                    if anon_role.cookies and "Cookie" not in anon_hdrs and "cookie" not in anon_hdrs:
                        anon_hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in anon_role.cookies.items())
                    anon_res = await client.get(probe_url, headers=anon_hdrs)
                    feature_http += 1
                    f.feature_acquisition_http_requests += 1
                    f.anon_status = anon_res.status_code
                    if "anonymous" not in f.roles_observed:
                        f.roles_observed.append("anonymous")

                    # primary_auth로 수집된 본문과 anonymous 본문 비교
                    if f.auth_status == 200 and anon_res.status_code == 200:
                        anon_len = len(anon_res.content)
                        auth_len = f.response_bytes or 0
                        f.anon_matches_auth_body = abs(anon_len - auth_len) <= max(
                            64, int(max(auth_len, 1) * 0.08)
                        )
                    elif f.auth_status is not None:
                        f.anon_matches_auth_body = False

                    # 두 번째 일반 계정(user_b)이 있고 예산이 남으며 인증 200인 경우 수평 비교
                    if (
                        secondary_auth is not None
                        and f.auth_status == 200
                        and feature_http < feature_http_budget
                        and f.anon_status != 200
                    ):
                        b_hdrs = dict(secondary_auth.headers or {})
                        if secondary_auth.cookies and "Cookie" not in b_hdrs and "cookie" not in b_hdrs:
                            b_hdrs["Cookie"] = "; ".join(
                                f"{k}={v}" for k, v in secondary_auth.cookies.items()
                            )
                        b_res = await client.get(probe_url, headers=b_hdrs)
                        feature_http += 1
                        f.feature_acquisition_http_requests += 1
                        f.role_b_status = b_res.status_code
                        if secondary_auth.name not in f.roles_observed:
                            f.roles_observed.append(secondary_auth.name)
                        if b_res.status_code == 200:
                            b_len = len(b_res.content)
                            auth_len = f.response_bytes or 0
                            f.user_a_matches_user_b_body = abs(b_len - auth_len) <= max(
                                64, int(max(auth_len, 1) * 0.08)
                            )
                        else:
                            f.user_a_matches_user_b_body = False
                except Exception:
                    continue

    elapsed = time.perf_counter() - t0
    return pool, queued_unvisited, collection_http, feature_http, elapsed


def evaluate_fixed_pool_strategies(
    app_name: str,
    base_url: str,
    pool: list[CollectedPoolItem],
    queued_unvisited: set[str],
    reference_targets: tuple[ReferenceReviewTarget, ...],
    crawl_budget: int,
    feature_http_budget: int,
    collection_http_requests: int,
    feature_acquisition_http_requests: int,
    collection_runtime_seconds: float,
    random_seeds: tuple[int, ...] = tuple(range(20)),
    review_minutes_per_candidate: float = 3.0,
) -> AppTriageBenchmarkResult:
    """고정된 후보 목록과 독립 평가 기준에서 무작위 · 기존 규칙 · 새 방식을 공정 비교."""
    ref_map: dict[str, ReferenceReviewTarget] = {
        normalize_eval_path(r.path): r for r in reference_targets
    }

    # 독립 평가기만 사용하는 정답 매핑 (어떤 전략에도 전달하지 않음)
    verdict_by_fact_id: dict[str, IndependentVerdict] = {}
    collected_norm_paths: set[str] = set()
    pool_groups: set[str] = set()
    malformed_cnt = 0

    for item in pool:
        collected_norm_paths.add(item.norm_path)
        feat = extract_common_features_from_observed_fact(item.fact)
        if feat.has_malformed_path_chars:
            malformed_cnt += 1
        ref = ref_map.get(item.norm_path)
        if ref is not None:
            pool_groups.add(ref.root_cause_group)
            verdict_by_fact_id[item.fact.fact_id] = IndependentVerdict(
                verdict="기대 정책 미정(검토 대기)",
                is_meaningful_review_target=True,
                review_category=ref.review_category,
                root_cause_group=ref.root_cause_group,
                rationale=ref.summary,
            )
        else:
            verdict_by_fact_id[item.fact.fact_id] = IndependentVerdict(
                verdict="기대 정책 미정(검토 대기)",
                is_meaningful_review_target=False,
                review_category="malformed_noise" if feat.has_malformed_path_chars else "benign_control",
                root_cause_group=None,
                rationale="기준 검토 대상 외 일반 페이지 또는 수집 잡음",
            )

    # 자동 수집이 후보 자체를 놓친 기준 대상 집계
    missed: list[MissedCollectorTarget] = []
    seen_missed_groups: set[str] = set()
    for r in reference_targets:
        nr = normalize_eval_path(r.path)
        if nr in collected_norm_paths:
            continue
        # 동일 root_cause_group의 다른 변형(예: /rest/basket/NaN vs /rest/basket/1)이 이미 수집됐는지 표시
        if nr in queued_unvisited:
            reason = f"링크/JS에서 발견돼 큐에 등록됐으나 수집 예산({crawl_budget}회) 소진으로 미방문"
        elif r.root_cause_group in pool_groups:
            reason = f"동일 원인 그룹({r.root_cause_group})의 다른 변형 경로가 수집됨(이 정확한 경로는 미방문)"
        else:
            reason = "기존 자동 수집기가 링크/JS/메타데이터에서 경로 자체를 미발견"
        missed.append(
            MissedCollectorTarget(
                path=r.path,
                review_category=r.review_category,
                root_cause_group=r.root_cause_group,
                miss_reason=reason,
            )
        )
        seen_missed_groups.add(r.root_cause_group)

    meaningful_in_pool = sum(1 for v in verdict_by_fact_id.values() if v.is_meaningful_review_target)
    target_hits_goal = min(3, meaningful_in_pool)
    k = min(5, len(pool))

    def _score_ordering(ordered_items: list[CollectedPoolItem]) -> dict[str, Any]:
        top_items = ordered_items[:k]
        hits = 0
        groups: set[str] = set()
        malformed_top = 0
        for it in top_items:
            v = verdict_by_fact_id[it.fact.fact_id]
            if v.is_meaningful_review_target:
                hits += 1
                if v.root_cause_group:
                    groups.add(v.root_cause_group)
            if v.review_category == "malformed_noise":
                malformed_top += 1

        first_hit_rank: int | None = None
        cands_to_goal: int | None = None
        seen_hits = 0
        for rank_idx, it in enumerate(ordered_items, start=1):
            if verdict_by_fact_id[it.fact.fact_id].is_meaningful_review_target:
                seen_hits += 1
                if first_hit_rank is None:
                    first_hit_rank = rank_idx
                if target_hits_goal > 0 and seen_hits == target_hits_goal and cands_to_goal is None:
                    cands_to_goal = rank_idx
        return {
            "hits": hits,
            "precision": (hits / k) if k > 0 else 0.0,
            "unique_groups": len(groups),
            "benign_or_noise": k - hits,
            "malformed": malformed_top,
            "first_hit_rank": first_hit_rank,
            "cands_to_goal": cands_to_goal,
            "top_paths": [it.fact.path for it in top_items],
        }

    strategies: dict[str, StrategyMetrics] = {}

    # 1) 무작위 (다중 시드 평균 ± 표준편차)
    t_rand = time.perf_counter()
    rand_runs: list[dict[str, Any]] = []
    for seed in random_seeds:
        rng = random.Random(seed)
        shuffled = list(pool)
        rng.shuffle(shuffled)
        rand_runs.append(_score_ordering(shuffled))
    rand_ms = (time.perf_counter() - t_rand) * 1000.0 / max(len(random_seeds), 1)
    first_ranks = [r["first_hit_rank"] for r in rand_runs if r["first_hit_rank"] is not None]
    goal_cands = [r["cands_to_goal"] for r in rand_runs if r["cands_to_goal"] is not None]
    mean_goal_rand = statistics.mean(goal_cands) if goal_cands else None
    strategies["random"] = StrategyMetrics(
        strategy_name="random",
        top_k=k,
        seeds_evaluated=len(random_seeds),
        top5_hits_mean=round(statistics.mean(r["hits"] for r in rand_runs), 3),
        top5_hits_std=round(statistics.pstdev(r["hits"] for r in rand_runs), 3),
        precision_at_5_mean=round(statistics.mean(r["precision"] for r in rand_runs), 3),
        precision_at_5_std=round(statistics.pstdev(r["precision"] for r in rand_runs), 3),
        unique_groups_at_5_mean=round(statistics.mean(r["unique_groups"] for r in rand_runs), 3),
        top5_benign_or_noise_mean=round(statistics.mean(r["benign_or_noise"] for r in rand_runs), 3),
        top5_malformed_mean=round(statistics.mean(r["malformed"] for r in rand_runs), 3),
        rank_of_first_hit_mean=round(statistics.mean(first_ranks), 3) if first_ranks else None,
        candidates_to_target_hits_mean=round(mean_goal_rand, 3) if mean_goal_rand is not None else None,
        target_hits_goal=target_hits_goal,
        estimated_review_minutes_to_goal=(
            round(mean_goal_rand * review_minutes_per_candidate, 2)
            if mean_goal_rand is not None
            else None
        ),
        ranking_runtime_ms=round(rand_ms, 3),
        feature_acquisition_http_requests=0,
        top5_paths=rand_runs[0]["top_paths"] if rand_runs else [],
    )

    # 2) 기존 규칙 (ExplorationEngine.contextual_prior + depth + URL 사전순)
    t_leg = time.perf_counter()
    legacy_ordered = sorted(
        pool,
        key=lambda it: (-ExplorationEngine.contextual_prior(it.fact.url), it.depth, it.fact.url),
    )
    leg_ms = (time.perf_counter() - t_leg) * 1000.0
    leg_res = _score_ordering(legacy_ordered)
    strategies["legacy_rule"] = StrategyMetrics(
        strategy_name="legacy_rule",
        top_k=k,
        seeds_evaluated=1,
        top5_hits_mean=float(leg_res["hits"]),
        precision_at_5_mean=round(leg_res["precision"], 3),
        unique_groups_at_5_mean=float(leg_res["unique_groups"]),
        top5_benign_or_noise_mean=float(leg_res["benign_or_noise"]),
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

    # 3-A) 새 방식 (수집기 관측만 사용 — 추가 HTTP 0회, 다중 역할 피처는 의도적으로 결측 처리)
    scorer = EvidenceTriageScorer()
    t_col = time.perf_counter()
    collector_only_inputs: list[tuple[ObservedFact, CommonObservationFeatures, ExpectedPolicy]] = []
    item_by_fact_id = {it.fact.fact_id: it for it in pool}
    for it in pool:
        stripped_fact = it.fact.model_copy(
            update={
                "anon_status": None,
                "auth_status": None,
                "role_b_status": None,
                "anon_matches_auth_body": None,
                "user_a_matches_user_b_body": None,
                "feature_acquisition_http_requests": 0,
            }
        )
        feat = extract_common_features_from_observed_fact(stripped_fact)
        collector_only_inputs.append((stripped_fact, feat, it.expected_policy))
    col_recs_all = scorer.rank_candidates(collector_only_inputs, top_k=len(pool))
    col_ms = (time.perf_counter() - t_col) * 1000.0
    col_ordered = [item_by_fact_id[r.fact_id] for r in col_recs_all]
    col_res = _score_ordering(col_ordered)
    strategies["evidence_triage_collector_only"] = StrategyMetrics(
        strategy_name="evidence_triage_collector_only",
        top_k=k,
        seeds_evaluated=1,
        top5_hits_mean=float(col_res["hits"]),
        precision_at_5_mean=round(col_res["precision"], 3),
        unique_groups_at_5_mean=float(col_res["unique_groups"]),
        top5_benign_or_noise_mean=float(col_res["benign_or_noise"]),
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

    # 3-B) 새 방식 (수집기 관측 + 제한 예산 다중 역할 차분 피처 포함)
    t_new = time.perf_counter()
    full_inputs: list[tuple[ObservedFact, CommonObservationFeatures, ExpectedPolicy]] = []
    for it in pool:
        feat = extract_common_features_from_observed_fact(it.fact)
        full_inputs.append((it.fact, feat, it.expected_policy))
    full_recs_all = scorer.rank_candidates(full_inputs, top_k=len(pool))
    new_ms = (time.perf_counter() - t_new) * 1000.0
    new_ordered = [item_by_fact_id[r.fact_id] for r in full_recs_all]
    new_res = _score_ordering(new_ordered)
    strategies["evidence_triage_with_roles"] = StrategyMetrics(
        strategy_name="evidence_triage_with_roles",
        top_k=k,
        seeds_evaluated=1,
        top5_hits_mean=float(new_res["hits"]),
        precision_at_5_mean=round(new_res["precision"], 3),
        unique_groups_at_5_mean=float(new_res["unique_groups"]),
        top5_benign_or_noise_mean=float(new_res["benign_or_noise"]),
        top5_malformed_mean=float(new_res["malformed"]),
        rank_of_first_hit_mean=float(new_res["first_hit_rank"]) if new_res["first_hit_rank"] else None,
        candidates_to_target_hits_mean=float(new_res["cands_to_goal"]) if new_res["cands_to_goal"] else None,
        target_hits_goal=target_hits_goal,
        estimated_review_minutes_to_goal=(
            round(new_res["cands_to_goal"] * review_minutes_per_candidate, 2)
            if new_res["cands_to_goal"] is not None
            else None
        ),
        ranking_runtime_ms=round(new_ms, 3),
        feature_acquisition_http_requests=feature_acquisition_http_requests,
        top5_paths=new_res["top_paths"],
    )

    return AppTriageBenchmarkResult(
        app_name=app_name,
        base_url=base_url,
        crawl_budget=crawl_budget,
        feature_http_budget=feature_http_budget,
        collection_http_requests=collection_http_requests,
        feature_acquisition_http_requests=feature_acquisition_http_requests,
        collection_runtime_seconds=round(collection_runtime_seconds, 2),
        total_collected_candidates=len(pool),
        meaningful_targets_in_pool=meaningful_in_pool,
        unique_groups_in_pool=len(pool_groups),
        malformed_noise_in_pool=malformed_cnt,
        reference_catalog_size=len(reference_targets),
        missed_by_collector=missed,
        strategies=strategies,
        evidence_triage_top5=full_recs_all[:5],
        collector_only_top5=col_recs_all[:5],
    )


def render_dual_app_triage_report(
    results: list[AppTriageBenchmarkResult],
    output_dir: str | Path = "reports",
) -> tuple[Path, Path]:
    """Juice Shop + DVWA 고정 후보 목록 상위 5개 선별 비교 보고서 생성."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "triage_top5_benchmark_report.md"
    json_path = out / "triage_top5_benchmark.json"

    json_path.write_text(
        json.dumps([r.model_dump(mode="json") for r in results], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    lines: list[str] = [
        "# VSAI 상위 5개 검토 대상 선별 비교 보고서 (OWASP Juice Shop · DVWA)",
        "",
        f"- **생성 시각 (UTC):** {datetime.now(timezone.utc).isoformat()}",
        "- **실험 원칙:** 기존 웹 수집기가 동일 예산으로 확보한 **고정 후보 목록**에서, 기대 정책(`UNKNOWN`)과 독립 평가 기준을 분리한 상태로 **무작위(20시드) · 기존 규칙 · 새 방식(수집기 관측 단독 / +다중 역할 차분)**을 공정 비교했습니다.",
        "- **검토 시간 환산 기준:** 모든 전략에 **동일 단가(후보당 3.0분 가정)**를 적용해, 단가 조작 없이 순수하게 '순서 개선으로 줄어든 불필요 후보 검토 수'만 시간으로 환산했습니다.",
        "",
    ]

    for r in results:
        lines.extend(
            [
                f"---",
                "",
                f"## {r.app_name} (`{r.base_url}`)",
                "",
                f"- **수집 예산 / 실제 HTTP:** 기본 수집 `{r.collection_http_requests}회` (예산 `{r.crawl_budget}`, 경과 `{r.collection_runtime_seconds}초`) | 다중 역할 피처 확보 추가 HTTP `{r.feature_acquisition_http_requests}회` (예산 `{r.feature_http_budget}`)",
                f"- **고정 후보 목록 크기:** `{r.total_collected_candidates}건` (이 중 독립 기준 유효 검토 대상 `{r.meaningful_targets_in_pool}건` / 고유 원인 그룹 `{r.unique_groups_in_pool}종` / URL 구문 잡음 `{r.malformed_noise_in_pool}건`)",
                f"- **자동 수집기 미탐(후보 자체 누락):** 기준 카탈로그 `{r.reference_catalog_size}건` 중 **`{len(r.missed_by_collector)}건` 미수집** (아래 별도 표 참조)",
                "",
                "### 1) 전략별 상위 5개 품질 · 검토 효율 비교 (동일 후보 목록)",
                "",
                "| 전략 | Top-5 적중 / 5 (`P@5`) | Top-5 고유 그룹 | Top-5 잡음(구문오류) | 첫 유효 대상 순위 | 유효 목표 도달 후보 수 | 추정 검토 시간(3분/건) | 랭킹 시간(ms) | 추가 피처 HTTP |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for key in (
            "random",
            "legacy_rule",
            "evidence_triage_collector_only",
            "evidence_triage_with_roles",
        ):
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
            min_str = f"{s.estimated_review_minutes_to_goal:.1f}분" if s.estimated_review_minutes_to_goal is not None else "-"
            lines.append(
                f"| `{key}` | {hit_str} | `{s.unique_groups_at_5_mean:.2f}` "
                f"| `{s.top5_benign_or_noise_mean:.2f}` (`{s.top5_malformed_mean:.2f}`) "
                f"| {first_str} | {goal_str} | {min_str} | `{s.ranking_runtime_ms:.2f}` | `{s.feature_acquisition_http_requests}` |"
            )

        lines.extend(
            [
                "",
                "### 2) 새 방식(`evidence_triage_with_roles`) 상위 5개 추천 상세 (모두 기대 정책 `UNKNOWN` 상태)",
                "",
                "| 순위 | 경로 | 점수 (등급) | 관측 근거 | 정상 설명 | 추가 확인 사항 | 결측 안내 |",
                "| :---: | :--- | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for rec in r.evidence_triage_top5:
            lines.append(
                f"| {rec.rank} | `{rec.path}` | `{rec.triage_score}` (`{rec.priority_tier}`) "
                f"| {'; '.join(rec.observed_evidence_reasons[:2])} "
                f"| {rec.benign_explanation} "
                f"| {' / '.join(rec.verification_checklist[:2])} "
                f"| {'; '.join(rec.missing_context_notes[:2])} |"
            )

        lines.extend(
            [
                "",
                f"### 3) 자동 수집기가 후보 자체를 놓친 기준 대상 (`{len(r.missed_by_collector)}/{r.reference_catalog_size}건`)",
                "",
                "| 미수집 경로 | 분류 | 원인 그룹 | 미수집 사유 |",
                "| :--- | :---: | :---: | :--- |",
            ]
        )
        if not r.missed_by_collector:
            lines.append("| (없음) | - | - | 모든 기준 대상이 후보 목록에 포함됨 |")
        else:
            for m in r.missed_by_collector:
                lines.append(
                    f"| `{m.path}` | `{m.review_category}` | `{m.root_cause_group}` | {m.miss_reason} |"
                )
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


async def run_dual_app_live_benchmark(
    crawl_budget: int = 25,
    feature_http_budget: int = 15,
    output_dir: str | Path = "reports",
) -> list[AppTriageBenchmarkResult]:
    """로컬 OWASP Juice Shop(127.0.0.1:3000) + DVWA(127.0.0.1:8081) 실측 벤치마크 실행."""
    results: list[AppTriageBenchmarkResult] = []

    # 1. OWASP Juice Shop (SPA — Playwright + HTTP)
    js_pool, js_unvisited, js_col_http, js_feat_http, js_sec = await collect_fixed_candidate_pool(
        app_name="OWASP Juice Shop",
        base_url="http://127.0.0.1:3000",
        crawl_budget=crawl_budget,
        feature_http_budget=feature_http_budget,
        roles_path="roles.json",
        use_browser=True,
        db_path="logs/triage_bench_juice.db",
        audit_log_path="logs/triage_bench_juice_audit.jsonl",
    )
    results.append(
        evaluate_fixed_pool_strategies(
            app_name="OWASP Juice Shop",
            base_url="http://127.0.0.1:3000",
            pool=js_pool,
            queued_unvisited=js_unvisited,
            reference_targets=JUICE_SHOP_REFERENCE_TARGETS,
            crawl_budget=crawl_budget,
            feature_http_budget=feature_http_budget,
            collection_http_requests=js_col_http,
            feature_acquisition_http_requests=js_feat_http,
            collection_runtime_seconds=js_sec,
        )
    )

    # 2. DVWA (SSR — HTTP)
    dv_pool, dv_unvisited, dv_col_http, dv_feat_http, dv_sec = await collect_fixed_candidate_pool(
        app_name="DVWA",
        base_url="http://127.0.0.1:8081",
        crawl_budget=crawl_budget,
        feature_http_budget=feature_http_budget,
        roles_path="roles_dvwa.json",
        use_browser=False,
        db_path="logs/triage_bench_dvwa.db",
        audit_log_path="logs/triage_bench_dvwa_audit.jsonl",
    )
    results.append(
        evaluate_fixed_pool_strategies(
            app_name="DVWA",
            base_url="http://127.0.0.1:8081",
            pool=dv_pool,
            queued_unvisited=dv_unvisited,
            reference_targets=DVWA_REFERENCE_TARGETS,
            crawl_budget=crawl_budget,
            feature_http_budget=feature_http_budget,
            collection_http_requests=dv_col_http,
            feature_acquisition_http_requests=dv_feat_http,
            collection_runtime_seconds=dv_sec,
        )
    )

    render_dual_app_triage_report(results, output_dir=output_dir)
    return results


def main() -> None:
    results = asyncio.run(run_dual_app_live_benchmark())
    for r in results:
        print(f"\n=== {r.app_name} ({r.base_url}) ===")
        print(
            f"pool={r.total_collected_candidates}, targets_in_pool={r.meaningful_targets_in_pool}, "
            f"missed_by_collector={len(r.missed_by_collector)}/{r.reference_catalog_size}, "
            f"col_http={r.collection_http_requests}, feat_http={r.feature_acquisition_http_requests}"
        )
        for name, s in r.strategies.items():
            print(
                f"  {name:32s} P@5={s.precision_at_5_mean:.2f} hits={s.top5_hits_mean:.2f} "
                f"1st={s.rank_of_first_hit_mean} to_{s.target_hits_goal}={s.candidates_to_target_hits_mean} "
                f"est_min={s.estimated_review_minutes_to_goal} extra_http={s.feature_acquisition_http_requests}"
            )


if __name__ == "__main__":
    main()

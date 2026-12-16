from __future__ import annotations

import asyncio
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urljoin, urlparse

from pydantic import BaseModel, Field

from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.purple_team import RoEManifest
from vsai.acip.schemas import ExecutionMode
from vsai.configs.settings import ScopeConfig
from vsai.core.explorer import ExplorationEngine
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import PageSnapshot, WebIngestor
from vsai.core.session import SessionManager
from vsai.research.crapi_eval import CRAPI_EVALUATOR_NORMAL_FEATURES, NormalUsageFeature
from vsai.research.triage_benchmark import normalize_eval_path
from vsai.research.triage_schemas import HttpCostBreakdown


AuthConditionId = Literal[
    "A_unauthenticated_browser",
    "B_legacy_header_cookie",
    "C_normal_login_browser_session",
]


class ObservedXhrEvent(BaseModel):
    """브라우저에서 실제 발생한 동일 출처 XHR/Fetch 관측 기록 (토큰·쿠키·민감 본문 미저장)."""

    phase: Literal["login_supplement", "crawler"]
    method: str
    path: str
    status_code: int | None = None
    content_type: str | None = None
    response_bytes: int | None = None
    matched_evaluator_feature: str | None = None


class BrowserScreenObservation(BaseModel):
    """브라우저 도달 화면의 비민감 관측 정보."""

    phase: Literal["login_supplement", "crawler"]
    requested_url: str
    final_url: str
    final_path: str
    title: str
    has_password_input: bool
    non_sensitive_ui_markers: list[str] = Field(default_factory=list)
    localstorage_key_names: list[str] = Field(default_factory=list)
    cookie_names: list[str] = Field(default_factory=list)


class LoginSupplementCost(BaseModel):
    """조건 C의 정상 로그인 보완 단계에서만 발생한 별도 비용."""

    performed: bool = False
    login_success_observed: bool = False
    login_browser_navigations: int = 0
    login_form_submissions: int = 0
    login_observed_xhr_fetch: int = 0
    login_elapsed_seconds: float = 0.0
    non_sensitive_auth_basis: list[str] = Field(default_factory=list)
    browser_subresource_http_note: str = (
        "미계측(Playwright Chromium 로그인 화면의 CSS/JS/이미지/폰트 하위 요청은 미포함)"
    )


class FourStageFeatureOutcome(BaseModel):
    """평가자 기준 목록(9건) 개별 기능의 4단계 성공 기준 분리 기록."""

    path: str
    feature_name: str
    path_string_discovered: bool = False
    discovery_sources: list[str] = Field(default_factory=list)
    server_response_received: bool = False
    server_response_label: str = "미수신"
    browser_screen_observed: bool = False
    browser_screen_label: str = "미관측"
    business_request_and_expected_response: bool = False
    business_response_label: str = "미확인"


class ConditionRunReport(BaseModel):
    """단일 조건(A/B/C) 실행 결과 (토큰·쿠키 값 일절 미포함)."""

    condition_id: AuthConditionId
    condition_label: str
    start_url: str
    crawl_budget: int
    login_supplement: LoginSupplementCost
    crawler_http_costs: HttpCostBreakdown
    crawler_elapsed_seconds: float
    reached_screens: list[BrowserScreenObservation] = Field(default_factory=list)
    non_sensitive_auth_evidence: dict[str, Any] = Field(default_factory=dict)
    same_origin_xhr_events: list[ObservedXhrEvent] = Field(default_factory=list)
    discovered_path_strings_count: int = 0
    crawler_visited_paths: list[str] = Field(default_factory=list)
    queued_unvisited_paths: list[str] = Field(default_factory=list)
    evaluator_9_outcomes: list[FourStageFeatureOutcome] = Field(default_factory=list)
    evaluator_9_stage_counts: dict[str, int] = Field(default_factory=dict)
    causal_note: str = ""


_NON_SENSITIVE_UI_KEYWORDS = (
    "dashboard",
    "logout",
    "sign out",
    "vehicles",
    "community",
    "shop",
    "orders",
    "mechanic",
    "profile",
    "welcome",
    "login",
    "sign in",
    "sign up",
)


def classify_server_response_label(
    path: str,
    method: str,
    status_code: int | None,
    is_soft_404: bool = False,
) -> str:
    """요구사항 3: 405·SPA 404 등 직접 관측 사실만 보수적으로 표기 (타 메서드·화면 동작 추정 금지)."""
    if status_code is None:
        return "미수신"
    m = method.upper()
    norm_p = normalize_eval_path(path)
    if m == "GET" and status_code == 405:
        return "해당 메서드로 확인 불가 (GET 405)"
    if m == "GET" and status_code == 404 and norm_p in ("/login", "/signup"):
        return "직접 GET 결과 (HTTP 404)"
    suffix = " (Soft 404)" if is_soft_404 else ""
    return f"{m} {status_code}{suffix}"


def _match_evaluator_feature(path: str) -> NormalUsageFeature | None:
    norm = normalize_eval_path(path)
    for nf in CRAPI_EVALUATOR_NORMAL_FEATURES:
        if normalize_eval_path(nf.path) == norm:
            return nf
    return None


def _inspect_docker_digests(container_names: tuple[str, ...]) -> dict[str, dict[str, str]]:
    """현재 기동 중인 Docker 컨테이너의 이미지 태그와 실제 SHA-256 digest를 분리 조회."""
    out: dict[str, dict[str, str]] = {}
    for cname in container_names:
        try:
            proc = subprocess.run(
                ["docker", "inspect", "--format", "{{.Config.Image}}|{{.Image}}", cname],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and "|" in proc.stdout:
                img_tag, img_digest = proc.stdout.strip().split("|", 1)
                out[cname] = {
                    "image_tag": img_tag.strip(),
                    "image_digest_sha256": img_digest.strip(),
                }
        except Exception:
            continue
    return out


async def _capture_screen_observation(
    page: Any,
    phase: Literal["login_supplement", "crawler"],
    requested_url: str,
    context: Any,
) -> BrowserScreenObservation:
    """Playwright 페이지에서 민감값(토큰·쿠키값) 없이 비민감 로그인·화면 근거만 수집."""
    final_url = page.url
    parsed = urlparse(final_url)
    final_path = f"{parsed.path or '/'}{'#' + parsed.fragment if parsed.fragment.startswith('/') else ''}"
    title = ""
    try:
        title = (await page.title()) or ""
    except Exception:
        title = ""

    dom_info = await page.evaluate(
        """(keywords) => {
            const hasPw = document.querySelectorAll('input[type="password"]').length > 0;
            const bodyText = (document.body && document.body.innerText ? document.body.innerText : '').toLowerCase();
            const matched = keywords.filter(k => bodyText.includes(k));
            const lsKeys = [];
            try {
                for (let i = 0; i < window.localStorage.length; i++) {
                    const k = window.localStorage.key(i);
                    if (k) lsKeys.push(k);
                }
            } catch (e) {}
            return { hasPw, matched, lsKeys };
        }""",
        list(_NON_SENSITIVE_UI_KEYWORDS),
    )

    cookie_names: list[str] = []
    try:
        cookies = await context.cookies()
        cookie_names = sorted({str(c.get("name", "")) for c in cookies if c.get("name")})
    except Exception:
        cookie_names = []

    return BrowserScreenObservation(
        phase=phase,
        requested_url=requested_url,
        final_url=final_url,
        final_path=final_path,
        title=title,
        has_password_input=bool(dom_info.get("hasPw", False)),
        non_sensitive_ui_markers=sorted(set(dom_info.get("matched") or [])),
        localstorage_key_names=sorted(set(dom_info.get("lsKeys") or [])),
        cookie_names=cookie_names,
    )


async def _extract_page_links_and_snapshot(
    ingestor: WebIngestor,
    page: Any,
    status_code: int,
    response_headers: dict[str, str],
    base_url: str,
    observed_xhr_urls: set[str],
) -> PageSnapshot:
    """기존 WebIngestor.fetch_with_browser와 동일한 방식으로 SPA 링크·JS 라우트·PageSnapshot 추출."""
    parsed_base = urlparse(base_url)
    final_url = page.url
    captured_urls: set[str] = set(observed_xhr_urls)

    spa_routes = await page.evaluate(
        """() => {
            const out = [];
            document.querySelectorAll('[routerlink], [ng-reflect-router-link], [to], [data-href], a[href]').forEach(el => {
                const v = el.getAttribute('routerlink')
                    || el.getAttribute('ng-reflect-router-link')
                    || el.getAttribute('to')
                    || el.getAttribute('data-href')
                    || el.getAttribute('href');
                if (v && !v.startsWith('javascript:')) out.push(v);
            });
            return out;
        }"""
    )
    use_hash = "#/" in final_url or any(str(r).startswith("#/") for r in spa_routes)
    for route in spa_routes:
        r = str(route)
        if r.startswith("#/"):
            captured_urls.add(f"{parsed_base.scheme}://{parsed_base.netloc}/{r}")
        elif r.startswith("/"):
            if use_hash and not r.startswith(
                ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/assets/", "/static/")
            ):
                captured_urls.add(f"{parsed_base.scheme}://{parsed_base.netloc}/#/{r.lstrip('/')}")
            else:
                captured_urls.add(urljoin(final_url, r))
        elif r.startswith(("http://", "https://")):
            captured_urls.add(r)

    html = await page.content()
    ingestor.guardrail.record_audit("BROWSER_FETCH", final_url, status_code=status_code)
    snapshot = ingestor._parse_html(
        url=final_url,
        status_code=status_code,
        headers=response_headers,
        html=html,
    )
    if snapshot.scripts:
        import httpx

        use_hash = "#/" in final_url or any("#/" in u for u in captured_urls)
        async with httpx.AsyncClient(
            timeout=ingestor.guardrail.config.timeout_seconds,
            verify=ingestor.guardrail.config.verify_ssl,
            proxy=ingestor.guardrail.config.proxy_url,
            follow_redirects=False,
        ) as client:
            js_links, js_findings = await ingestor._discover_routes_from_scripts(
                client, final_url, snapshot.scripts[:5], use_hash_routing=use_hash
            )
            captured_urls.update(js_links)
            snapshot.js_findings = (snapshot.js_findings + js_findings)[:20]

    snapshot.links = sorted(set(snapshot.links) | captured_urls)[:50]
    return snapshot


async def run_single_auth_condition(
    condition_id: AuthConditionId,
    condition_label: str,
    base_url: str,
    roles_path: str | Path,
    login_email: str,
    login_password: str,
    run_dir: Path,
    crawl_budget: int = 25,
) -> ConditionRunReport:
    """동결된 step2_query_dedup 수집기를 단일 인증 조건(A/B/C)으로 실행하고 4단계 기준을 분리 집계."""
    from playwright.async_api import async_playwright

    base = base_url.rstrip("/")
    parsed_base = urlparse(base)
    base_host = (parsed_base.hostname or "").lower()
    netloc = parsed_base.netloc.lower()

    db_file = run_dir / f"{condition_id}.db"
    if db_file.exists():
        db_file.unlink()
    audit_file = run_dir / f"{condition_id}_audit.jsonl"

    policy = PolicyEngine(
        run_id=f"crapi_auth_{condition_id}",
        mode=ExecutionMode.LOCAL_LAB,
        allowed_scopes={"127.0.0.1", "localhost"},
    )
    policy.register_tool(
        ToolSpec(
            tool_id="crapi_auth_exp_collect",
            allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
            required_args=frozenset({"url"}),
        )
    )
    policy.require_allow("crapi_auth_exp_collect", args={"url": base}, scope=base_host)

    roe = RoEManifest(
        engagement_id=f"CRAPI-AUTH-EXP-{condition_id}",
        authorized_by="local_lab_owner",
        allowed_netlocs=[netloc],
        excluded_paths=["/logout", "/signout", "/reset_db"],
        max_requests=crawl_budget + 80,
    )
    guardrail = Guardrail(
        ScopeConfig(
            allowed_hosts=["127.0.0.1", "localhost"],
            rate_limit_rps=50.0,
            audit_log_path=str(audit_file),
        )
    )
    ingestor = WebIngestor(guardrail)
    session_mgr = (
        SessionManager.from_json(guardrail, roles_path)
        if Path(roles_path).exists()
        else SessionManager(guardrail)
    )
    user_a = next((r for r in session_mgr.roles if r.name == "user_a"), None)

    # 조건별 httpx 헤더/쿠키 (B와 C는 동일 user_a 헤더, A는 비인증)
    httpx_headers = user_a.headers if (condition_id in ("B_legacy_header_cookie", "C_normal_login_browser_session") and user_a) else None
    httpx_cookies = user_a.cookies if (condition_id in ("B_legacy_header_cookie", "C_normal_login_browser_session") and user_a) else None

    # 동결된 수집기 설정(step2_query_dedup) — 3조건 모두 완전 동일
    explorer = ExplorationEngine(
        allowed_hosts=["127.0.0.1", "localhost"],
        db_path=db_file,
        target_netloc=netloc,
        strategy="deterministic",
        filter_malformed_syntax=True,
        dedup_query_params=True,
        diversify_arms=False,
    )

    login_cost = LoginSupplementCost(performed=(condition_id == "C_normal_login_browser_session"))
    reached_screens: list[BrowserScreenObservation] = []
    xhr_events: list[ObservedXhrEvent] = []
    discovered_path_sources: dict[str, set[str]] = {}
    crawler_snapshots: dict[str, tuple[str, PageSnapshot, bool]] = {}

    def _record_discovered(raw_url_or_path: str, source: str) -> None:
        p = urlparse(raw_url_or_path)
        if p.netloc and p.netloc.lower() != netloc:
            return
        np = normalize_eval_path(raw_url_or_path)
        discovered_path_sources.setdefault(np, set()).add(source)

    pw = await async_playwright().start()
    browser = await pw.chromium.launch(headless=True)
    context_headers = (
        dict(user_a.headers)
        if (condition_id == "B_legacy_header_cookie" and user_a and user_a.headers)
        else {}
    )
    context = await browser.new_context(
        ignore_https_errors=True,
        extra_http_headers=context_headers,
    )
    if condition_id == "B_legacy_header_cookie" and user_a and user_a.cookies:
        await context.add_cookies(
            [{"name": k, "value": v, "url": base} for k, v in user_a.cookies.items()]
        )

    page_visits = 0
    t_crawl_start = 0.0

    try:
        # ── 조건 C 전용: 시작 URL에서 정상 로그인만 보완 (업무 경로·이동 순서 미제공) ──
        if condition_id == "C_normal_login_browser_session":
            t_login = time.perf_counter()
            login_page = await context.new_page()
            login_xhr_count = 0

            async def _on_login_response(resp: Any) -> None:
                nonlocal login_xhr_count
                req = resp.request
                if (urlparse(req.url).hostname or "").lower() != base_host:
                    return
                if req.resource_type in ("xhr", "fetch"):
                    login_xhr_count += 1
                    rp = urlparse(req.url)
                    path_str = rp.path or "/"
                    matched = _match_evaluator_feature(path_str)
                    ct = resp.headers.get("content-type")
                    clen = resp.headers.get("content-length")
                    rbytes = int(clen) if (clen and clen.isdigit()) else None
                    xhr_events.append(
                        ObservedXhrEvent(
                            phase="login_supplement",
                            method=req.method.upper(),
                            path=path_str,
                            status_code=resp.status,
                            content_type=ct,
                            response_bytes=rbytes,
                            matched_evaluator_feature=matched.feature_name if matched else None,
                        )
                    )
                    _record_discovered(req.url, "login_xhr_fetch")

            login_page.on("response", lambda r: asyncio.create_task(_on_login_response(r)))
            login_cost.login_browser_navigations += 1
            await login_page.goto(base, wait_until="domcontentloaded", timeout=15000)
            await login_page.wait_for_timeout(1200)

            # 로그인 폼 입력 및 제출 (업무 화면 이동 클릭은 일절 수행하지 않음)
            email_loc = login_page.locator('form input[type="email"], form input[id*="email" i], form input[name*="email" i], form input[placeholder*="email" i]').first
            pw_loc = login_page.locator('form input[type="password"]').first
            if await email_loc.count() > 0 and await pw_loc.count() > 0:
                await email_loc.fill(login_email)
                await pw_loc.fill(login_password)
                submit_loc = login_page.locator('form button[type="submit"], form input[type="submit"]').first
                if await submit_loc.count() > 0:
                    await submit_loc.click()
                else:
                    await pw_loc.press("Enter")
                login_cost.login_form_submissions += 1
                await login_page.wait_for_timeout(3000)

            post_login_screen = await _capture_screen_observation(
                login_page, "login_supplement", base, context
            )
            reached_screens.append(post_login_screen)
            login_cost.login_observed_xhr_fetch = login_xhr_count
            login_cost.login_elapsed_seconds = round(time.perf_counter() - t_login, 2)

            basis: list[str] = []
            if not post_login_screen.has_password_input:
                basis.append("로그인 제출 후 비밀번호 입력 폼 사라짐")
            if post_login_screen.final_path != "/login":
                basis.append(f"도달 경로={post_login_screen.final_path}")
            if post_login_screen.localstorage_key_names:
                basis.append(f"localStorage 키 존재({', '.join(post_login_screen.localstorage_key_names)})")
            if any(k in post_login_screen.non_sensitive_ui_markers for k in ("dashboard", "logout", "vehicles", "community", "shop")):
                basis.append(f"UI 표지({', '.join(post_login_screen.non_sensitive_ui_markers[:6])})")
            login_ok_xhr = any(
                ev.phase == "login_supplement" and "/login" in ev.path and ev.status_code == 200
                for ev in xhr_events
            )
            if login_ok_xhr:
                basis.append("로그인 XHR 응답 HTTP 200 확인")
            login_cost.login_success_observed = bool(
                (not post_login_screen.has_password_input) or login_ok_xhr
            )
            login_cost.non_sensitive_auth_basis = basis
            await login_page.close()

        # ── 동결 수집기(step2_query_dedup) 실행 시작 (3조건 모두 동일 시작 URL · 예산 · 로직) ──
        t_crawl_start = time.perf_counter()
        await ingestor.calibrate_soft_404(base)
        explorer.add_candidate(base, depth=0)

        meta_paths = await ingestor.fetch_standard_metadata(base)
        for mp in meta_paths:
            _record_discovered(mp, "standard_metadata")
            explorer.add_candidate(mp, depth=1)

        max_page_visits = max(1, crawl_budget - 4)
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
                use_pw = node.depth == 0 or "#/" in req_url
                if use_pw:
                    page = await context.new_page()
                    nav_xhr_urls: set[str] = set()
                    resp_headers: dict[str, str] = {}
                    status_code = 200

                    async def _on_crawl_response(resp: Any) -> None:
                        req = resp.request
                        if (urlparse(req.url).hostname or "").lower() != base_host:
                            return
                        if req.resource_type in ("xhr", "fetch"):
                            ingestor.http_tx_counts["browser_observed_xhr_fetch"] += 1
                            nav_xhr_urls.add(req.url)
                            rp = urlparse(req.url)
                            path_str = rp.path or "/"
                            matched = _match_evaluator_feature(path_str)
                            ct = resp.headers.get("content-type")
                            clen = resp.headers.get("content-length")
                            rbytes = int(clen) if (clen and clen.isdigit()) else None
                            xhr_events.append(
                                ObservedXhrEvent(
                                    phase="crawler",
                                    method=req.method.upper(),
                                    path=path_str,
                                    status_code=resp.status,
                                    content_type=ct,
                                    response_bytes=rbytes,
                                    matched_evaluator_feature=matched.feature_name if matched else None,
                                )
                            )
                            _record_discovered(req.url, "crawler_xhr_fetch")

                    page.on("response", lambda r: asyncio.create_task(_on_crawl_response(r)))
                    ingestor.http_tx_counts["browser_page_navigations"] += 1
                    resp = await page.goto(req_url, wait_until="domcontentloaded", timeout=15000)
                    await page.wait_for_timeout(1500)
                    if resp:
                        status_code = resp.status
                        resp_headers = await resp.all_headers()
                    scr = await _capture_screen_observation(page, "crawler", req_url, context)
                    reached_screens.append(scr)
                    _record_discovered(scr.final_url, "browser_screen")
                    snap = await _extract_page_links_and_snapshot(
                        ingestor, page, status_code, resp_headers, base, nav_xhr_urls
                    )
                    await page.close()
                else:
                    snap = await ingestor.fetch_url(
                        req_url,
                        headers=httpx_headers,
                        cookies=httpx_cookies,
                        parse_js_routes=(node.depth == 0),
                    )
                page_visits += 1
            except Exception as exc:
                explorer.record_outcome(node.url, reward=-2.0, reflection=str(exc))
                continue

            for lnk in snap.links:
                _record_discovered(lnk, "html_or_js_link")
                explorer.add_candidate(lnk, depth=node.depth + 1)

            norm_p = normalize_eval_path(node.url)
            is_s404 = ingestor.check_soft_404(snap)
            _record_discovered(req_url, "crawler_visited")
            crawler_snapshots[norm_p] = (req_url, snap, is_s404)
            explorer.record_outcome(node.url, reward=0.0, reflection=f"http_{snap.status_code}")

        queued_unvisited = sorted(
            {normalize_eval_path(n.url) for n in explorer.nodes.values() if not n.analyzed}
        )
    finally:
        await context.close()
        await browser.close()
        await pw.stop()

    crawler_elapsed = round(time.perf_counter() - t_crawl_start, 2)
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

    # ── 요구사항 3: 평가자 기준 목록 9건에 대해 4단계 성공 기준을 엄격 분리 집계 ──
    eval_outcomes: list[FourStageFeatureOutcome] = []
    crawler_xhr_by_norm: dict[str, list[ObservedXhrEvent]] = {}
    all_xhr_by_norm: dict[str, list[ObservedXhrEvent]] = {}
    for ev in xhr_events:
        np = normalize_eval_path(ev.path)
        all_xhr_by_norm.setdefault(np, []).append(ev)
        if ev.phase == "crawler":
            crawler_xhr_by_norm.setdefault(np, []).append(ev)

    crawler_screen_paths = {
        normalize_eval_path(s.final_path) for s in reached_screens if s.phase == "crawler"
    }
    crawler_screen_markers = {
        m for s in reached_screens if s.phase == "crawler" for m in s.non_sensitive_ui_markers
    }

    for nf in CRAPI_EVALUATOR_NORMAL_FEATURES:
        np = normalize_eval_path(nf.path)
        sources = sorted(discovered_path_sources.get(np, set()))
        path_discovered = len(sources) > 0

        # 서버 응답 수신 여부 (crawler 방문 또는 crawler XHR 우선, 없으면 login XHR 기록 구분)
        server_received = False
        server_label = "미수신"
        business_ok = False
        business_label = "미확인"

        if np in crawler_snapshots:
            _, snap, is_s404 = crawler_snapshots[np]
            server_received = True
            server_label = classify_server_response_label(nf.path, snap.method or "GET", snap.status_code, is_s404)
            if snap.status_code == 200 and not is_s404:
                business_ok = True
                business_label = f"크롤러 GET 200 확인 ({len(snap.text_excerpt)}자 요약)"
            else:
                business_label = f"미확인 ({server_label})"
        elif np in crawler_xhr_by_norm:
            ev = crawler_xhr_by_norm[np][0]
            server_received = ev.status_code is not None
            server_label = classify_server_response_label(nf.path, ev.method, ev.status_code, False)
            if ev.status_code == 200:
                business_ok = True
                business_label = f"크롤러 브라우저 XHR {ev.method} 200 확인 ({ev.content_type or 'unknown'})"
            else:
                business_label = f"미확인 (XHR {server_label})"
        elif np in all_xhr_by_norm:
            ev = all_xhr_by_norm[np][0]
            server_received = ev.status_code is not None
            server_label = f"로그인 단계 XHR {classify_server_response_label(nf.path, ev.method, ev.status_code, False)}"
            if ev.status_code == 200:
                business_label = "로그인 단계 XHR 200 관측 (크롤러 구간 미재관측)"
            else:
                business_label = f"미확인 ({server_label})"

        # 브라우저에서 업무 화면 관측 여부
        screen_obs = False
        screen_label = "미관측"
        if np in crawler_screen_paths:
            screen_obs = True
            screen_label = f"브라우저 화면 도달 ({np})"
        elif np == "/identity/api/v2/user/dashboard" and (
            "/dashboard" in crawler_screen_paths or "dashboard" in crawler_screen_markers
        ):
            screen_obs = True
            screen_label = "브라우저 대시보드 화면 관측 (/dashboard)"
        elif np == "/identity/api/v2/vehicle/vehicles" and (
            "/dashboard" in crawler_screen_paths and "vehicles" in crawler_screen_markers
        ):
            screen_obs = True
            screen_label = "대시보드 내 차량 영역 UI 관측"
        elif np == "/login" and any(s.phase == "crawler" and s.has_password_input for s in reached_screens):
            screen_obs = True
            screen_label = "브라우저 로그인 폼 화면 관측"

        eval_outcomes.append(
            FourStageFeatureOutcome(
                path=nf.path,
                feature_name=nf.feature_name,
                path_string_discovered=path_discovered,
                discovery_sources=sources,
                server_response_received=server_received,
                server_response_label=server_label,
                browser_screen_observed=screen_obs,
                browser_screen_label=screen_label,
                business_request_and_expected_response=business_ok,
                business_response_label=business_label,
            )
        )

    stage_counts = {
        "path_string_discovered": sum(1 for o in eval_outcomes if o.path_string_discovered),
        "server_response_received": sum(1 for o in eval_outcomes if o.server_response_received),
        "browser_screen_observed": sum(1 for o in eval_outcomes if o.browser_screen_observed),
        "business_request_and_expected_response": sum(
            1 for o in eval_outcomes if o.business_request_and_expected_response
        ),
        "evaluator_reference_total": len(eval_outcomes),
    }

    # 비민감 인증 상태 종합 요약 (토큰·쿠키 값 제외)
    crawl_screens = [s for s in reached_screens if s.phase == "crawler"]
    landing = crawl_screens[0] if crawl_screens else None
    auth_evidence = {
        "landing_final_path": landing.final_path if landing else None,
        "landing_title": landing.title if landing else None,
        "landing_has_password_input": landing.has_password_input if landing else None,
        "landing_ui_markers": landing.non_sensitive_ui_markers if landing else [],
        "landing_localstorage_key_names": landing.localstorage_key_names if landing else [],
        "landing_cookie_names": landing.cookie_names if landing else [],
        "crawler_xhr_200_count": sum(
            1 for ev in xhr_events if ev.phase == "crawler" and ev.status_code == 200
        ),
        "crawler_xhr_401_403_count": sum(
            1 for ev in xhr_events if ev.phase == "crawler" and ev.status_code in (401, 403)
        ),
    }

    if condition_id == "C_normal_login_browser_session":
        if stage_counts["business_request_and_expected_response"] > 0:
            causal_note = (
                "정상 로그인 세션 제공 효과로 크롤러 구간 자동 업무 관측이 증가했습니다. "
                "다만 이 실험만으로는 특정 localStorage 키 하나가 유일한 원인이었다고 단정할 수 없습니다."
            )
        else:
            causal_note = (
                "정상 로그인 세션 제공 후에도 크롤러 구간 자동 업무 관측이 0건입니다. "
                "화면 이동(History API 클릭), 사용자 상호작용, 관측 구간 중 어느 단계가 미확인인지 추가 확인이 필요합니다."
            )
    else:
        causal_note = f"{condition_label} 대조군 실행 완료."

    return ConditionRunReport(
        condition_id=condition_id,
        condition_label=condition_label,
        start_url=base,
        crawl_budget=crawl_budget,
        login_supplement=login_cost,
        crawler_http_costs=costs,
        crawler_elapsed_seconds=crawler_elapsed,
        reached_screens=reached_screens,
        non_sensitive_auth_evidence=auth_evidence,
        same_origin_xhr_events=xhr_events,
        discovered_path_strings_count=len(discovered_path_sources),
        crawler_visited_paths=sorted(crawler_snapshots.keys()),
        queued_unvisited_paths=queued_unvisited,
        evaluator_9_outcomes=eval_outcomes,
        evaluator_9_stage_counts=stage_counts,
        causal_note=causal_note,
    )


async def run_crapi_auth_cause_experiment(
    run_id: str = "crapi_auth_cause_exp_01",
    base_url: str = "http://127.0.0.1:8888",
    roles_path: str | Path = "roles_crapi.json",
    login_email: str = "syn_crapi_a@example.com",
    login_password: str = "SynPass!A123",
    crawl_budget: int = 25,
) -> dict[str, Any]:
    """crAPI 자동 0/9 원인 검증을 별도 run_id 디렉터리에서 3조건(A/B/C) 순차 실행."""
    run_dir = Path("reports") / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    # 1) 실제 Docker 이미지 태그 vs digest 분리 기록 (Run 1 사후 확인값 구분)
    digests = _inspect_docker_digests(
        ("relaxed_banach", "vsai-dvwa", "crapi-web", "crapi-identity", "crapi-workshop", "crapi-community")
    )
    manifest = {
        "run_id": run_id,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "purpose": "crAPI 첫 평가 보존 + 인증된 브라우저 관측 실패(0/9) 원인 단일 변수 검증(A/B/C)",
        "preserved_run1_artifacts_untouched": [
            "reports/crapi_eval_manifest.json",
            "reports/crapi_zero_shot_eval.json",
            "reports/crapi_zero_shot_eval_report.md",
            "reports/crapi_blind_review.json",
            "reports/crapi_blind_review_stage1.md",
            "reports/crapi_blind_review_stage2.md",
            "reports/crapi_blind_review_key.json",
        ],
        "run1_manifest_digest_note": (
            "첫 crAPI 실행 매니페스트(reports/crapi_eval_manifest.json)에는 실행 당시 'crapi/crapi-*:latest' 태그 문자열만 기록되었으며, "
            "아래 image_digest_sha256은 동일 기동 컨테이너에서 사후 확인한 값(사후 확인값)이자 본 후속 실험의 실행 시점 확인값입니다."
        ),
        "app_versions_tag_vs_digest": {
            cname: {
                **info,
                "run1_verification_timing": "사후 확인값 (첫 실행 매니페스트 미수정)",
                "followup_run_verification_timing": "실행 시점 확인값",
            }
            for cname, info in digests.items()
        },
        "frozen_collector_config": {
            "version": "step2_query_dedup",
            "strategy": "deterministic",
            "filter_malformed_syntax": True,
            "dedup_query_params": True,
            "diversify_arms": False,
            "crawl_budget": crawl_budget,
            "use_browser": True,
        },
        "unchanged_scope_guards": {
            "rl_or_ppo_added": False,
            "triage_weights_changed": False,
            "arm_diversity_changed": False,
            "first_blind_pack_modified": False,
        },
        "conditions_compared": [
            "A_unauthenticated_browser",
            "B_legacy_header_cookie",
            "C_normal_login_browser_session",
        ],
        "evaluator_reference_list_note": "비교 목록 9건은 평가자 기준 목록이며 crAPI 앱 전체 기능 수가 아닙니다.",
    }
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    conditions: list[tuple[AuthConditionId, str]] = [
        ("A_unauthenticated_browser", "A. 비인증 브라우저"),
        ("B_legacy_header_cookie", "B. 기존 헤더·쿠키 전달 방식"),
        ("C_normal_login_browser_session", "C. 정상 로그인한 브라우저 세션"),
    ]

    reports: list[ConditionRunReport] = []
    for cid, clabel in conditions:
        rep = await run_single_auth_condition(
            condition_id=cid,
            condition_label=clabel,
            base_url=base_url,
            roles_path=roles_path,
            login_email=login_email,
            login_password=login_password,
            run_dir=run_dir,
            crawl_budget=crawl_budget,
        )
        reports.append(rep)

    payload = {
        "run_id": run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "manifest_path": str(manifest_path),
        "conditions": [r.model_dump(mode="json") for r in reports],
    }
    json_path = run_dir / "auth_condition_ab_result.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # Markdown 보고서 생성
    lines = [
        f"# OWASP crAPI 인증 브라우저 관측 원인 검증 보고서 (`{run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']}",
        f"- **별도 출력 경로:** `{run_dir}` *(첫 평가 매니페스트·결과·블라인드 팩은 미수정 보존)*",
        "- **고정 조건:** 동일 로컬 crAPI(`http://127.0.0.1:8888`), 동일 역할(`user_a`), 동일 수집 설정(`step2_query_dedup`, `crawl_budget=25`, RL·트리아지·경로다양성 미변경).",
        "- **비교 목록 주의:** 평가자 기준 목록 **9건**은 비교 기준일 뿐 crAPI 앱 전체 기능 수가 아닙니다.",
        "",
        "## 1. 3조건(A · B · C) 4단계 성공 기준 비교 (평가자 기준 목록 9건)",
        "",
        "| 조건 | 1) 경로 문자열 발견 | 2) 서버 응답 수신 | 3) 브라우저 화면 관측 | 4) 실제 업무 요청·기대 응답 | 로그인 보완 비용(이동/제출/XHR) | 크롤러 페이지방문 / `httpx`송신 | 크롤러 브라우저 이동 / XHR·Fetch |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in reports:
        sc = r.evaluator_9_stage_counts
        lc = r.login_supplement
        hc = r.crawler_http_costs
        login_str = (
            f"이동 `{lc.login_browser_navigations}` / 제출 `{lc.login_form_submissions}` / XHR `{lc.login_observed_xhr_fetch}` (`{lc.login_elapsed_seconds}s`)"
            if lc.performed
            else "없음 (`0`)"
        )
        lines.append(
            f"| **{r.condition_label}** | `{sc['path_string_discovered']}/9` | `{sc['server_response_received']}/9` "
            f"| `{sc['browser_screen_observed']}/9` | **`{sc['business_request_and_expected_response']}/9`** "
            f"| {login_str} | `{hc.collection_page_visits} / {hc.httpx_collection_requests_sent}` "
            f"| `{hc.browser_page_navigations} / {hc.browser_observed_xhr_fetch}` |"
        )

    lines.extend(
        [
            "",
            "- **미계측 비용:** Playwright Chromium 내부 정적 하위 요청(CSS/JS/이미지/폰트)은 로그인 보완 단계와 크롤러 단계 모두 `미계측`입니다.",
            "",
            "## 2. 조건별 비민감 인증 근거 · 도달 화면 · 동일 출처 XHR/Fetch",
            "",
        ]
    )
    for r in reports:
        ae = r.non_sensitive_auth_evidence
        lines.append(f"### {r.condition_label}")
        lines.append(f"- **해석 메모:** {r.causal_note}")
        if r.login_supplement.performed:
            lines.append(
                f"- **로그인 보완 비민감 근거:** 성공 관측=`{r.login_supplement.login_success_observed}` | "
                + (", ".join(r.login_supplement.non_sensitive_auth_basis) or "없음")
            )
        lines.append(
            f"- **크롤러 시작 화면 비민감 근거:** 도달 경로=`{ae['landing_final_path']}`, 제목=`{ae['landing_title']}`, "
            f"비밀번호 폼 존재=`{ae['landing_has_password_input']}`, "
            f"localStorage 키 이름=`{ae['landing_localstorage_key_names']}`, 쿠키 이름=`{ae['landing_cookie_names']}` *(값 미저장)*"
        )
        lines.append(
            f"- **도달 화면 목록:** "
            + (", ".join(f"`[{s.phase}] {s.final_path}`" for s in r.reached_screens) or "없음")
        )
        crawl_xhrs = [ev for ev in r.same_origin_xhr_events if ev.phase == "crawler"]
        login_xhrs = [ev for ev in r.same_origin_xhr_events if ev.phase == "login_supplement"]
        lines.append(
            f"- **동일 출처 XHR/Fetch (크롤러 구간 `{len(crawl_xhrs)}건`, 로그인 보완 구간 `{len(login_xhrs)}건`):**"
        )
        for ev in r.same_origin_xhr_events:
            tag = f" → 업무기능: **{ev.matched_evaluator_feature}**" if ev.matched_evaluator_feature else ""
            lines.append(f"  - `[{ev.phase}] {ev.method} {ev.path}` → HTTP `{ev.status_code}`{tag}")
        if not r.same_origin_xhr_events:
            lines.append("  - (관측된 동일 출처 XHR/Fetch 없음)")
        lines.append(
            f"- **크롤러 방문 경로 (`{len(r.crawler_visited_paths)}건`):** "
            + (", ".join(f"`{p}`" for p in r.crawler_visited_paths) or "없음")
        )
        lines.append(
            f"- **큐 잔여 미방문 경로 (`{len(r.queued_unvisited_paths)}건`):** "
            + (", ".join(f"`{p}`" for p in r.queued_unvisited_paths[:10]) or "없음")
        )
        lines.append("")

    lines.extend(
        [
            "## 3. 평가자 기준 9건별 4단계 상세표 (조건 C 기준 vs 조건 B 대조)",
            "",
            "| 기준 경로 (기능) | B. 4단계(업무 요청·응답) | C. 1)경로발견 | C. 2)서버응답 | C. 3)화면관측 | C. 4)업무요청·응답 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    b_map = {o.path: o for o in reports[1].evaluator_9_outcomes}
    for o in reports[2].evaluator_9_outcomes:
        bo = b_map[o.path]
        lines.append(
            f"| `{o.path}` ({o.feature_name}) | `{bo.business_response_label}` "
            f"| `{'O' if o.path_string_discovered else 'X'}` | `{o.server_response_label}` "
            f"| `{o.browser_screen_label}` | **`{o.business_response_label}`** |"
        )

    md_path = run_dir / "auth_condition_ab_report.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    payload["report_path"] = str(md_path)
    payload["json_path"] = str(json_path)
    return payload


def main() -> None:
    res = asyncio.run(run_crapi_auth_cause_experiment())
    for c in res["conditions"]:
        sc = c["evaluator_9_stage_counts"]
        hc = c["crawler_http_costs"]
        lc = c["login_supplement"]
        print(
            f"\n[{c['condition_label']}] "
            f"1)path={sc['path_string_discovered']}/9 "
            f"2)resp={sc['server_response_received']}/9 "
            f"3)screen={sc['browser_screen_observed']}/9 "
            f"4)biz={sc['business_request_and_expected_response']}/9 | "
            f"login(nav={lc['login_browser_navigations']},sub={lc['login_form_submissions']},xhr={lc['login_observed_xhr_fetch']}) | "
            f"crawl(visits={hc['collection_page_visits']},httpx={hc['httpx_collection_requests_sent']},"
            f"pw_nav={hc['browser_page_navigations']},pw_xhr={hc['browser_observed_xhr_fetch']})"
        )
        print(f"  auth_evidence={json.dumps(c['non_sensitive_auth_evidence'], ensure_ascii=False)}")
        print(f"  visited={c['crawler_visited_paths']}")
    print(f"\nReport: {res['report_path']}")


if __name__ == "__main__":
    main()

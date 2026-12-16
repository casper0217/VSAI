from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.schemas import ExecutionMode
from vsai.configs.settings import ScopeConfig
from vsai.consulting.schemas import (
    AppCoverageSummary,
    DiscoveryOrigin,
    EngagementCharter,
    MappedFeature,
)
from vsai.core.explorer import ExplorationEngine
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import WebIngestor
from vsai.core.session import SessionManager


def _classify_feature_type(path: str, url: str) -> str:
    low = f"{path} {url}".lower()
    if any(k in low for k in ("/api/", "/rest/", "/graphql", "/v1/", "/v2/")):
        return "api"
    if any(k in low for k in ("/login", "/logout", "/auth", "/oauth", "/security", "/setup")):
        return "auth_or_control"
    if any(k in low for k in ("/ftp", "phpinfo", ".pdf", ".bak", "/upload", "/docs")):
        return "file_or_diag"
    return "screen"


async def map_app_coverage(
    charter: EngagementCharter,
    architecture_type: str,
    roles_path: str | Path | None = None,
    tester_usage_paths: list[str] | None = None,
    use_browser: bool = False,
    db_path: str | Path = "logs/consulting_coverage.db",
    audit_log_path: str | Path = "logs/consulting_coverage_audit.jsonl",
) -> AppCoverageSummary:
    """결정론적 읽기 전용 수집으로 앱의 기능 지도(자동 발견 / 테스터 보완 / 미점검)를 생성."""
    base = charter.base_url.rstrip("/")
    parsed_base = urlparse(base)
    netloc = parsed_base.netloc.lower()

    policy = PolicyEngine(
        run_id=f"coverage_{charter.engagement_id}",
        mode=ExecutionMode.LOCAL_LAB,
        allowed_scopes={"127.0.0.1", "localhost"},
    )
    policy.register_tool(
        ToolSpec(
            tool_id="consulting_coverage_crawl",
            allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
            required_args=frozenset({"url"}),
        )
    )
    policy.require_allow(
        "consulting_coverage_crawl",
        args={"url": base},
        scope=(parsed_base.hostname or "").lower(),
    )

    roe = charter.to_roe_manifest()
    guardrail = Guardrail(
        ScopeConfig(
            allowed_hosts=["127.0.0.1", "localhost"],
            rate_limit_rps=25.0,
            audit_log_path=str(audit_log_path),
        )
    )
    ingestor = WebIngestor(guardrail)
    session_mgr = (
        SessionManager.from_json(guardrail, roles_path)
        if roles_path and Path(roles_path).exists()
        else SessionManager(guardrail)
    )
    auth_role = next((r for r in session_mgr.roles if r.headers or r.cookies), None)
    crawl_headers = auth_role.headers if auth_role else None
    crawl_cookies = auth_role.cookies if auth_role else None
    active_role_name = auth_role.name if auth_role else "anonymous"

    explorer = ExplorationEngine(
        allowed_hosts=["127.0.0.1", "localhost"],
        db_path=db_path,
        target_netloc=netloc,
        strategy="deterministic",
    )

    features: dict[str, MappedFeature] = {}
    excluded_seen: set[str] = set()
    real_http = 0
    seen_final: set[str] = set()
    limitations: list[str] = []

    try:
        await ingestor.calibrate_soft_404(base)
        real_http += 1
        explorer.add_candidate(base, depth=0)

        meta_paths = await ingestor.fetch_standard_metadata(base)
        real_http += 3  # robots.txt, sitemap.xml, openapi/swagger probes
        for mp in meta_paths:
            explorer.add_candidate(mp, depth=1)

        budget_for_crawl = max(1, charter.request_budget - len(tester_usage_paths or []) - 4)
        for _ in range(budget_for_crawl):
            node = explorer.select_next()
            if node is None:
                break
            ok, reason = roe.check_request(node.url, request_count=real_http)
            if not ok:
                p_key = urlparse(node.url).path or "/"
                features[p_key] = MappedFeature(
                    path=p_key,
                    feature_type=_classify_feature_type(p_key, node.url),  # type: ignore[arg-type]
                    origin=DiscoveryOrigin.UNINSPECTED,
                    uninspected_reason=f"RoE 차단: {reason}",
                )
                explorer.record_outcome(node.url, reward=-1.0, reflection=reason)
                continue

            try:
                use_pw = use_browser and (node.depth == 0 or "#/" in node.url)
                snap = (
                    await ingestor.fetch_with_browser(
                        node.url, headers=crawl_headers, cookies=crawl_cookies
                    )
                    if use_pw
                    else await ingestor.fetch_url(
                        node.url, headers=crawl_headers, cookies=crawl_cookies
                    )
                )
                real_http += 1
            except Exception as exc:
                p_key = urlparse(node.url).path or "/"
                features[p_key] = MappedFeature(
                    path=p_key,
                    feature_type=_classify_feature_type(p_key, node.url),  # type: ignore[arg-type]
                    origin=DiscoveryOrigin.UNINSPECTED,
                    uninspected_reason=f"수집 오류({type(exc).__name__})",
                )
                explorer.record_outcome(node.url, reward=-2.0, reflection=str(exc))
                continue

            # 발견된 링크 중 RoE 제외 경로(/logout 등)는 '미점검'으로 투명하게 기록
            for lnk in snap.links:
                lp = urlparse(lnk)
                if lp.netloc.lower() == netloc and explorer.is_destructive_url(lnk):
                    ex_path = lp.path or "/"
                    if ex_path not in excluded_seen:
                        excluded_seen.add(ex_path)
                        features[ex_path] = MappedFeature(
                            path=ex_path,
                            feature_type="auth_or_control",
                            origin=DiscoveryOrigin.UNINSPECTED,
                            uninspected_reason="RoE 제외 경로 (세션 파괴/상태 변경 방지)",
                        )
                else:
                    explorer.add_candidate(lnk, depth=node.depth + 1)

            norm_final = explorer.normalize_url(snap.url)
            p_req = urlparse(node.url)
            display_path = f"{p_req.path or '/'}{'#' + p_req.fragment if p_req.fragment.startswith('/') else ''}"

            if ingestor.check_soft_404(snap):
                features[display_path] = MappedFeature(
                    path=display_path,
                    feature_type=_classify_feature_type(display_path, snap.url),  # type: ignore[arg-type]
                    origin=DiscoveryOrigin.UNINSPECTED,
                    http_status=snap.status_code,
                    uninspected_reason="Soft 404 / SPA 폴백 응답 (실제 서버 기능 미확인)",
                )
                explorer.record_outcome(node.url, reward=-1.5, reflection="soft_404")
                continue

            if snap.status_code in (401, 403) or (
                norm_final in seen_final and "/login" in norm_final.lower()
            ):
                features[display_path] = MappedFeature(
                    path=display_path,
                    feature_type=_classify_feature_type(display_path, snap.url),  # type: ignore[arg-type]
                    origin=DiscoveryOrigin.UNINSPECTED,
                    roles_checked=[active_role_name],
                    http_status=snap.status_code,
                    uninspected_reason=f"접근 권한 부족 또는 로그인 리다이렉트(HTTP {snap.status_code} -> {urlparse(snap.url).path})",
                )
                explorer.record_outcome(node.url, reward=-1.0, reflection="auth_blocked")
                continue

            seen_final.add(norm_final)
            features[display_path] = MappedFeature(
                path=display_path,
                feature_type=_classify_feature_type(display_path, snap.url),  # type: ignore[arg-type]
                origin=DiscoveryOrigin.AUTO_DISCOVERED,
                roles_checked=[active_role_name],
                http_status=snap.status_code,
                forms_count=len(snap.forms),
                note=snap.title[:50] or f"HTTP {snap.status_code}",
            )
            explorer.record_outcome(node.url, reward=2.0, reflection="mapped")

        # 예산 소진으로 큐에 남은 미방문 후보도 투명하게 '미점검'으로 기록
        for unvisited in explorer.nodes.values():
            if not unvisited.analyzed:
                pu = urlparse(unvisited.url)
                upath = f"{pu.path or '/'}{'#' + pu.fragment if pu.fragment.startswith('/') else ''}"
                if upath not in features:
                    features[upath] = MappedFeature(
                        path=upath,
                        feature_type=_classify_feature_type(upath, unvisited.url),  # type: ignore[arg-type]
                        origin=DiscoveryOrigin.UNINSPECTED,
                        uninspected_reason=f"요청 예산({charter.request_budget}회) 소진으로 미방문",
                    )

        # 테스터 정상 이용 기록으로 보완한 기능은 '자동 발견'과 별도 출처로 기록·확인
        for tpath in tester_usage_paths or []:
            if tpath in features and features[tpath].origin == DiscoveryOrigin.AUTO_DISCOVERED:
                continue
            turl = f"{base}{tpath}"
            ok, reason = roe.check_request(turl, request_count=real_http)
            if not ok:
                features[tpath] = MappedFeature(
                    path=tpath,
                    feature_type=_classify_feature_type(tpath, turl),  # type: ignore[arg-type]
                    origin=DiscoveryOrigin.UNINSPECTED,
                    uninspected_reason=f"RoE 차단: {reason}",
                )
                continue
            try:
                snap = await ingestor.fetch_url(
                    turl, headers=crawl_headers, cookies=crawl_cookies, parse_js_routes=False
                )
                real_http += 1
                if snap.status_code in (401, 403) or (snap.status_code >= 500):
                    features[tpath] = MappedFeature(
                        path=tpath,
                        feature_type=_classify_feature_type(tpath, turl),  # type: ignore[arg-type]
                        origin=DiscoveryOrigin.UNINSPECTED,
                        roles_checked=[active_role_name],
                        http_status=snap.status_code,
                        uninspected_reason=f"테스터 보완 경로이나 현재 역할({active_role_name}) 접근 불가(HTTP {snap.status_code})",
                    )
                else:
                    features[tpath] = MappedFeature(
                        path=tpath,
                        feature_type=_classify_feature_type(tpath, turl),  # type: ignore[arg-type]
                        origin=DiscoveryOrigin.TESTER_SUPPLEMENTED,
                        roles_checked=[active_role_name],
                        http_status=snap.status_code,
                        forms_count=len(snap.forms),
                        note=f"테스터 정상 이용 기록으로 보완 (HTTP {snap.status_code})",
                    )
            except Exception as exc:
                features[tpath] = MappedFeature(
                    path=tpath,
                    feature_type=_classify_feature_type(tpath, turl),  # type: ignore[arg-type]
                    origin=DiscoveryOrigin.UNINSPECTED,
                    uninspected_reason=f"테스터 보완 경로 수집 실패({type(exc).__name__})",
                )
    finally:
        await ingestor.close_browser()

    feat_list = sorted(features.values(), key=lambda f: (f.origin.value, f.path))
    auto_cnt = sum(1 for f in feat_list if f.origin == DiscoveryOrigin.AUTO_DISCOVERED)
    tester_cnt = sum(1 for f in feat_list if f.origin == DiscoveryOrigin.TESTER_SUPPLEMENTED)
    uninsp_cnt = sum(1 for f in feat_list if f.origin == DiscoveryOrigin.UNINSPECTED)

    if not use_browser and "SPA" in architecture_type:
        limitations.append("브라우저 렌더링(--browser) 미사용 시 클라이언트 동적 XHR/해시 라우트 일부가 누락될 수 있음.")
    limitations.append("승인된 읽기 전용 GET 수집만 수행하므로 상태 변경(POST/PUT/DELETE) 이후에만 열리는 화면은 미점검 범위에 남음.")

    return AppCoverageSummary(
        charter=charter,
        architecture_type=architecture_type,
        crawl_mode="Playwright SPA + HTTP Deterministic" if use_browser else "HTTP Deterministic",
        real_http_requests=real_http,
        auto_discovered_count=auto_cnt,
        tester_supplemented_count=tester_cnt,
        uninspected_count=uninsp_cnt,
        features=feat_list,
        limitations=limitations,
    )


def write_coverage_report(
    summaries: list[AppCoverageSummary],
    output_path: str | Path = "reports/consulting_coverage_report.md",
) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()

    lines = [
        "# VSAI 침투테스트 · 컨설팅 블랙박스 기능 발견 커버리지 보고서",
        "",
        f"- **생성 시각 (UTC):** {now}",
        "- **목적:** 구조가 다른 승인된 로컬 웹 앱 간 블랙박스 기능 발견 성능과 미점검 범위를 대표 사례 보고서와 **별도로** 평가합니다.",
        "- **원칙:** 자동 발견, 테스터 정상 이용 보완, 접근 불가·미점검 기능을 엄격히 분리 집계합니다. (전체 정답 미보유 앱의 전체 재현율은 추정하지 않음)",
        "",
        "---",
        "",
        "## 1. 이종 앱 커버리지 비교 요약",
        "",
        "| 대상 앱 (버전) | 아키텍처 | 수집 방식 | 예산 / 실제 HTTP | 자동 발견 | 테스터 정상 이용 보완 | 접근 불가 · 미점검 | 전체 지도 항목 |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in summaries:
        tot = len(s.features)
        lines.append(
            f"| **{s.charter.target_app_name}** (`{s.charter.target_version}`) | {s.architecture_type} "
            f"| {s.crawl_mode} | `{s.charter.request_budget}` / `{s.real_http_requests}` "
            f"| **{s.auto_discovered_count}건** | `{s.tester_supplemented_count}건` | `{s.uninspected_count}건` | {tot}건 |"
        )

    for s in summaries:
        lines.extend(
            [
                "",
                "---",
                "",
                f"## 2. 대상 상세: {s.charter.target_app_name} (`{s.charter.base_url}`)",
                "",
                f"- **착수 ID:** `{s.charter.engagement_id}` | **승인 주체:** `{s.charter.authorized_by}`",
                f"- **승인 역할:** `{', '.join(s.charter.authorized_roles)}` | **테스트 계정(비식별):** `{', '.join(s.charter.test_accounts_masked)}`",
                f"- **허용 범위:** `{', '.join(s.charter.allowed_netlocs)}` | **제외 경로:** `{', '.join(s.charter.excluded_paths)}`",
                f"- **중단 조건:** {'; '.join(s.charter.stop_conditions)}",
                "",
                "| 경로 | 유형 | 출처 분류 | HTTP | 폼 수 | 비고 / 미점검 사유 |",
                "| :--- | :---: | :---: | :---: | :---: | :--- |",
            ]
        )
        for feat in s.features[:35]:
            st = str(feat.http_status) if feat.http_status is not None else "-"
            detail = feat.uninspected_reason if feat.origin == DiscoveryOrigin.UNINSPECTED else feat.note
            lines.append(
                f"| `{feat.path}` | `{feat.feature_type}` | **{feat.origin.value}** | `{st}` | {feat.forms_count} | {detail} |"
            )
        if len(s.features) > 35:
            lines.append(f"| _... 외 {len(s.features) - 35}건 생략_ | - | - | - | - | 전체 JSON 참조 |")
        lines.append("")
        lines.append("### 확인된 한계")
        for lim in s.limitations:
            lines.append(f"- {lim}")

    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def run_dual_app_coverage_live(
    output_path: str | Path = "reports/consulting_coverage_report.md",
) -> list[AppCoverageSummary]:
    """로컬 승인 앱 2종(OWASP Juice Shop SPA + DVWA SSR)에 대한 블랙박스 커버리지 비교 실행."""
    juice_charter = EngagementCharter(
        engagement_id="ENG-COV-JUICE-01",
        target_app_name="OWASP Juice Shop",
        target_version="local-docker-latest",
        base_url="http://127.0.0.1:3000",
        authorized_by="local_lab_owner",
        authorized_roles=["anonymous", "user_a"],
        allowed_netlocs=["127.0.0.1:3000"],
        test_accounts_masked=["anonymous", "syn_user_a@local"],
        request_budget=25,
    )
    dvwa_charter = EngagementCharter(
        engagement_id="ENG-COV-DVWA-01",
        target_app_name="DVWA",
        target_version="v1.10-local-docker",
        base_url="http://127.0.0.1:8081",
        authorized_by="local_lab_owner",
        authorized_roles=["anonymous", "user_a(gordonb)", "user_b(smithy)"],
        allowed_netlocs=["127.0.0.1:8081"],
        test_accounts_masked=["anonymous", "gordonb(synthetic)", "smithy(synthetic)"],
        request_budget=25,
    )

    s_juice = asyncio.run(
        map_app_coverage(
            juice_charter,
            architecture_type="Node.js / Angular SPA (JWT + REST)",
            roles_path="roles.json",
            tester_usage_paths=["/rest/admin/application-configuration", "/api/Products", "/api/Users", "/ftp"],
            use_browser=True,
            db_path="logs/cov_juice.db",
            audit_log_path="logs/cov_juice_audit.jsonl",
        )
    )
    s_dvwa = asyncio.run(
        map_app_coverage(
            dvwa_charter,
            architecture_type="Apache / PHP 전통 SSR (Cookie + HTML Form)",
            roles_path="roles_dvwa.json",
            tester_usage_paths=["/vulnerabilities/exec/", "/vulnerabilities/csrf/", "/phpinfo.php"],
            use_browser=False,
            db_path="logs/cov_dvwa.db",
            audit_log_path="logs/cov_dvwa_audit.jsonl",
        )
    )
    write_coverage_report([s_juice, s_dvwa], output_path=output_path)
    return [s_juice, s_dvwa]


def main() -> None:
    summaries = run_dual_app_coverage_live()
    for s in summaries:
        print(
            f"[COVERAGE] {s.charter.target_app_name}: auto={s.auto_discovered_count}, "
            f"tester_supp={s.tester_supplemented_count}, uninspected={s.uninspected_count}, "
            f"http={s.real_http_requests}"
        )
    print("[COVERAGE REPORT] 생성 완료: reports/consulting_coverage_report.md")


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import asyncio
import json

from urllib.parse import urlparse

from dotenv import load_dotenv

from vsai.acip.bridge import analyze_web_observation, snapshot_to_observation
from vsai.acip.evidence import EvidenceEngine
from vsai.acip.jwt_inspector import extract_jwts_from_text, inspect_jwt_token
from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.schemas import ExecutionMode, Finding
from vsai.configs.settings import VSAIConfig
from vsai.core.asm_diff import ASMDiffScanner
from vsai.core.explorer import ExplorationEngine
from vsai.core.finding_groups import finding_rows
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import PageSnapshot, WebIngestor
from vsai.core.llm_client import LLMRefusalError, OpenAIProvider, PageAnalysisResult
from vsai.core.reporter import MarkdownReporter
from vsai.core.report_references import PageReferences, Reference, ReferenceReport, page_digest, reference_block
from vsai.core.report_summary import ReportCounts, describe_result
from vsai.core.session import RoleComparisonResult, SessionManager
from vsai.core.skill_loader import SkillLoader
from vsai.core.skill_router import SkillRouter
from vsai.dashboard.results import publish_result


async def run(
    url: str | None,
    har: str | None,
    allowed_hosts: list[str] | None,
    roles_path: str | None,
    crawl_limit: int,
    analyze_top: int,
    use_browser: bool,
    skip_llm: bool,
    use_chroma: bool,
    rps: float | None = None,
) -> None:
    load_dotenv()
    config = VSAIConfig()
    if allowed_hosts:
        config.scope.allowed_hosts = allowed_hosts
    if rps is not None:
        config.scope.rate_limit_rps = rps

    guardrail = Guardrail(config.scope)
    ingestor = WebIngestor(guardrail)
    skills = SkillLoader().load_all(include_synced_kb=True)
    skill_router = SkillRouter(skills, use_chroma=use_chroma)
    session_mgr = (
        SessionManager.from_json(guardrail, roles_path)
        if roles_path
        else SessionManager(guardrail)
    )
    target_netloc = urlparse(url).netloc if url else None
    policy = PolicyEngine(
        run_id=f"lab_{target_netloc or 'har'}",
        mode=ExecutionMode.LOCAL_LAB,
        allowed_scopes=set(config.scope.allowed_hosts) | {"synthetic_offline"},
    )
    policy.register_tool(
        ToolSpec(
            tool_id="local_lab_web_scan",
            allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
            required_args=frozenset({"target"}),
        )
    )
    if url:
        policy.require_allow(
            "local_lab_web_scan",
            args={"target": url},
            scope=(urlparse(url).hostname or "").lower(),
        )

    explorer = ExplorationEngine(
        allowed_hosts=config.scope.allowed_hosts,
        target_netloc=target_netloc,
        strategy="deterministic",
    )
    evidence_engine = EvidenceEngine()
    asm_diff_scanner = ASMDiffScanner()
    reporter = MarkdownReporter()
    llm = None if skip_llm else OpenAIProvider(config.llm)

    curated_ids = [s.id for s in skills if not s.id.startswith(("mitre_cwe_", "cisa_kev_"))]
    kb_count = len(skills) - len(curated_ids)
    kb_note = f" + 공식 KB {kb_count}건(MITRE CWE/CISA KEV)" if kb_count else ""
    print(f"[VSAI] 로드된 Skill 모듈 (총 {len(skills)}개): 핵심 {len(curated_ids)}개{kb_note}")

    snapshots: list[PageSnapshot] = []
    discovery_scores: dict[str, float] = {}
    role_comparisons: list[RoleComparisonResult] = []
    acip_findings: list[Finding] = []
    analyses: list[PageAnalysisResult] = []
    seen_jwts: set[str] = set()
    page_attempts = page_failures = duplicates = comparison_failures = 0
    ai_selected = ai_failures = ai_refusals = 0

    # roles.json에 포함된 JWT 토큰 사전 비파괴 분석 (alg:none, exp 누락, 민감 클레임 점검)
    for role in session_mgr.roles:
        role_blob = json.dumps({"h": role.headers, "c": role.cookies})
        for tok in extract_jwts_from_text(role_blob):
            if tok not in seen_jwts:
                seen_jwts.add(tok)
                _, jwt_findings = inspect_jwt_token(
                    evidence_engine, tok, source_ref=f"role_session:{role.name}"
                )
                acip_findings.extend(jwt_findings)

    # ── 1단계: 고속 전수 수집 (Fast Discovery — LLM 호출 0원) ──
    if har:
        print(f"\n=== [1단계] HAR 파일 로드 (최대 {crawl_limit}건) ===")
        for snap in ingestor.load_har(har)[:crawl_limit]:
            snapshots.append(snap)
            score, _ = explorer.compute_reward(
                new_links_count=len(snap.links),
                missing_headers_count=len(snap.missing_security_headers),
                interesting_params_count=len(snap.forms),
                status_code=snap.status_code,
            )
            discovery_scores[snap.url] = score
    elif url:
        auth_role = next((r for r in session_mgr.roles if r.headers or r.cookies), None)
        crawl_headers = auth_role.headers if auth_role else None
        crawl_cookies = auth_role.cookies if auth_role else None
        if auth_role:
            print(f"[VSAI] 인증 세션('{auth_role.name}')을 적용하여 전수 수집을 시작합니다.")

        print("\n=== [1단계] 고속 전수 수집 (Fast Discovery — LLM 호출 없음) ===")
        calibrated = await ingestor.calibrate_soft_404(url)
        if calibrated:
            print("[VSAI] Soft 404 / SPA Fallback 기준 해시 측정 완료 (가짜 200 페이지 자동 필터링 활성화)")

        explorer.add_candidate(url, depth=0)
        meta_paths = await ingestor.fetch_standard_metadata(url)
        added_meta = sum(1 for p in meta_paths if explorer.add_candidate(p, depth=1))
        if added_meta:
            print(f"[VSAI] 표준 메타데이터(/robots.txt, sitemap, OpenAPI)에서 신규 경로 {added_meta}건 등록")

        seen_final_urls: set[str] = set()
        for step in range(1, crawl_limit + 1):
            node = explorer.select_next()
            if node is None:
                print("[VSAI] 더 이상 탐색할 신규 후보 URL이 없습니다.")
                break

            prio = explorer.contextual_prior(node.url)
            print(
                f"[수집 {step}/{crawl_limit}] {node.url} "
                f"(arm={node.arm}, mode=deterministic, prio={prio:+.1f}, depth={node.depth})"
            )

            page_attempts += 1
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
            except Exception as exc:
                page_failures += 1
                msg = f"수집 실패({type(exc).__name__}: {exc}) — 다음 노드로 이동"
                print(f"  └─ [경고] {msg}")
                guardrail.record_audit("FETCH_ERROR", node.url, error=str(exc))
                explorer.record_outcome(node.url, reward=-2.0, reflection=msg)
                continue

            if ingestor.check_soft_404(snap):
                msg = "Soft 404 / SPA Fallback 응답 — 분석 대상에서 제외"
                print(f"  └─ [필터] {msg}")
                explorer.record_outcome(node.url, reward=-1.5, reflection=msg)
                snapshots.append(snap)
                discovery_scores[snap.url] = -1.5
                continue

            norm_final = explorer.normalize_url(snap.url)
            if norm_final in seen_final_urls:
                duplicates += 1
                msg = f"중복 리다이렉트 목적지({snap.url}) — 중복 분석 생략"
                print(f"  └─ [중복] {msg}")
                explorer.record_outcome(node.url, reward=-1.0, reflection=msg)
                continue
            seen_final_urls.add(norm_final)

            snapshots.append(snap)
            new_links = sum(
                1 for link in snap.links if explorer.add_candidate(link, depth=node.depth + 1)
            )

            # 해시(#/) 전용 라우트는 서버에 동일 루트만 전송되므로 실제 서버/API 경로만 권한 비교 + OPTIONS 점검
            comp = None
            role_bonus = 0
            if "#/" not in snap.url:
                try:
                    comp = await session_mgr.compare_access(snap.url)
                    role_comparisons.append(comp)
                    if len(comp.results) > 1:
                        role_bonus = 1
                except Exception as exc:
                    comparison_failures += 1
                    guardrail.record_audit("ROLE_COMPARE_ERROR", snap.url, error=str(exc))

                content_type = str(snap.headers.get("content-type", "")).lower()
                if (
                    any(k in snap.url for k in ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/admin"))
                    or "application/json" in content_type
                ):
                    snap.options_audit = await ingestor.check_options_and_cors(snap.url)

            # 응답 헤더(Set-Cookie 등)에 JWT가 있으면 비파괴 분석
            for tok in extract_jwts_from_text(str(snap.headers.get("set-cookie", ""))):
                if tok not in seen_jwts:
                    seen_jwts.add(tok)
                    _, jwt_findings = inspect_jwt_token(evidence_engine, tok, source_ref=snap.url)
                    acip_findings.extend(jwt_findings)

            # ACIP v3.1 브리지: 실제 웹 스냅샷 → Observation → 객관적 Evidence/Finding 판정
            obs = snapshot_to_observation(snap, role_comparison=comp)
            _, page_findings = analyze_web_observation(evidence_engine, obs)
            acip_findings.extend(page_findings)

            reward, reflection = explorer.compute_reward(
                new_links_count=new_links,
                missing_headers_count=len(snap.missing_security_headers),
                interesting_params_count=len(snap.forms) + role_bonus,
                status_code=snap.status_code,
            )
            # 실무 우선순위 가중치: 폼 있음 / 범용 백엔드·파일·인증 API / ACIP 판정 건수 반영
            priority_bonus = (
                (2.0 if snap.forms else 0.0)
                + (
                    2.5
                    if any(
                        k in snap.url
                        for k in ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/upload", "/files", "/download", "/redirect", "/admin")
                    )
                    else 0.0
                )
                + min(len(page_findings), 3) * 1.0
            )
            total_score = round(reward + priority_bonus, 1)
            explorer.record_outcome(node.url, reward=total_score, reflection=reflection)
            discovery_scores[snap.url] = total_score
            cwe_tags = [f.cwe_id for f in page_findings]
            print(
                f"  └─ HTTP {snap.status_code} | 신규링크 {new_links}건 | "
                f"점수 {total_score:+.1f} | ACIP={cwe_tags}"
            )
        await ingestor.close_browser()
    else:
        raise ValueError("--url 또는 --har 중 하나를 지정해야 합니다.")

    # ── 2단계: 선별 LLM 심층 분석 (asyncio.gather 병렬 처리 — 속도 대폭 단축) ──
    valid_pages = [(i, s) for i, s in enumerate(snapshots, 1) if not s.is_soft_404]
    valid_pages.sort(key=lambda pair: discovery_scores.get(pair[1].url, 0.0), reverse=True)

    page_references: list[PageReferences] = []
    if skip_llm or llm is None:
        print("\n=== [2단계] --skip-llm 옵션으로 LLM 심층 분석을 생략합니다. ===")
    else:
        targets = valid_pages[:analyze_top]
        ai_selected = len(targets)
        print(
            f"\n=== [2단계] 상위 {len(targets)}개 핵심 경로 병렬 LLM 심층 분석 (시맨틱 라우터 연동) ==="
        )
        sem = asyncio.Semaphore(3)

        async def _analyze_one(page: int, snap: PageSnapshot) -> tuple[PageAnalysisResult | None, PageReferences]:
            nonlocal ai_failures, ai_refusals
            audit = None
            selected = []
            selected_refs = []
            built = False
            result = None

            def record_context(blocks: list[str]) -> None:
                nonlocal built
                if blocks != [reference_block(skill) for skill in selected]:
                    raise ValueError("Model context differs from selected references")
                built = True

            async with sem:
                try:
                    audit = skill_router.audit_for_snapshot(snap, top_k=2)
                    selected = [hit.skill for hit in audit.routed_skills]
                    selected_refs = [Reference.from_skill(s) for s in selected]
                    result = await llm.analyze_page(snap, relevant_skills=selected, on_context=record_context)
                    outcome = "result"
                except LLMRefusalError:
                    ai_refusals += 1
                    outcome = "refused"
                    guardrail.record_audit("LLM_REFUSED", snap.url)
                except Exception as exc:
                    ai_failures += 1
                    outcome = "failed"
                    guardrail.record_audit("LLM_ERROR", snap.url, error=type(exc).__name__)
            return result, PageReferences(
                page=page, page_sha256=page_digest(vars(snap)),
                candidates=audit.raw_hits_count if audit else None,
                excluded=audit.dropped_count if audit else 0,
                selected=selected_refs, request_built=built, outcome=outcome,
            )

        for res, refs in await asyncio.gather(*(_analyze_one(i, s) for i, s in targets)):
            page_references.append(refs)
            if res is not None:
                analyses.append(res)
                print(json.dumps(res.model_dump(), ensure_ascii=False, indent=2))

    asm_diff = None
    if url:
        finding_sigs = [f"{f.cwe_id}|{f.status.value}|{f.asset_id}" for f in acip_findings]
        asm_diff = asm_diff_scanner.record_and_diff(
            target_url=url,
            discovered_urls=[s.url for _, s in valid_pages],
            finding_signatures=finding_sigs,
        )
        if asm_diff["has_previous"]:
            print(
                f"\n[ASM Diff] 이전 스캔 대비 신규 경로 {len(asm_diff['new_urls'])}건 / "
                f"신규 이슈 {len(asm_diff['new_findings'])}건 / 해결됨 {len(asm_diff['resolved_findings'])}건"
            )

    # Burp 스타일 로컬 웹 대시보드 연동을 위한 구조화 스캔 JSON 아티팩트 저장
    counts = ReportCounts(
        page_attempts=None if har else page_attempts, page_failures=page_failures,
        duplicates=duplicates, comparison_failures=comparison_failures,
        limit_reached=not har and page_attempts > 0 and page_attempts == crawl_limit,
        ai_selected=ai_selected, ai_failures=ai_failures, ai_refusals=ai_refusals,
    )
    references = ReferenceReport.build(skills, page_references)
    scan_artifact = {
        "references": references.model_dump(),
        "report_counts": counts.model_dump(),
        "ai_requested": not skip_llm,
        "analysis_count": len(analyses),
        "target": url or har or "",
        "snapshots": [
            {
                "url": s.url,
                "method": s.method,
                "status_code": s.status_code,
                "title": s.title,
                "headers": s.headers,
                "missing_security_headers": s.missing_security_headers,
                "forms_count": len(s.forms),
                "score": discovery_scores.get(s.url, 0.0),
                "is_soft_404": s.is_soft_404,
            }
            for s in snapshots
        ],
        "findings": finding_rows(acip_findings, evidence_engine.evidences),
        "role_comparisons": [c.model_dump() for c in role_comparisons],
        "asm_diff": asm_diff,
    }
    report_path = reporter.generate(
        snapshots=snapshots,
        analyses=analyses,
        skills=skills,
        role_comparisons=role_comparisons,
        discovery_scores=discovery_scores,
        acip_findings=acip_findings,
        acip_evidences=evidence_engine.evidences,
        asm_diff=asm_diff,
        summary=describe_result(scan_artifact),
        references=references,
    )

    publish_result(report_path, scan_artifact, ai_requested=not skip_llm, analysis_count=len(analyses))
    print(
        f"\n[VSAI] 페이지 기록 {len(snapshots)}건 / ACIP 판정 {len(acip_findings)}건 / "
        f"심층 분석 {len(analyses)}건 완료"
    )
    print(f"[VSAI] 컨설팅 리포트 생성 완료: {report_path}")
    print(f"[VSAI] 탐색 히스토리 DB 저장: {explorer.db_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI - Vulnerability Security Assessment AI")
    parser.add_argument("--url", help="분석할 대상 URL (Allowlist 내 호스트만 허용)")
    parser.add_argument("--har", help="분석할 HAR 파일 경로")
    parser.add_argument(
        "--allow",
        nargs="+",
        help="허용할 호스트 목록 (기본값: localhost 127.0.0.1)",
    )
    parser.add_argument(
        "--roles",
        help="다중 권한 비교용 roles.json 파일 경로 (예: anonymous, user_a, admin)",
    )
    parser.add_argument(
        "--crawl-limit",
        "--max-steps",
        dest="crawl_limit",
        type=int,
        default=15,
        help="1단계 전수 수집 최대 경로 수 (기본값: 15, --max-steps 별칭 지원)",
    )
    parser.add_argument(
        "--analyze-top",
        type=int,
        default=3,
        help="2단계 LLM 심층 분석 대상 상위 경로 수 (기본값: 3)",
    )
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Playwright 헤드리스 브라우저로 SPA 렌더링 및 해시 라우트 수집 사용",
    )
    parser.add_argument(
        "--skip-llm",
        action="store_true",
        help="LLM 호출 없이 1단계 전수 수집 및 사이트 맵 리포트만 생성 (API 비용 0원)",
    )
    parser.add_argument(
        "--use-chroma",
        action="store_true",
        help="Skill 시맨틱 라우터 백엔드로 ChromaDB(logs/chroma_db) 영속 저장소 사용",
    )
    parser.add_argument(
        "--rps",
        type=float,
        default=None,
        help="초당 최대 요청 수 (기본값: 10.0, 원격 대상은 1~2 권장)",
    )
    args = parser.parse_args()
    asyncio.run(
        run(
            args.url,
            args.har,
            args.allow,
            args.roles,
            args.crawl_limit,
            args.analyze_top,
            args.browser,
            args.skip_llm,
            args.use_chroma,
            args.rps,
        )
    )


if __name__ == "__main__":
    main()

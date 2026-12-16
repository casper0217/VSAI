from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from vsai.configs.settings import ScopeConfig
from vsai.core.explorer import ExplorationEngine
from vsai.core.guardrail import Guardrail, ScopeViolationError
from vsai.core.ingestor import PageSnapshot, WebIngestor
from vsai.core.llm_client import PageAnalysisResult
from vsai.core.reporter import MarkdownReporter
from vsai.core.skill_loader import Skill, SkillLoader
from vsai.core.skill_router import SkillRouter


def test_guardrail_allowlist_and_audit(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    guard = Guardrail(
        ScopeConfig(
            allowed_hosts=["127.0.0.1", "localhost"],
            audit_log_path=str(log_file),
        )
    )

    # 허용된 호스트는 통과
    guard.validate_url("http://127.0.0.1:3000/rest/user/whoami")

    # 허용되지 않은 호스트는 차단 + 감사 로그 기록
    with pytest.raises(ScopeViolationError):
        guard.validate_url("https://example.com/admin")

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["action"] == "BLOCKED"
    assert entry["target"] == "https://example.com/admin"


def test_explorer_state_graph_and_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "state.db"
    explorer = ExplorationEngine(allowed_hosts=["127.0.0.1"], db_path=db_file)

    assert explorer.add_candidate("http://127.0.0.1:3000", depth=0) is True
    # 중복 URL 및 트레일링 슬래시 변형은 무시
    assert explorer.add_candidate("http://127.0.0.1:3000", depth=0) is False
    assert explorer.add_candidate("http://127.0.0.1:3000/", depth=1) is False
    # 외부 호스트는 무시
    assert explorer.add_candidate("https://external.example.com", depth=1) is False

    node = explorer.select_next()
    assert node is not None
    assert node.url == "http://127.0.0.1:3000/"

    reward, reflection = explorer.compute_reward(
        new_links_count=2,
        missing_headers_count=3,
        interesting_params_count=1,
        status_code=200,
    )
    assert reward == 8.0
    assert "신규 링크 2건 발견" in reflection

    explorer.record_outcome(node.url, reward=reward, reflection=reflection)
    assert explorer.select_next() is None

    with sqlite3.connect(db_file) as conn:
        rows = conn.execute("SELECT url, reward FROM exploration_history").fetchall()
    assert rows == [("http://127.0.0.1:3000/", 8.0)]


def test_ingestor_html_and_har_parsing(tmp_path: Path) -> None:
    guard = Guardrail(ScopeConfig(audit_log_path=str(tmp_path / "audit.jsonl")))
    ingestor = WebIngestor(guard)

    html = """
    <html>
      <head><title>Test App</title><script src="/main.js"></script></head>
      <body>
        <a href="/login">Login</a>
        <form action="/api/login" method="post">
          <input name="email" type="text" />
        </form>
      </body>
    </html>
    """
    snap = ingestor._parse_html(
        url="http://127.0.0.1:3000/",
        status_code=200,
        headers={"X-Content-Type-Options": "nosniff"},
        html=html,
    )
    assert snap.title == "Test App"
    assert "http://127.0.0.1:3000/login" in snap.links
    assert "http://127.0.0.1:3000/main.js" in snap.scripts
    assert len(snap.forms) == 1
    assert "content-security-policy" in snap.missing_security_headers
    assert "x-content-type-options" not in snap.missing_security_headers


def test_skill_loader_and_reporter(tmp_path: Path) -> None:
    skills = SkillLoader().load_all()
    skill_ids = {s.id for s in skills}
    # OWASP Top 10:2025 10종 + 세부 CWE 실전 방어 Skill 10종 = 총 20종 재귀 로드 확인
    assert len(skills) == 20
    assert {
        "a01_access_control",
        "a02_security_misconfig",
        "a03_supply_chain",
        "a04_cryptographic_failures",
        "a05_injection",
        "a06_insecure_design",
        "a07_auth_session",
        "a08_data_integrity",
        "a09_logging_alerting",
        "a10_exceptional_conditions",
        "cwe022_path_traversal",
        "cwe079_dom_xss",
        "cwe089_sqli",
        "cwe209_error_disclosure",
        "cwe352_csrf",
        "cwe434_file_upload",
        "cwe601_open_redirect",
        "cwe639_idor_bola",
        "cwe918_ssrf",
        "cwe1336_ssti_csti",
    } <= skill_ids

    reporter = MarkdownReporter(output_dir=tmp_path)
    snap = PageSnapshot(url="http://127.0.0.1:3000", status_code=200)
    analysis = PageAnalysisResult(
        url="http://127.0.0.1:3000",
        summary="테스트 요약",
        tech_stack=["Express"],
        owasp_review_areas=["A02:2025 - Security Misconfiguration"],
        recommended_next_checks=["CSP 헤더 검토"],
    )
    report_path = reporter.generate([snap], [analysis], skills)
    content = report_path.read_text(encoding="utf-8")
    assert "# VSAI / ACIP v3.1 웹 보안 점검 리포트" in content
    assert "테스트 요약" in content


def test_robots_txt_parsing() -> None:
    robots_body = """
    User-agent: *
    Disallow: /ftp
    Disallow: /admin/
    Allow: /public/docs
    Sitemap: http://127.0.0.1:3000/sitemap.xml
    """
    urls = WebIngestor._parse_robots_txt("http://127.0.0.1:3000/robots.txt", robots_body)
    assert "http://127.0.0.1:3000/ftp" in urls
    assert "http://127.0.0.1:3000/admin/" in urls
    assert "http://127.0.0.1:3000/public/docs" in urls
    assert "http://127.0.0.1:3000/sitemap.xml" in urls


def test_skill_router_semantic_routing_and_access_control() -> None:
    skills = SkillLoader().load_all()
    # 권한 제어를 검증하기 위해 제한된(restricted) 내부 문서를 하나 추가
    skills.append(
        Skill(
            id="internal_secret_playbook",
            owasp="Internal",
            title="내부 전용 비밀 점검 문서",
            body="restricted internal doc",
            source_path="memory",
            access_level="restricted",
            keywords=["cookie", "session", "auth", "login", "secret"],
        )
    )
    router = SkillRouter(skills)

    # 1. standard 권한으로 질의 시 restricted 문서는 프롬프트에 키워드가 많아도 절대 반환되지 않아야 함
    routed = router.retrieve(
        "cookie session auth login secret",
        top_k=2,
        allowed_access_levels={"standard"},
    )
    routed_ids = [r.skill.id for r in routed]
    assert "internal_secret_playbook" not in routed_ids
    assert routed_ids[0] == "a07_auth_session"

    # 2. 페이지 스냅샷 기반 자동 라우팅 검증 (보안 헤더 누락 → a02_security_misconfig 우선 선택)
    snap = PageSnapshot(
        url="http://127.0.0.1:3000/",
        status_code=200,
        missing_security_headers=["content-security-policy", "strict-transport-security"],
    )
    snap_routed = router.retrieve_for_snapshot(snap, top_k=1)
    assert snap_routed[0].skill.id == "a02_security_misconfig"

    # 3. 자동 분류(Auto-Ingest) 검증
    classified = router.auto_classify_text("API 엔드포인트의 authorization role 및 IDOR 점검 방법")
    assert classified == "a01_access_control"


def test_extract_routes_from_spa_js_bundle() -> None:
    sample_js = """
    const routes = [
      { path: "profile", component: ProfileComponent },
      { path: "score-board", component: ScoreBoardComponent },
      { path: "users/:id", component: UserDetailComponent }
    ];
    fetch("/rest/user/whoami");
    fetch("/api/Products");
    """
    urls = WebIngestor.extract_routes_from_js("http://127.0.0.1:3000/", sample_js)
    assert "http://127.0.0.1:3000/profile" in urls
    assert "http://127.0.0.1:3000/score-board" in urls
    assert "http://127.0.0.1:3000/rest/user/whoami" in urls
    assert "http://127.0.0.1:3000/api/Products" in urls
    # 파라미터 템플릿(:id)은 제외
    assert all(":id" not in u for u in urls)

    # 해시 라우터 모드에서는 SPA 경로가 /#/profile 형태로 생성되어야 함
    hash_urls = WebIngestor.extract_routes_from_js(
        "http://127.0.0.1:3000/#/", sample_js, use_hash_routing=True
    )
    assert "http://127.0.0.1:3000/#/profile" in hash_urls
    assert "http://127.0.0.1:3000/rest/user/whoami" in hash_urls


def test_explorer_arm_ucb1_pivoting_and_hash_routes(tmp_path: Path) -> None:
    explorer = ExplorationEngine(
        allowed_hosts=["127.0.0.1"], db_path=tmp_path / "arm.db"
    )
    explorer.add_candidate("http://127.0.0.1:3000/ftp/a.md", depth=1)
    explorer.add_candidate("http://127.0.0.1:3000/ftp/b.md", depth=1)
    explorer.add_candidate("http://127.0.0.1:3000/rest/user/whoami", depth=1)
    explorer.add_candidate("http://127.0.0.1:3000/#/search", depth=1)
    # 단순 앵커(#top)는 제거되고 루트(/)로 정규화됨
    assert explorer.normalize_url("http://127.0.0.1:3000/#top") == "http://127.0.0.1:3000/"
    assert explorer.normalize_url("http://127.0.0.1:3000/#/search") == "http://127.0.0.1:3000/#/search"

    # 첫 번째로 /ftp/a.md를 방문했다고 가정
    explorer.record_outcome("http://127.0.0.1:3000/ftp/a.md", reward=5.0, reflection="ok")

    # 다음 선택은 같은 /ftp 그룹(/ftp/b.md)이 아니라 미탐색 Arm(/rest 또는 #/search)이어야 함!
    nxt = explorer.select_next()
    assert nxt is not None
    assert nxt.arm != "/ftp"


def test_soft_404_and_metadata_parsers(tmp_path: Path) -> None:
    guard = Guardrail(ScopeConfig(audit_log_path=str(tmp_path / "audit.jsonl")))
    ingestor = WebIngestor(guard)

    # 1. Soft 404 기준 해시 등록 및 판정 검증
    spa_shell = "<html><body><app-root></app-root></body></html>"
    ingestor._soft_404_hashes.add(ingestor._hash_text(spa_shell))

    root_snap = ingestor._parse_html("http://127.0.0.1:3000/", 200, {}, spa_shell)
    hash_snap = ingestor._parse_html("http://127.0.0.1:3000/#/search", 200, {}, spa_shell)
    fake_snap = ingestor._parse_html("http://127.0.0.1:3000/nonexistent-page", 200, {}, spa_shell)

    assert ingestor.check_soft_404(root_snap) is False
    assert ingestor.check_soft_404(hash_snap) is False
    assert ingestor.check_soft_404(fake_snap) is True
    assert fake_snap.is_soft_404 is True

    # 2. sitemap.xml 파싱 검증
    sitemap_xml = "<urlset><url><loc>http://127.0.0.1:3000/profile</loc></url></urlset>"
    assert WebIngestor._parse_sitemap_xml(sitemap_xml) == ["http://127.0.0.1:3000/profile"]

    # 3. OpenAPI / Swagger JSON 파싱 검증
    openapi_json = json.dumps(
        {"openapi": "3.0.0", "paths": {"/api/users": {}, "/api/users/{id}": {}}}
    )
    assert WebIngestor._parse_openapi_json("http://127.0.0.1:3000", openapi_json) == [
        "http://127.0.0.1:3000/api/users"
    ]


def test_explorer_sqlite_warm_start_and_contextual_rl(tmp_path: Path) -> None:
    db_file = tmp_path / "warm.db"

    # 1회차 실행(SIMULATION UCB1 모드): /rest/admin은 높은 보상(+15), /socket.io는 감점(-1.5) 기록
    exp1 = ExplorationEngine(allowed_hosts=["127.0.0.1"], db_path=db_file, strategy="ucb1")
    exp1.add_candidate("http://127.0.0.1:3000/rest/admin/config", depth=1)
    exp1.add_candidate("http://127.0.0.1:3000/socket.io?t=1", depth=1)
    exp1.record_outcome("http://127.0.0.1:3000/rest/admin/config", reward=15.0, reflection="high value")
    exp1.record_outcome("http://127.0.0.1:3000/socket.io?t=1", reward=-1.5, reflection="soft 404")

    # 2회차 실행(SIMULATION UCB1 모드): 같은 SQLite DB에서 과거 경험을 Warm-start하여 즉시 고위험 Arm을 우선 선택
    exp2 = ExplorationEngine(allowed_hosts=["127.0.0.1"], db_path=db_file, strategy="ucb1")
    assert exp2.total_steps == 2
    assert exp2.arm_stats["/rest"].avg_reward == 15.0
    assert exp2.arm_stats["/socket.io"].avg_reward == -1.5

    exp2.add_candidate("http://127.0.0.1:3000/socket.io?t=2", depth=1)
    exp2.add_candidate("http://127.0.0.1:3000/rest/admin/version", depth=1)
    nxt = exp2.select_next()
    assert nxt is not None
    assert nxt.url == "http://127.0.0.1:3000/rest/admin/version"


def test_explorer_warm_start_isolated_by_target_netloc(tmp_path: Path) -> None:
    db_file = tmp_path / "multi_host.db"

    # 호스트 A(Juice Shop, 3000)의 경험 기록 (SIMULATION UCB1)
    exp_a = ExplorationEngine(
        allowed_hosts=["127.0.0.1"], db_path=db_file, target_netloc="127.0.0.1:3000", strategy="ucb1"
    )
    exp_a.add_candidate("http://127.0.0.1:3000/ftp", depth=1)
    exp_a.record_outcome("http://127.0.0.1:3000/ftp", reward=16.0, reflection="juice shop ftp")

    # 호스트 B(DVWA, 8081)로 새로 시작 시 호스트 A의 경험이 절대 오염되면 안 됨
    exp_b = ExplorationEngine(
        allowed_hosts=["127.0.0.1"], db_path=db_file, target_netloc="127.0.0.1:8081", strategy="ucb1"
    )
    assert exp_b.total_steps == 0
    assert "/ftp" not in exp_b.arm_stats


def test_2048dim_signed_embedding_and_openai_provider_refusal() -> None:
    import asyncio
    from types import SimpleNamespace

    from vsai.configs.settings import LLMConfig
    from vsai.core.llm_client import LLMRefusalError, OpenAIProvider
    from vsai.core.vector_store import HashedBoWEmbedding

    emb = HashedBoWEmbedding()
    v = emb.embed("CWE-89 SQL injection query parameter")
    assert len(v) == 2048
    assert any(x < 0 for x in v) or any(x > 0 for x in v)

    provider = OpenAIProvider(LLMConfig(api_key="dummy-key"))

    async def _fake_parse(**kwargs):
        msg = SimpleNamespace(refusal="policy refusal", parsed=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    provider.client = SimpleNamespace(
        beta=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=_fake_parse)))
    )
    snap = PageSnapshot(url="http://127.0.0.1:3000/", status_code=200)
    with pytest.raises(LLMRefusalError):
        asyncio.run(provider.analyze_page(snap))

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vsai.acip.bridge import analyze_web_observation, snapshot_to_observation
from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import FindingStatus
from vsai.configs.settings import ScopeConfig
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import WebIngestor


class _HardenedSafeHandler(BaseHTTPRequestHandler):
    """음성 대조군(Negative Control): 보안 헤더 6종, 엄격 CORS, CSRF 토큰, 안전 쿠키, 정상 404를 모두 갖춘 앱."""

    def log_message(self, format: str, *args: object) -> None:
        pass

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=()")
        self.send_header("Access-Control-Allow-Origin", "https://trusted.example.com")
        self.send_header("Set-Cookie", "sid=secure123; HttpOnly; Secure; SameSite=Strict")

    def do_GET(self) -> None:
        if self.path == "/":
            body = (
                "<html><head><title>Hardened App</title></head><body>"
                "<form action='/profile' method='POST'>"
                "<input type='hidden' name='csrf_token' value='tok123'/>"
                "<input type='text' name='name'/>"
                "<input type='email' name='email'/>"
                "</form></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self._send_security_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"Not Found")


class _MiniVulnSSRHandler(BaseHTTPRequestHandler):
    """Juice Shop과 전혀 다른 전통적 SSR 미니 취약 앱 (교차 검증용)."""

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/":
            body = (
                "<html><head><title>Mini SSR App</title></head><body>"
                "<a href='/files/'>Files</a>"
                "<a href='/go?to=https://external.example.com'>External</a>"
                "<a href='/secret.bak'>Backup</a>"
                "<form action='/upload' method='POST' enctype='multipart/form-data'>"
                "<input type='file' name='file' accept='.png'/>"
                "</form></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Set-Cookie", "session=weak123; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/files/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><head><title>Index of /files/</title></head><body>dir</body></html>")
        elif self.path.startswith("/go"):
            self.send_response(302)
            self.send_header("Location", "https://external.example.com/phish")
            self.end_headers()
        elif self.path == "/secret.bak":
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><head><title>Error: Only .pdf files allowed</title></head></html>")
        else:
            self.send_response(404)
            self.end_headers()


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_negative_control_hardened_app_zero_false_positives(tmp_path: Path) -> None:
    """보안이 완벽한 앱(음성 대조군)에서 오탐(CONFIRMED/SUSPECTED)이 0건인지 객관 검증."""
    server, base_url = _start_server(_HardenedSafeHandler)
    try:
        guard = Guardrail(ScopeConfig(rate_limit_rps=50.0, audit_log_path=str(tmp_path / "audit.jsonl")))
        ingestor = WebIngestor(guard)
        engine = EvidenceEngine()

        snap = asyncio.run(ingestor.fetch_url(f"{base_url}/"))
        _, findings = analyze_web_observation(engine, snapshot_to_observation(snap))

        # 완벽히 방어된 앱에서는 오탐이 단 1건도 나오지 않아야 함!
        assert findings == [], f"안전한 앱에서 오탐 발생: {[(f.cwe_id, f.status) for f in findings]}"
    finally:
        server.shutdown()


def test_cross_validation_mini_ssr_vulnerable_app(tmp_path: Path) -> None:
    """Juice Shop이 아닌 전통 SSR 취약 앱에서 8종 CWE 정확 분류 및 CWE-434(파일 업로드) 분리 검증."""
    server, base_url = _start_server(_MiniVulnSSRHandler)
    try:
        guard = Guardrail(ScopeConfig(rate_limit_rps=50.0, audit_log_path=str(tmp_path / "audit.jsonl")))
        ingestor = WebIngestor(guard)
        engine = EvidenceEngine()

        all_findings = []
        for path in ("/", "/files/", "/go?to=https://external.example.com", "/secret.bak"):
            snap = asyncio.run(ingestor.fetch_url(f"{base_url}{path}"))
            _, page_findings = analyze_web_observation(engine, snapshot_to_observation(snap))
            all_findings.extend(page_findings)

        found_cwes = {f.cwe_id for f in all_findings}
        assert {
            "CWE-693",  # 보안 헤더 누락
            "CWE-942",  # CORS *
            "CWE-614",  # 쿠키 속성 누락
            "CWE-352",  # POST 폼 CSRF 누락
            "CWE-434",  # <input type="file"> 파일 업로드 정확 분류!
            "CWE-548",  # 디렉터리 리스팅
            "CWE-601",  # 외부 302 리다이렉트 (Guardrail 차단)
            "CWE-209",  # 403 오류 메시지 노출
        } <= found_cwes

        # <input type="file" name="file">이 더 이상 CWE-22로 오분류되지 않아야 함!
        assert "CWE-22" not in found_cwes
        # 모든 CONFIRMED는 반드시 Evidence가 연결되어 있어야 함
        for f in all_findings:
            if f.status == FindingStatus.CONFIRMED:
                assert len(f.evidence_ids) >= 1
    finally:
        server.shutdown()


class _IDORAndOptionsHandler(BaseHTTPRequestHandler):
    """3자 수평 IDOR(CWE-639) 및 CORS Credentials 반사 + OPTIONS 위험 메서드 검증용 로컬 서버."""

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        auth = self.headers.get("Authorization", "")
        if self.path == "/rest/basket/1":
            if auth in ("Bearer token_user_a", "Bearer token_user_b"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":1,"owner":"user_a","items":["apple"]}')
            else:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"Unauthorized")
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin", "")
        self.send_response(204)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Allow", "GET, POST, PUT, DELETE, TRACE")
        self.end_headers()


def test_five_new_blackbox_capabilities(tmp_path: Path) -> None:
    import base64
    import json as _json

    from vsai.acip.jwt_inspector import inspect_jwt_token
    from vsai.core.asm_diff import ASMDiffScanner
    from vsai.core.ingestor import PageSnapshot
    from vsai.core.session import ResourcePolicy, RoleSession, SessionManager

    server, base_url = _start_server(_IDORAndOptionsHandler)
    try:
        guard = Guardrail(ScopeConfig(rate_limit_rps=50.0, audit_log_path=str(tmp_path / "audit.jsonl")))
        ingestor = WebIngestor(guard)
        engine = EvidenceEngine()

        # 1. 소유권 정책이 명시된 3자 수평 IDOR(private_owner=user_a에 user_b 접근 → CWE-639 OBSERVED)
        roles = [
            RoleSession(name="anonymous"),
            RoleSession(name="user_a", headers={"Authorization": "Bearer token_user_a"}),
            RoleSession(name="user_b", headers={"Authorization": "Bearer token_user_b"}),
        ]
        policies = [
            ResourcePolicy(path_prefix="/rest/basket/1", visibility="private_owner", expected_owner="user_a")
        ]
        mgr = SessionManager(guard, roles=roles, resource_policies=policies)
        comp = asyncio.run(mgr.compare_access(f"{base_url}/rest/basket/1"))
        assert comp.ownership_violation is True

        # 2. OPTIONS 위험 메서드(CWE-749) + CORS Credentials 반사(CWE-942 OBSERVED)
        opt = asyncio.run(ingestor.check_options_and_cors(f"{base_url}/rest/basket/1"))
        assert opt["cors_credentials_reflection"] is True
        assert "TRACE" in opt["dangerous_methods"]

        # 3. 응답 본문 민감정보(bcrypt 해시, 내부 IP, 스택 트레이스) + 구버전 JS 라이브러리(EOL)
        raw_body = (
            "Error: Traceback (most recent call last)\n"
            "host=10.20.30.40 hash=$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        )
        body_findings = WebIngestor.scan_response_body(f"{base_url}/api/debug", raw_body)
        js_findings = WebIngestor.analyze_js_security_patterns(
            f"{base_url}/vendor.js", "/*! jQuery v1.12.4 */"
        )

        snap = PageSnapshot(
            url=f"{base_url}/rest/basket/1",
            status_code=200,
            options_audit=opt,
            body_findings=body_findings,
            js_findings=js_findings,
        )
        _, findings = analyze_web_observation(engine, snapshot_to_observation(snap, role_comparison=comp))
        by_cwe = {f.cwe_id: f for f in findings}
        assert by_cwe["CWE-639"].status == FindingStatus.OBSERVED
        assert by_cwe["CWE-942"].status == FindingStatus.OBSERVED
        assert "CWE-749" in by_cwe
        assert "CWE-200" in by_cwe
        assert "CWE-209" in by_cwe
        assert "CWE-1104" in by_cwe

        # 4. JWT 비파괴 분석 (alg:none + exp 누락 + password 클레임 노출)
        h = base64.urlsafe_b64encode(_json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        p = base64.urlsafe_b64encode(_json.dumps({"sub": "u1", "password": "secret"}).encode()).decode().rstrip("=")
        _, jwt_findings = inspect_jwt_token(engine, f"{h}.{p}.", source_ref="role:user_a")
        jwt_cwes = {f.cwe_id for f in jwt_findings}
        assert {"CWE-347", "CWE-613", "CWE-200"} <= jwt_cwes

        # 5. ASM Diff Scanner (1회차 대비 2회차 신규 경로/신규 이슈/해결 이슈 탐지)
        asm = ASMDiffScanner(db_path=tmp_path / "asm.db")
        d1 = asm.record_and_diff(base_url, [f"{base_url}/"], ["CWE-693|CONFIRMED|/"])
        assert d1["has_previous"] is False
        d2 = asm.record_and_diff(
            base_url,
            [f"{base_url}/", f"{base_url}/rest/admin"],
            ["CWE-862|SUSPECTED|/rest/admin"],
        )
        assert d2["has_previous"] is True
        assert f"{base_url}/rest/admin" in d2["new_urls"]
        assert "CWE-862|SUSPECTED|/rest/admin" in d2["new_findings"]
        assert "CWE-693|CONFIRMED|/" in d2["resolved_findings"]
    finally:
        server.shutdown()


def test_local_dashboard_and_path_traversal_protection(tmp_path: Path) -> None:
    import httpx
    from vsai.dashboard.server import create_dashboard_server

    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "sample.md").write_text("# Sample Report", encoding="utf-8")

    server = create_dashboard_server(tmp_path, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        r_html = httpx.get(f"{base}/")
        assert r_html.status_code == 200 and "VSAI / ACIP" in r_html.text

        r_api = httpx.get(f"{base}/api/overview").json()
        assert "sample.md" in r_api["reports"]

        r_rep = httpx.get(f"{base}/api/report?name=sample.md").json()
        assert r_rep["content"] == "# Sample Report"

        # 경로 조작(../) 시도 차단 검증
        r_bad = httpx.get(f"{base}/api/report?name=../.env")
        assert r_bad.status_code == 400
    finally:
        server.shutdown()


def test_sast_cli_detects_vulnerable_python_file(tmp_path: Path) -> None:
    from vsai.acip.sast_cli import scan_directory

    vuln_file = tmp_path / "vuln.py"
    vuln_file.write_text(
        'def bad(cursor, email):\n    cursor.execute(f"SELECT * FROM users WHERE email = \'{email}\'")\n',
        encoding="utf-8",
    )
    issues = scan_directory(tmp_path)
    assert len(issues) == 1
    assert issues[0]["cwe_id"] == "CWE-89"
    assert issues[0]["severity"] == "HIGH"


def test_semgrep_orchestration_pipeline_and_triage(tmp_path: Path) -> None:
    import json as _json

    from vsai.acip.semgrep_tool import run_semgrep_pipeline

    # 1. SARIF 입력 → EvidenceEngine(SUSPECTED) → MockLLM+RAG 오탐 트리아지 검증
    sarif_file = tmp_path / "semgrep_out.sarif"
    sarif_file.write_text(
        _json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "semgrep"}},
                        "results": [
                            {
                                "ruleId": "python.lang.security.audit.sqli",
                                "message": {"text": "SQL query constructed with string formatting"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app/users.py"},
                                            "region": {"startLine": 15},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    res = run_semgrep_pipeline(target_path=tmp_path, sarif_input=sarif_file, use_api=False)
    assert res["source_engine"] == "sarif_file"
    assert res["triaged_count"] == 1
    item = res["triaged"][0]
    # SARIF 단일 경고는 자동 CONFIRMED가 아니라 SUSPECTED로 시작해야 함
    assert item["finding"]["status"] == "SUSPECTED"
    assert item["llm_triage"]["status"] == "OK"
    assert len(item["llm_triage"]["candidate_findings"][0]["rag_skills"]) >= 1

    # 2. Semgrep 미설치/폴백 시 로컬 Python AST 파이프라인 정상 동작 검증
    vuln_py = tmp_path / "app.py"
    vuln_py.write_text(
        'def f(cursor, q):\n    cursor.execute(f"SELECT * FROM t WHERE a = {q}")\n',
        encoding="utf-8",
    )
    res2 = run_semgrep_pipeline(target_path=vuln_py, use_api=False)
    assert res2["triaged_count"] >= 1


def test_dashboard_latest_scan_and_scan_allowlist(tmp_path: Path) -> None:
    import json as _json

    import httpx
    from vsai.dashboard.server import create_dashboard_server

    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "latest_scan.json").write_text(
        _json.dumps(
            {
                "snapshots": [{"url": "http://127.0.0.1:3000/", "status_code": 200, "headers": {}}],
                "findings": [{"cwe_id": "CWE-601", "status": "CONFIRMED", "severity": "MEDIUM", "asset_id": "/redirect", "claim": "test"}],
                "role_comparisons": [],
            }
        ),
        encoding="utf-8",
    )

    server = create_dashboard_server(tmp_path, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        latest = httpx.get(f"{base}/api/latest-scan").json()
        assert len(latest["snapshots"]) == 1
        assert latest["findings"][0]["cwe_id"] == "CWE-601"

        # Guardrail: 외부 도메인 스캔 요청은 403으로 원천 차단
        r_block = httpx.post(f"{base}/api/scan", json={"url": "https://example.com"})
        assert r_block.status_code == 403
    finally:
        server.shutdown()


def test_dvwa_regression_logout_port_js_comment_and_new_cwes(tmp_path: Path) -> None:
    """DVWA 실전 스캔에서 발견된 버그·오탐·미탐 회귀 테스트."""
    from vsai.core.explorer import ExplorationEngine
    from vsai.core.ingestor import PageSnapshot
    from vsai.core.scanners import analyze_js_security_patterns

    # 1. 세션 자폭(logout) 및 포트 경계 탈출(8081 -> 80) 차단 검증
    exp = ExplorationEngine(
        allowed_hosts=["127.0.0.1"],
        db_path=tmp_path / "state.db",
        target_netloc="127.0.0.1:8081",
    )
    assert exp.add_candidate("http://127.0.0.1:8081/vulnerabilities/sqli/") is True
    assert exp.add_candidate("http://127.0.0.1:8081/logout.php") is False
    assert exp.add_candidate("http://127.0.0.1:8081/account/sign-out") is False
    assert exp.add_candidate("http://127.0.0.1/dvwa/login.php") is False  # 포트 80 탈출 차단

    # 2. JS 주석 내 eval(...) 오탐 방지 + 실제 DOM XSS 코드 정상 탐지
    commented_js = '//eval("page" + id + " = window.open(URL)");\n/* innerHTML = x; */\nconst ok = "https://example.com";'
    assert analyze_js_security_patterns("http://127.0.0.1:8081/app.js", commented_js) == []
    active_js = "document.write(decodeURI(document.location.href));"
    active_res = analyze_js_security_patterns("http://127.0.0.1:8081/xss_d.js", active_js)
    assert any(r["cwe_id"] == "CWE-79" for r in active_res)

    # 3. CWE-598(GET 비밀번호), CWE-352(GET 비밀번호 변경), CWE-78(ip 명령 파라미터), CWE-200(phpinfo)
    engine = EvidenceEngine()
    snap_csrf = PageSnapshot(
        url="http://127.0.0.1:8081/vulnerabilities/csrf/",
        status_code=200,
        forms=[
            {
                "action": "http://127.0.0.1:8081/vulnerabilities/csrf/",
                "method": "GET",
                "inputs": [
                    {"name": "password_new", "type": "password"},
                    {"name": "password_conf", "type": "password"},
                ],
            }
        ],
    )
    _, f_csrf = analyze_web_observation(engine, snapshot_to_observation(snap_csrf))
    cwe_map = {f.cwe_id: f.status for f in f_csrf}
    assert cwe_map.get("CWE-598") == FindingStatus.OBSERVED
    assert cwe_map.get("CWE-352") == FindingStatus.SUSPECTED

    snap_exec = PageSnapshot(
        url="http://127.0.0.1:8081/vulnerabilities/exec/",
        status_code=200,
        forms=[{"action": "", "method": "POST", "inputs": [{"name": "ip", "type": "text"}]}],
    )
    _, f_exec = analyze_web_observation(engine, snapshot_to_observation(snap_exec))
    assert any(f.cwe_id == "CWE-78" for f in f_exec)

    snap_phpinfo = PageSnapshot(
        url="http://127.0.0.1:8081/phpinfo.php",
        status_code=200,
        title="phpinfo()",
        text_excerpt="PHP Version 7.0.33 Loaded Configuration File /etc/php/7.0/apache2/php.ini",
    )
    _, f_php = analyze_web_observation(engine, snapshot_to_observation(snap_phpinfo))
    assert any(f.cwe_id == "CWE-200" and f.status == FindingStatus.OBSERVED for f in f_php)

    # 4. 범용 CSP 지시어 평가기: 엄격 CSP는 0건, unsafe-inline/공개 호스팅 허용은 CWE-693 CONFIRMED
    from vsai.core.scanners import analyze_csp_header

    assert analyze_csp_header("default-src 'self'") == []
    weak_issues = analyze_csp_header("script-src 'self' 'unsafe-inline' https://pastebin.com example.com;")
    assert len(weak_issues) >= 3

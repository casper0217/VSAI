from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qs, urljoin, urlparse

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import (
    Evidence,
    ExecutionMode,
    Finding,
    FindingStatus,
    Observation,
)
from vsai.core.ingestor import PageSnapshot
from vsai.core.scanners import analyze_csp_header
from vsai.core.session import RoleComparisonResult


CSRF_FIELD_HINTS = ("csrf", "xsrf", "_token", "authenticity_token", "antiforgery")

# 블랙박스 수동/비파괴 위험 파라미터 표면 분류 규칙 (확정이 아닌 SUSPECTED 검토 후보 도출용)
PARAM_RISK_MAP: tuple[tuple[str, str, set[str], str], ...] = (
    (
        "CWE-918",
        "SSRF / 외부 요청 파라미터 후보",
        {"url", "uri", "webhook", "callback", "dest", "target", "fetch", "proxy", "endpoint"},
        "서버가 해당 URL 파라미터로 아웃바운드 요청을 보낸다면 허용 도메인 Allowlist와 내부 IP 차단을 강제하세요.",
    ),
    (
        "CWE-22",
        "Path Traversal / 파일 경로 파라미터 후보",
        {"file", "filename", "path", "filepath", "doc", "download", "template", "page", "include"},
        "파일 경로 파라미터는 Path.resolve() 후 기준 디렉터리 하위 여부(is_relative_to)를 검증하거나 ID 매핑을 사용하세요.",
    ),
    (
        "CWE-78",
        "OS Command Injection / 시스템 명령 파라미터 후보",
        {"ip", "host", "cmd", "command", "exec", "ping", "shell"},
        "사용자 입력을 셸 명령(os.system, shell_exec, subprocess shell=True)에 연결하지 말고 허용 문자 검증 및 인자 배열 API를 사용하세요.",
    ),
    (
        "CWE-89",
        "SQLi / 검색·조회 입력 파라미터 후보",
        {"q", "query", "search", "filter", "sort", "order", "sql", "where"},
        "조회/검색 입력은 반드시 Parameterized Query(Prepared Statement) 또는 ORM 바인딩으로 처리하세요.",
    ),
    (
        "CWE-639",
        "IDOR / 객체 식별자 파라미터 후보",
        {"id", "uid", "user_id", "account_id", "basket_id", "order_id", "invoice_id"},
        "객체 ID 파라미터는 서버 측에서 현재 인증된 사용자의 소유권(owner_id)을 반드시 검증하세요.",
    ),
)


def snapshot_to_observation(
    snapshot: PageSnapshot,
    role_comparison: RoleComparisonResult | None = None,
) -> Observation:
    """vsai/core의 실제 웹 PageSnapshot을 ACIP v3.1 Observation 계약으로 변환."""
    payload = {
        "url": snapshot.url,
        "method": snapshot.method,
        "status_code": snapshot.status_code,
        "title": snapshot.title,
        "headers": snapshot.headers,
        "missing_security_headers": snapshot.missing_security_headers,
        "forms": snapshot.forms,
        "js_findings": snapshot.js_findings,
        "body_findings": snapshot.body_findings,
        "options_audit": snapshot.options_audit,
        "text_excerpt": snapshot.text_excerpt[:300],
        "role_comparison": role_comparison.model_dump() if role_comparison else None,
    }
    artifact_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    short_id = artifact_hash[:10]
    parsed = urlparse(snapshot.url)

    return Observation(
        id=f"web-{short_id}",
        source_id=snapshot.url,
        artifact_hash=artifact_hash,
        environment=ExecutionMode.LOCAL_LAB,
        asset_id=parsed.netloc or "local_web",
        artifact_type="http_record",
        payload=payload,
    )


def analyze_web_observation(
    engine: EvidenceEngine,
    obs: Observation,
) -> tuple[list[Evidence], list[Finding]]:
    """실제 수집된 웹 Observation에 비파괴적 CWE 진단 규칙을 적용해 Evidence/Finding 생성."""
    payload = obs.payload
    url = str(payload.get("url", obs.source_id))
    headers: dict[str, str] = {
        k.lower(): str(v) for k, v in (payload.get("headers") or {}).items()
    }
    status_code = int(payload.get("status_code", 0))
    missing_headers: list[str] = list(payload.get("missing_security_headers") or [])
    forms: list[dict] = list(payload.get("forms") or [])
    title = str(payload.get("title", "")).lower()
    excerpt = str(payload.get("text_excerpt", "")).lower()

    evidences: list[Evidence] = []
    findings: list[Finding] = []

    def add_finding(
        suffix: str,
        cwe_id: str,
        claim: str,
        method: str,
        redacted_summary: str,
        status: FindingStatus,
        severity: str,
        confidence: float,
        remediation: str,
        reason: str,
    ) -> None:
        ev = engine.register_evidence(
            Evidence(
                id=f"ev-{obs.id}-{suffix}",
                observation_id=obs.id,
                source_ref=url,
                claim=claim,
                method=method,
                provenance="vsai_web_rule_v3.1",
                redacted_summary=redacted_summary[:160],
            )
        )
        evidences.append(ev)
        finding = Finding(
            id=f"find-{obs.id}-{suffix}",
            asset_id=url,
            cwe_id=cwe_id,
            evidence_ids=[ev.id],
            severity=severity,  # type: ignore[arg-type]
            confidence=confidence,
            remediation=remediation,
        )
        engine.transition_status(finding, status, reason=reason, reviewer=f"rule_{method}")
        findings.append(finding)

    # 1. CWE-693: 필수 보안 헤더 누락 + 취약한 CSP 지시어 분석 (자동 규칙은 기계적 관측 OBSERVED로 기록)
    if missing_headers:
        add_finding(
            suffix="cwe693",
            cwe_id="CWE-693",
            claim=f"보안 헤더 {len(missing_headers)}건 누락 ({', '.join(missing_headers)})",
            method="cwe693_header_check",
            redacted_summary=f"missing={missing_headers}",
            status=FindingStatus.OBSERVED,
            severity="MEDIUM",
            confidence=0.95,
            remediation="웹 서버 또는 미들웨어에서 CSP, HSTS, Referrer-Policy 등 누락된 보안 헤더를 적용하세요.",
            reason="HTTP 응답 헤더에 필수 보안 헤더가 존재하지 않음을 기계적으로 관측함 (배포 환경/독립 검토 별도 확인)",
        )

    csp_header = headers.get("content-security-policy", "")
    csp_issues = analyze_csp_header(csp_header)
    if csp_issues:
        add_finding(
            suffix="cwe693_weak_csp",
            cwe_id="CWE-693",
            claim=f"취약한 Content-Security-Policy 설정 관측 ({'; '.join(csp_issues[:3])})",
            method="cwe693_weak_csp_check",
            redacted_summary=f"csp_issues={csp_issues[:3]}",
            status=FindingStatus.OBSERVED,
            severity="MEDIUM",
            confidence=0.9,
            remediation="CSP에서 unsafe-inline/unsafe-eval/공개 호스팅 허용을 제거하고 nonce/strict-dynamic 및 default-src 'self', object-src 'none'을 적용하세요.",
            reason="응답의 Content-Security-Policy 헤더 파싱 결과 우회 가능한 지시어/호스트 설정을 기계적으로 관측함",
        )

    # 2. CWE-942: 과도하게 허용된 CORS (Access-Control-Allow-Origin: *)
    acao = headers.get("access-control-allow-origin", "").strip()
    if acao == "*":
        add_finding(
            suffix="cwe942",
            cwe_id="CWE-942",
            claim="Access-Control-Allow-Origin 헤더가 와일드카드(*)로 설정됨",
            method="cwe942_cors_check",
            redacted_summary=f"access-control-allow-origin: {acao}",
            status=FindingStatus.SUSPECTED,
            severity="MEDIUM",
            confidence=0.7,
            remediation="공개 정적 리소스가 아니라면 허용 출처(Origin)를 신뢰된 도메인 Allowlist로 제한하세요.",
            reason="와일드카드 CORS 설정 관측 — 민감 API 여부 확인 필요(SUSPECTED)",
        )

    # 3. CWE-601: 외부 도메인 리다이렉트 (3xx + 외부 Location)
    if status_code in (301, 302, 303, 307, 308) and "location" in headers:
        target = urljoin(url, headers["location"])
        src_host = (urlparse(url).hostname or "").lower()
        dst_host = (urlparse(target).hostname or "").lower()
        if dst_host and dst_host != src_host:
            add_finding(
                suffix="cwe601",
                cwe_id="CWE-601",
                claim=f"HTTP {status_code} 응답이 외부 호스트({dst_host})로 리다이렉트함",
                method="cwe601_redirect_check",
                redacted_summary=f"{status_code} -> {target}",
                status=FindingStatus.OBSERVED,
                severity="MEDIUM",
                confidence=0.9,
                remediation="리다이렉트 목적지를 서버 측 허용 도메인 Allowlist로 검증하거나 상대 경로만 허용하세요.",
                reason="응답 Location 헤더가 외부 도메인을 가리킴을 기계적으로 관측함",
            )

    # 4. CWE-352 (CSRF 토큰 미발견) 및 CWE-598 (GET 요청에 비밀번호 전송)
    state_change_verbs = ("change", "reset", "delete", "remove", "transfer", "update")
    for idx, form in enumerate(forms):
        method = str(form.get("method", "GET")).upper()
        action_lower = str(form.get("action", url)).lower()
        inputs = form.get("inputs") or []
        names = [str(inp.get("name", "")).lower() for inp in inputs]
        types = [str(inp.get("type", "")).lower() for inp in inputs]
        has_csrf = any(any(hint in name for hint in CSRF_FIELD_HINTS) for name in names)
        password_count = sum(1 for t in types if t == "password")

        if method == "GET" and password_count >= 1:
            add_finding(
                suffix=f"cwe598_{idx}",
                cwe_id="CWE-598",
                claim="비밀번호 입력(<input type='password'>)이 GET 메서드로 전송됨 (URL 쿼리스트링 평문 노출)",
                method="cwe598_get_password_check",
                redacted_summary=f"GET {form.get('action', url)} inputs={names}",
                status=FindingStatus.OBSERVED,
                severity="HIGH",
                confidence=0.95,
                remediation="인증·비밀번호 변경 폼은 반드시 HTTPS 기반 POST 요청 본문으로 전송하고 GET 쿼리 사용을 금지하세요.",
                reason="HTML <form method='GET'> 내부에 <input type='password'> 필드가 존재함을 기계적으로 관측함",
            )

        # 구조 기반 범용 상태 변경 GET 폼 판별: 비밀번호 2개 이상(변경/확인) 또는 action/필드에 변경 동사 포함
        is_state_changing_get = method == "GET" and (
            password_count >= 2
            or any(v in action_lower for v in state_change_verbs)
            or any(any(v in name for v in state_change_verbs) for name in names)
        )
        if (method == "POST" or is_state_changing_get) and not has_csrf:
            add_finding(
                suffix=f"cwe352_{idx}",
                cwe_id="CWE-352",
                claim=f"{method} 상태 변경 폼에서 CSRF 토큰 필드가 발견되지 않음 (SPA 헤더/SameSite 별도 확인 필요)",
                method="cwe352_csrf_form_check",
                redacted_summary=f"{method} {form.get('action', url)} inputs={names}",
                status=FindingStatus.SUSPECTED,
                severity="MEDIUM",
                confidence=0.65,
                remediation="상태 변경 요청은 POST로 제한하고 Anti-CSRF 토큰 또는 SameSite=Lax/Strict 쿠키 및 Origin 검증을 적용하세요.",
                reason=f"HTML {method} 폼에 표준 CSRF 토큰 입력 필드가 없어 SUSPECTED로 분류함",
            )

    # 5. CWE-614 / CWE-1004: Set-Cookie 보안 속성(HttpOnly/Secure/SameSite) 누락
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        lower_cookie = set_cookie.lower()
        missing_flags = [
            flag for flag in ("httponly", "secure", "samesite") if flag not in lower_cookie
        ]
        if missing_flags:
            add_finding(
                suffix="cwe614",
                cwe_id="CWE-614",
                claim=f"Set-Cookie 헤더에 보안 속성 누락 ({', '.join(missing_flags)})",
                method="cwe614_cookie_check",
                redacted_summary=f"missing_cookie_flags={missing_flags}",
                status=FindingStatus.OBSERVED,
                severity="MEDIUM",
                confidence=0.9,
                remediation="모든 인증/세션 쿠키에 HttpOnly, Secure, SameSite=Lax(또는 Strict) 속성을 부여하세요.",
                reason="Set-Cookie 응답 헤더에서 필수 보안 속성 누락을 기계적으로 관측함",
            )

    # 6. CWE-548: 디렉터리 리스팅 노출 (예: /ftp)
    if "listing directory" in title or "index of /" in title or "listing directory" in excerpt:
        add_finding(
            suffix="cwe548",
            cwe_id="CWE-548",
            claim="웹 서버 디렉터리 목록(Directory Listing)이 외부에 노출됨",
            method="cwe548_dir_listing_check",
            redacted_summary=f"title={payload.get('title', '')}",
            status=FindingStatus.OBSERVED,
            severity="MEDIUM",
            confidence=0.95,
            remediation="웹 서버 설정에서 디렉터리 리스팅(autoindex)을 비활성화하고 불필요한 파일을 웹 루트 밖으로 이동하세요.",
            reason="응답 제목/본문에서 디렉터리 목록 노출을 기계적으로 관측함",
        )

    # 6-b. CWE-200: 서버 진단/디버그 페이지 외부 노출 (PHP phpinfo, Django DEBUG, Werkzeug Debugger 등 범용)
    diag_match = ""
    if "phpinfo()" in title or ("php version" in excerpt and "loaded configuration file" in excerpt):
        diag_match = "phpinfo()"
    elif "you're seeing this error because you have debug = true" in excerpt:
        diag_match = "Django DEBUG=True"
    elif "werkzeug debugger" in title or "werkzeug powered traceback" in excerpt:
        diag_match = "Flask/Werkzeug Debugger"
    if diag_match:
        add_finding(
            suffix="cwe200_diag",
            cwe_id="CWE-200",
            claim=f"서버 진단/디버그 페이지({diag_match})가 외부에 노출되어 런타임 설정·환경정보가 유출됨",
            method="cwe200_diagnostic_page_check",
            redacted_summary=f"diagnostic={diag_match}, title={payload.get('title', '')[:70]}",
            status=FindingStatus.OBSERVED,
            severity="HIGH",
            confidence=0.95,
            remediation="운영/스테이징 환경에서 진단·디버그 모드 및 관련 엔드포인트를 비활성화하거나 내부 관리망으로 차단하세요.",
            reason=f"응답 제목/본문에서 범용 진단 페이지({diag_match}) 시그니처를 기계적으로 관측함",
        )

    # 7. CWE-209: 오류 응답의 내부 정보/검증 규칙 노출 (예: Error: Only .md and .pdf files)
    error_indicators = ("error:", "traceback", "exception", "stack trace", "sqlite_error", "syntaxerror")
    if status_code >= 400 and any(ind in title or ind in excerpt for ind in error_indicators):
        add_finding(
            suffix="cwe209",
            cwe_id="CWE-209",
            claim=f"HTTP {status_code} 오류 응답에 내부 검증 규칙 또는 상세 오류 문구 노출",
            method="cwe209_error_disclosure_check",
            redacted_summary=f"status={status_code}, title={payload.get('title', '')[:80]}",
            status=FindingStatus.SUSPECTED,
            severity="LOW",
            confidence=0.8,
            remediation="사용자에게는 일반화된 오류 페이지만 반환하고 상세 오류·필터 조건은 서버 내부 로그에만 기록하세요.",
            reason="4xx/5xx 응답 제목 또는 본문에서 상세 오류 문구 정황을 관측함",
        )

    # 8. CWE-862: /admin 경로 비인증 HTTP 200 노출 정황 + CWE-639: 3자 수평 IDOR 확정
    role_comp = payload.get("role_comparison") or {}
    anon_res = (role_comp.get("results") or {}).get("anonymous") or {}
    if "/admin" in url.lower() and anon_res.get("status_code") == 200:
        add_finding(
            suffix="cwe862_admin",
            cwe_id="CWE-862",
            claim=f"관리자 경로({urlparse(url).path})가 비인증(anonymous) 요청에 HTTP 200 반환",
            method="cwe862_admin_exposure_check",
            redacted_summary=f"anonymous_status=200, bytes={anon_res.get('content_length', 0)}",
            status=FindingStatus.SUSPECTED,
            severity="HIGH",
            confidence=0.75,
            remediation="관리자 엔드포인트에 서버 측 인증·역할 검증을 적용하고, 공개 설정만 필요한 경우 별도 공개 API로 분리하세요.",
            reason="관리자(/admin) 경로에 비인증 HTTP 200 응답 관측 — 의도된 공개 여부 검토 필요",
        )

    if role_comp.get("ownership_violation"):
        add_finding(
            suffix="cwe639_idor_ownership",
            cwe_id="CWE-639",
            claim=str(role_comp.get("observation", "소유권 정책 위반(IDOR) 관측")),
            method="cwe639_ownership_policy_check",
            redacted_summary=str(role_comp.get("results", {}))[:150],
            status=FindingStatus.OBSERVED,
            severity="HIGH",
            confidence=0.92,
            remediation="서버 측에서 요청된 리소스의 소유권(owner_id == current_user.id)을 강제 검증하세요.",
            reason="사전 정의된 개인 소유 자원(private_owner)에 비소유자가 HTTP 200 동일 본문으로 접근함을 관측함 (독립 검토 대기)",
        )
    elif role_comp.get("idor_suspected"):
        add_finding(
            suffix="cwe639_idor_suspected",
            cwe_id="CWE-639",
            claim=str(role_comp.get("observation", "다중 사용자 동일 응답(소유권 미확인) 검토 후보")),
            method="cwe639_3way_idor_heuristic",
            redacted_summary=str(role_comp.get("results", {}))[:150],
            status=FindingStatus.SUSPECTED,
            severity="MEDIUM",
            confidence=0.55,
            remediation="해당 자원이 정상 공유 자원인지 개인 소유 자원인지 기대 권한 정책을 확정한 뒤 소유권 검증을 적용하세요.",
            reason="비인증은 차단되나 두 일반 사용자가 동일 본문을 수신함 — 소유권 근거가 없어 SUSPECTED로 보류함",
        )

    # 8-b. OPTIONS 메서드(CWE-749) 및 CORS Credentials 반사(CWE-942)
    opt = payload.get("options_audit") or {}
    if opt.get("cors_credentials_reflection"):
        add_finding(
            suffix="cwe942_cors_cred",
            cwe_id="CWE-942",
            claim="CORS 오설정: 임의 Origin 반사 + Access-Control-Allow-Credentials: true 동시 허용",
            method="cwe942_cors_preflight_check",
            redacted_summary="Origin reflected with Allow-Credentials=true",
            status=FindingStatus.OBSERVED,
            severity="HIGH",
            confidence=0.95,
            remediation="Allow-Credentials 사용 시 Origin 헤더를 그대로 반사하지 말고 신뢰 도메인 Allowlist와 정확히 일치할 때만 허용하세요.",
            reason="OPTIONS 프리플라이트에서 임의 출처 반사 + Credentials 허용을 기계적으로 관측함",
        )
    if opt.get("dangerous_methods"):
        add_finding(
            suffix="cwe749_methods",
            cwe_id="CWE-749",
            claim=f"불필요하거나 위험한 HTTP 메서드 허용 관측: {opt['dangerous_methods']}",
            method="cwe749_options_method_check",
            redacted_summary=f"allowed={opt.get('allowed_methods', [])}",
            status=FindingStatus.SUSPECTED,
            severity="MEDIUM",
            confidence=0.7,
            remediation="실제 업무에 필요 없는 TRACE/PUT/DELETE 메서드는 웹 서버 및 API 게이트웨이에서 비활성화하세요.",
            reason="OPTIONS 응답의 Allow/CORS 헤더에서 위험 메서드 허용을 관측함",
        )

    # 8-c. 응답 본문 민감정보(CWE-200) 및 스택 트레이스(CWE-209)
    for idx, bf in enumerate(payload.get("body_findings") or []):
        bcwe = str(bf.get("cwe_id", "CWE-200"))
        bkind = str(bf.get("kind", "info"))
        bsum = str(bf.get("summary", ""))
        is_trace = bkind == "stack_trace"
        add_finding(
            suffix=f"body_{bkind}_{idx}",
            cwe_id=bcwe,
            claim=bsum,
            method=f"blackbox_body_{bkind}_check",
            redacted_summary=bsum,
            status=FindingStatus.OBSERVED if is_trace else FindingStatus.SUSPECTED,
            severity="HIGH" if bkind == "bcrypt_hash" else ("MEDIUM" if is_trace else "LOW"),
            confidence=0.9 if is_trace else 0.75,
            remediation="응답 본문에서 비밀번호 해시·내부 IP·스택 트레이스를 제거하고 최소한의 공개 필드만 직렬화(DTO)하세요.",
            reason=f"응답 본문에서 {bkind} 패턴을 관측함",
        )

    # 9~10. 블랙박스 프론트엔드 JS 정적 패턴 (CWE-79 DOM XSS / CWE-798 시크릿 / CWE-1104 구버전 라이브러리)
    for idx, jf in enumerate(payload.get("js_findings") or []):
        jcwe = str(jf.get("cwe_id", "CWE-79"))
        jpat = str(jf.get("pattern", "unknown"))
        jred = str(jf.get("redacted_match", ""))
        if jcwe == "CWE-798":
            add_finding(
                suffix=f"js_secret_{idx}",
                cwe_id="CWE-798",
                claim=f"프론트엔드 JS 번들에서 하드코딩 시크릿 패턴({jpat}) 탐지",
                method="blackbox_js_secret_check",
                redacted_summary=jred,
                status=FindingStatus.SUSPECTED,
                severity="HIGH",
                confidence=0.8,
                remediation="프론트엔드 번들에 포함된 API 키/비밀키를 즉시 폐기·회전하고 서버 측 환경변수로 이전하세요.",
                reason="동일 출처 프론트엔드 JS 파일에서 비밀키 패턴을 관측함(마스킹 기록)",
            )
        elif jcwe == "CWE-1104":
            add_finding(
                suffix=f"js_eol_{idx}",
                cwe_id="CWE-1104",
                claim=f"프론트엔드 JS 번들에서 지원 종료(EOL) 구버전 라이브러리({jpat}) 탐지",
                method="blackbox_js_eol_check",
                redacted_summary=jred,
                status=FindingStatus.SUSPECTED,
                severity="MEDIUM",
                confidence=0.8,
                remediation="지원 종료된 프론트엔드 라이브러리를 보안 패치가 유지되는 최신 LTS 버전으로 업그레이드하세요.",
                reason="동일 출처 프론트엔드 JS 번들에서 구버전(EOL) 라이브러리 시그니처를 관측함",
            )
        else:
            add_finding(
                suffix=f"js_domxss_{idx}",
                cwe_id="CWE-79",
                claim=f"프론트엔드 JS 번들에서 DOM XSS 위험 싱크({jpat}) 사용 관측",
                method="blackbox_js_domxss_check",
                redacted_summary=jred,
                status=FindingStatus.SUSPECTED,
                severity="MEDIUM",
                confidence=0.65,
                remediation="사용자 입력이 위험 DOM 싱크로 흐르지 않도록 검증·새니타이징(DOMPurify 등) 및 엄격한 CSP를 적용하세요.",
                reason="프론트엔드 JS 번들 내 비안전 DOM API 호출 관측 — 사용자 입력 도달 여부 검토 필요",
            )

    # 11. CWE-434: 파일 업로드 입력(<input type="file">) 정확 분리 (CWE-22 오분류 방지)
    file_upload_inputs: list[dict[str, str]] = []
    for form in forms:
        for inp in form.get("inputs") or []:
            if str(inp.get("type", "")).lower() == "file":
                file_upload_inputs.append(
                    {
                        "action": str(form.get("action", url)),
                        "name": str(inp.get("name", "file")),
                        "accept": str(inp.get("accept", "")),
                    }
                )
    if file_upload_inputs:
        first = file_upload_inputs[0]
        accept_info = first["accept"] or "미지정"
        add_finding(
            suffix="cwe434_upload",
            cwe_id="CWE-434",
            claim=f"파일 업로드 입력(<input type='file'>) 식별 (accept={accept_info}, 서버 측 검증 필수)",
            method="blackbox_file_upload_check",
            redacted_summary=f"action={first['action']}, name={first['name']}, accept={accept_info}",
            status=FindingStatus.SUSPECTED,
            severity="MEDIUM",
            confidence=0.75,
            remediation=(
                "클라이언트 accept 속성에 의존하지 말고 서버 측에서 허용 확장자 Allowlist, "
                "Magic Bytes(MIME 실제 내용) 검사, 파일명 UUID 치환 및 웹 루트 외부 비실행 저장을 강제하세요."
            ),
            reason="HTML 폼에 <input type='file'> 업로드 필드가 존재하여 CWE-434 우선 검토 대상으로 분류함",
        )

    # 12. 블랙박스 위험 파라미터 표면 자동 매핑 (파일 업로드 필드는 제외해 CWE-22 오분류 방지)
    parsed_url = urlparse(url)
    observed_params: set[str] = {k.lower() for k in parse_qs(parsed_url.query).keys()}
    for form in forms:
        for inp in form.get("inputs") or []:
            if str(inp.get("type", "")).lower() == "file":
                continue
            name = str(inp.get("name", "")).strip().lower()
            if name:
                observed_params.add(name)

    for cwe_id, label, hint_names, remediation in PARAM_RISK_MAP:
        matched = sorted(observed_params & hint_names)
        if matched:
            add_finding(
                suffix=f"param_{cwe_id.lower().replace('-', '')}",
                cwe_id=cwe_id,
                claim=f"{label}: 파라미터 {matched} 식별 (블랙박스 수동 검증 우선 대상)",
                method="blackbox_param_surface_map",
                redacted_summary=f"url={parsed_url.path}, matched_params={matched}",
                status=FindingStatus.SUSPECTED,
                severity="MEDIUM",
                confidence=0.55,
                remediation=remediation,
                reason="블랙박스 수집 파라미터명이 고위험 입력 표면 패턴과 일치하여 SUSPECTED 후보로 분류함",
            )

    return evidences, findings

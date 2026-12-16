from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlparse


SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

# 프론트엔드 JS 번들에서 일반적인 API 경로 및 SPA 라우터(path:"...") 정의 추출 패턴
JS_API_ROUTE_PATTERN = re.compile(
    r"""["'](/(?:api|rest|v[0-9]+)/[a-zA-Z0-9_\-/{}:.?=&]+)["']"""
)
JS_SPA_PATH_PATTERN = re.compile(
    r"""\bpath\s*:\s*["']([a-zA-Z][a-zA-Z0-9_\-/]{1,40})["']"""
)
STATIC_EXTS = (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".map")

# 블랙박스 프론트엔드 JS 정적 보안 패턴 (DOM XSS 싱크, 시크릿, 구버전 EOL 라이브러리)
JS_DOM_XSS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("bypassSecurityTrustHtml", re.compile(r"\bbypassSecurityTrustHtml\s*\(")),
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("document.write", re.compile(r"\bdocument\.write\s*\(")),
    ("eval_call", re.compile(r"(?<![.\w])eval\s*\(")),
)
JS_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
JS_EOL_LIB_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jQuery_EOL", re.compile(r"jquery[-/.v\s]+([12]\.\d+\.\d+)", re.IGNORECASE)),
    ("AngularJS_1x_EOL", re.compile(r"angular(?:\.min)?\.js[^\n]{0,40}(1\.\d+\.\d+)", re.IGNORECASE)),
    ("Bootstrap_3x_EOL", re.compile(r"bootstrap[-/.v\s]+(3\.\d+\.\d+)", re.IGNORECASE)),
    ("Lodash_3x_EOL", re.compile(r"lodash[-/.v\s]+(3\.\d+\.\d+)", re.IGNORECASE)),
)

# 응답 본문 민감정보(비밀번호 해시/내부 IP) 및 스택 트레이스 탐지 패턴
BODY_BCRYPT_RE = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")
BODY_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
BODY_STACKTRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|java\.lang\.[A-Za-z]+Exception|at Object\.<anonymous>|Fatal error:.*on line \d+)"
)


def find_missing_security_headers(lower_headers: dict[str, str]) -> list[str]:
    return [h for h in SECURITY_HEADERS if h not in lower_headers]


# Google CSP Evaluator / OWASP CSP Cheat Sheet 기준 범용 취약 CSP 지시어 및 우회 가능 공개 호스트
CSP_WEAK_TOKENS = ("'unsafe-inline'", "'unsafe-eval'", "*", "http:", "data:", "blob:")
CSP_BYPASS_HOST_PATTERNS = (
    "pastebin.com",
    "hastebin.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "googleapis.com",
    "cdnjs.cloudflare.com",
)


def analyze_csp_header(csp_value: str) -> list[str]:
    """Content-Security-Policy 헤더를 파싱해 범용 XSS 우회 위험(약한 지시어/스킴 누락/공개 호스팅)을 탐지."""
    if not csp_value or not csp_value.strip():
        return []
    directives: dict[str, list[str]] = {}
    for part in csp_value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]

    issues: list[str] = []
    script_tokens = directives.get("script-src") or directives.get("default-src") or []
    for weak in CSP_WEAK_TOKENS:
        if weak in script_tokens:
            issues.append(f"약한 지시어 {weak} 허용")

    for tok in script_tokens:
        if tok.startswith("'") or tok in ("*", "https:", "http:", "data:", "blob:"):
            continue
        if any(host in tok for host in CSP_BYPASS_HOST_PATTERNS):
            issues.append(f"사용자 업로드/JSONP 우회 가능 호스트({tok}) 허용")
        elif "." in tok and not tok.startswith("https://"):
            issues.append(f"스킴(https://) 미지정 외부 호스트({tok}) 허용")

    if "default-src" not in directives and "object-src" not in directives:
        issues.append("default-src 및 object-src 폴백 지시어 누락")

    return sorted(set(issues))


def parse_robots_txt(base_url: str, text: str) -> list[str]:
    """robots.txt의 Allow/Disallow/Sitemap 지시어에서 유효한 경로 URL 목록 추출."""
    urls: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, value = line.split(":", 1)
        directive = directive.strip().lower()
        value = value.strip()
        if not value:
            continue
        if directive in ("disallow", "allow") and value.startswith("/") and "*" not in value:
            urls.add(urljoin(base_url, value))
        elif directive == "sitemap" and value.startswith(("http://", "https://")):
            urls.add(value)
    return sorted(urls)


def parse_sitemap_xml(xml_text: str) -> list[str]:
    return sorted(set(re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", xml_text, re.IGNORECASE)))


def parse_openapi_json(origin: str, json_text: str) -> list[str]:
    try:
        data = json.loads(json_text)
    except Exception:
        return []
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return []
    urls: set[str] = set()
    for path_key in paths:
        if isinstance(path_key, str) and path_key.startswith("/") and "{" not in path_key:
            urls.add(urljoin(origin, path_key))
    return sorted(urls)


def extract_routes_from_js(
    base_url: str, js_text: str, use_hash_routing: bool = False
) -> list[str]:
    """JS 번들 텍스트에서 API 경로(/api, /rest)와 SPA 라우터 경로(path:'...') 추출."""
    discovered: set[str] = set()
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for match in JS_API_ROUTE_PATTERN.findall(js_text):
        if "{" in match or ":" in match or match.lower().endswith(STATIC_EXTS):
            continue
        discovered.add(urljoin(origin, match))

    for match in JS_SPA_PATH_PATTERN.findall(js_text):
        if ":" in match or "*" in match or match.lower().endswith(STATIC_EXTS):
            continue
        clean = match.lstrip("/")
        if use_hash_routing:
            discovered.add(f"{origin}/#/{clean}")
        else:
            discovered.add(f"{origin}/{clean}")

    return sorted(discovered)


def scan_response_body(url: str, raw_body: str) -> list[dict[str, str]]:
    """응답 본문에서 비밀번호 해시, 내부 IP, 스택 트레이스를 비파괴적으로 탐지(민감값 마스킹)."""
    findings: list[dict[str, str]] = []
    if BODY_BCRYPT_RE.search(raw_body):
        findings.append(
            {
                "cwe_id": "CWE-200",
                "kind": "bcrypt_hash",
                "summary": f"응답 본문에서 bcrypt 비밀번호 해시 패턴($2*$) 탐지 (값 마스킹됨) @ {urlparse(url).path}",
            }
        )
    ip_match = BODY_PRIVATE_IP_RE.search(raw_body)
    if ip_match:
        ip_val = ip_match.group(0)
        masked_ip = ".".join(ip_val.split(".")[:2]) + ".x.x"
        findings.append(
            {
                "cwe_id": "CWE-200",
                "kind": "internal_ip",
                "summary": f"응답 본문에서 내부 사설 IP({masked_ip}) 노출 관측 @ {urlparse(url).path}",
            }
        )
    st_match = BODY_STACKTRACE_RE.search(raw_body)
    if st_match:
        findings.append(
            {
                "cwe_id": "CWE-209",
                "kind": "stack_trace",
                "summary": f"응답 본문에서 서버 스택 트레이스('{st_match.group(0)[:50]}') 노출 @ {urlparse(url).path}",
            }
        )
    return findings


def _strip_js_comments(js_text: str) -> str:
    """JS 블록 주석(/* ... */)과 단일 행 주석(// ...)을 제거(URL 스킴 https:// 보존)."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", js_text)
    return re.sub(r"(?<!:)//[^\n]*", "", no_block)


def analyze_js_security_patterns(script_url: str, js_text: str) -> list[dict[str, str]]:
    """블랙박스 프론트엔드 JS 번들에서 DOM XSS 싱크, 하드코딩 시크릿, 구버전(EOL) 라이브러리 탐지."""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    active_code = _strip_js_comments(js_text)

    for name, pattern in JS_DOM_XSS_PATTERNS:
        if pattern.search(active_code):
            key = ("CWE-79", name)
            if key not in seen:
                seen.add(key)
                findings.append(
                    {
                        "cwe_id": "CWE-79",
                        "pattern": name,
                        "script_url": script_url,
                        "redacted_match": f"DOM sink '{name}' detected in {urlparse(script_url).path}",
                    }
                )

    for name, pattern in JS_SECRET_PATTERNS:
        match = pattern.search(active_code)
        if match:
            key = ("CWE-798", name)
            if key not in seen:
                seen.add(key)
                raw_val = match.group(0)
                masked = f"{raw_val[:4]}***REDACTED***" if len(raw_val) > 6 else "***REDACTED***"
                findings.append(
                    {
                        "cwe_id": "CWE-798",
                        "pattern": name,
                        "script_url": script_url,
                        "redacted_match": f"Secret pattern '{name}' ({masked}) in {urlparse(script_url).path}",
                    }
                )

    for name, pattern in JS_EOL_LIB_PATTERNS:
        match = pattern.search(js_text)
        if match:
            ver = match.group(1)
            key = ("CWE-1104", f"{name}:{ver}")
            if key not in seen:
                seen.add(key)
                findings.append(
                    {
                        "cwe_id": "CWE-1104",
                        "pattern": f"{name} ({ver})",
                        "script_url": script_url,
                        "redacted_match": f"Outdated library {name} v{ver} in {urlparse(script_url).path}",
                    }
                )

    return findings

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from pydantic import BaseModel, Field

from vsai.core.guardrail import Guardrail
from vsai.core.scanners import (
    SECURITY_HEADERS,
    analyze_js_security_patterns,
    extract_routes_from_js,
    find_missing_security_headers,
    parse_openapi_json,
    parse_robots_txt,
    parse_sitemap_xml,
    scan_response_body,
)


class PageSnapshot(BaseModel):
    """웹 페이지 또는 HAR 엔트리에서 추출한 구조화된 상태 정보."""

    url: str
    method: str = "GET"
    status_code: int
    title: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    missing_security_headers: list[str] = Field(default_factory=list)
    links: list[str] = Field(default_factory=list)
    forms: list[dict[str, Any]] = Field(default_factory=list)
    scripts: list[str] = Field(default_factory=list)
    js_findings: list[dict[str, str]] = Field(default_factory=list)
    body_findings: list[dict[str, str]] = Field(default_factory=list)
    options_audit: dict[str, Any] = Field(default_factory=dict)
    text_excerpt: str = ""
    body_hash: str = ""
    is_soft_404: bool = False


class WebIngestor:
    """Guardrail을 통과한 읽기 전용 HTTP/SPA 수집기 및 HAR 파서 (브라우저 재사용 + JS 캐싱 지원)."""

    # 하위 호환성을 위한 정적 메서드 위임 (실제 구현은 vsai/core/scanners.py)
    _parse_robots_txt = staticmethod(parse_robots_txt)
    _parse_sitemap_xml = staticmethod(parse_sitemap_xml)
    _parse_openapi_json = staticmethod(parse_openapi_json)
    _find_missing_headers = staticmethod(find_missing_security_headers)
    extract_routes_from_js = staticmethod(extract_routes_from_js)
    scan_response_body = staticmethod(scan_response_body)
    analyze_js_security_patterns = staticmethod(analyze_js_security_patterns)

    def __init__(self, guardrail: Guardrail) -> None:
        self.guardrail = guardrail
        self._soft_404_hashes: set[str] = set()
        self._script_cache: dict[str, tuple[list[str], list[dict[str, str]]]] = {}
        self._pw_manager: Any = None
        self._pw_browser: Any = None
        self._pw_context: Any = None
        self._pw_cookie_sig: str = ""
        # 실제 송신 HTTP 요청 수 및 브라우저 계측 카운터 (페이지 방문 수·재생 수와 분리)
        self.http_tx_counts: dict[str, int] = {
            "httpx_requests_sent": 0,
            "soft404_http_sent": 0,
            "metadata_http_sent": 0,
            "page_get_http_sent": 0,
            "redirect_hop_http_sent": 0,
            "js_bundle_http_sent": 0,
            "browser_page_navigations": 0,
            "browser_observed_xhr_fetch": 0,
        }

    async def close_browser(self) -> None:
        """열려 있는 Playwright 브라우저 인스턴스를 안전하게 종료."""
        if self._pw_context is not None:
            await self._pw_context.close()
            self._pw_context = None
        if self._pw_browser is not None:
            await self._pw_browser.close()
            self._pw_browser = None
        if self._pw_manager is not None:
            await self._pw_manager.stop()
            self._pw_manager = None
        self._pw_cookie_sig = ""

    @staticmethod
    def _hash_text(text: str) -> str:
        normalized = " ".join(text.split())
        return hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()

    async def calibrate_soft_404(self, base_url: str) -> bool:
        """존재하지 않는 임의 경로를 1회 조회해 SPA Fallback / Soft 404 기준 해시를 측정."""
        parsed = urlparse(base_url)
        probe_url = f"{parsed.scheme}://{parsed.netloc}/__vsai_probe_{uuid.uuid4().hex[:10]}"
        try:
            await self.guardrail.acquire(probe_url)
            async with httpx.AsyncClient(
                timeout=self.guardrail.config.timeout_seconds,
                verify=self.guardrail.config.verify_ssl,
                proxy=self.guardrail.config.proxy_url,
                follow_redirects=False,
            ) as client:
                res = await self._safe_get(client, probe_url, category="soft404")
            self.guardrail.record_audit("SOFT404_CALIBRATE", probe_url, status_code=res.status_code)
            if res.status_code == 200 and res.text:
                self._soft_404_hashes.add(self._hash_text(res.text))
                return True
        except Exception:
            pass
        return False

    def check_soft_404(self, snapshot: PageSnapshot) -> bool:
        """루트(/) 및 해시 라우트(#/...)가 아닌 일반 경로가 Soft 404 기준 해시와 일치하는지 판정."""
        parsed = urlparse(snapshot.url)
        if parsed.path in ("", "/") or parsed.fragment.startswith("/"):
            return False
        if snapshot.status_code == 200 and snapshot.body_hash in self._soft_404_hashes:
            snapshot.is_soft_404 = True
            return True
        return False

    async def _safe_get(
        self,
        client: httpx.AsyncClient,
        url: str,
        headers: dict[str, str] | None = None,
        max_redirects: int = 5,
        category: str = "page",
    ) -> httpx.Response:
        """리다이렉트(3xx) 목적지도 Allowlist 내부인지 매 단계 검증하며 안전하게 GET 요청."""
        cat_key_map = {
            "soft404": "soft404_http_sent",
            "metadata": "metadata_http_sent",
            "page": "page_get_http_sent",
            "js": "js_bundle_http_sent",
        }
        current_url = url
        res: httpx.Response | None = None
        for hop in range(max_redirects + 1):
            await self.guardrail.acquire(current_url)
            res = await client.get(current_url, headers=headers or {})
            self.http_tx_counts["httpx_requests_sent"] += 1
            if hop == 0:
                self.http_tx_counts[cat_key_map.get(category, "page_get_http_sent")] += 1
            else:
                self.http_tx_counts["redirect_hop_http_sent"] += 1
            if res.status_code in (301, 302, 303, 307, 308) and "location" in res.headers:
                next_url = urljoin(current_url, res.headers["location"])
                try:
                    self.guardrail.validate_url(next_url)
                except Exception:
                    self.guardrail.record_audit(
                        "REDIRECT_BLOCKED",
                        current_url,
                        redirect_target=next_url,
                        status_code=res.status_code,
                    )
                    return res
                current_url = next_url
                continue
            return res
        assert res is not None
        return res

    async def fetch_robots_txt(self, base_url: str) -> list[str]:
        """허용된 호스트의 /robots.txt를 조회해 사이트 구조 경로 메타데이터 추출."""
        parsed = urlparse(base_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        try:
            async with httpx.AsyncClient(
                timeout=self.guardrail.config.timeout_seconds,
                verify=self.guardrail.config.verify_ssl,
                proxy=self.guardrail.config.proxy_url,
                follow_redirects=False,
            ) as client:
                res = await self._safe_get(client, robots_url, category="metadata")
            self.guardrail.record_audit("FETCH_ROBOTS", robots_url, status_code=res.status_code)
            return parse_robots_txt(robots_url, res.text) if res.status_code == 200 else []
        except Exception:
            return []

    async def fetch_standard_metadata(self, base_url: str) -> list[str]:
        """표준 관례 경로(/robots.txt, /sitemap.xml, /swagger.json, /openapi.json 등) 자동 확인."""
        discovered: set[str] = set(await self.fetch_robots_txt(base_url))
        parsed = urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        try:
            async with httpx.AsyncClient(
                timeout=self.guardrail.config.timeout_seconds,
                verify=self.guardrail.config.verify_ssl,
                proxy=self.guardrail.config.proxy_url,
                follow_redirects=False,
            ) as client:
                sitemap_url = f"{origin}/sitemap.xml"
                res = await self._safe_get(client, sitemap_url, category="metadata")
                self.guardrail.record_audit("FETCH_SITEMAP", sitemap_url, status_code=res.status_code)
                if res.status_code == 200 and "<loc>" in res.text.lower():
                    discovered.update(parse_sitemap_xml(res.text))

                for spec_path in ("/swagger.json", "/openapi.json", "/api-docs/swagger.json"):
                    spec_url = f"{origin}{spec_path}"
                    s_res = await self._safe_get(client, spec_url, category="metadata")
                    self.guardrail.record_audit("FETCH_OPENAPI", spec_url, status_code=s_res.status_code)
                    if s_res.status_code == 200:
                        discovered.update(parse_openapi_json(origin, s_res.text))
        except Exception:
            pass

        return sorted(discovered)

    async def fetch_url(
        self,
        url: str,
        parse_js_routes: bool = True,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> PageSnapshot:
        """단일 URL을 조회하고 HTML/헤더 구조 및 동일 출처 JS 번들의 API/SPA 경로를 파싱."""
        async with httpx.AsyncClient(
            timeout=self.guardrail.config.timeout_seconds,
            verify=self.guardrail.config.verify_ssl,
            proxy=self.guardrail.config.proxy_url,
            cookies=cookies or {},
            follow_redirects=False,
        ) as client:
            response = await self._safe_get(client, url, headers=headers)
            self.guardrail.record_audit("FETCH", str(response.url), status_code=response.status_code)
            snapshot = self._parse_html(
                url=str(response.url),
                status_code=response.status_code,
                headers=dict(response.headers),
                html=response.text,
            )

            if parse_js_routes and snapshot.scripts:
                use_hash = "#/" in url or any("#/" in lnk for lnk in snapshot.links)
                js_links, js_findings = await self._discover_routes_from_scripts(
                    client, str(response.url), snapshot.scripts[:5], use_hash_routing=use_hash
                )
                snapshot.links = sorted(set(snapshot.links) | set(js_links))[:50]
                snapshot.js_findings = (snapshot.js_findings + js_findings)[:20]

        return snapshot

    async def fetch_with_browser(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> PageSnapshot:
        """Playwright 헤드리스 브라우저(인스턴스 재사용)로 SPA 렌더링 및 XHR/Fetch 수집."""
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise RuntimeError(
                "Playwright가 설치되어 있지 않습니다. "
                "`pip install playwright && playwright install chromium` 실행 후 사용해 주세요."
            ) from exc

        await self.guardrail.acquire(url)
        captured_urls: set[str] = set()
        response_headers: dict[str, str] = {}
        status_code = 200

        parsed_base = urlparse(url)
        base_host = (parsed_base.hostname or "").lower()
        cookie_sig = json.dumps({"h": headers or {}, "c": cookies or {}}, sort_keys=True)

        if self._pw_browser is None:
            self._pw_manager = await async_playwright().start()
            self._pw_browser = await self._pw_manager.chromium.launch(headless=True)

        if self._pw_context is None or self._pw_cookie_sig != cookie_sig:
            if self._pw_context is not None:
                await self._pw_context.close()
            self._pw_context = await self._pw_browser.new_context(
                ignore_https_errors=not self.guardrail.config.verify_ssl,
                extra_http_headers=headers or {},
            )
            if cookies:
                await self._pw_context.add_cookies(
                    [
                        {
                            "name": k,
                            "value": v,
                            "url": f"{parsed_base.scheme}://{parsed_base.netloc}",
                        }
                        for k, v in cookies.items()
                    ]
                )
                if "token" in cookies:
                    token_val = json.dumps(cookies["token"])
                    await self._pw_context.add_init_script(
                        f"window.localStorage.setItem('token', {token_val});"
                    )
            self._pw_cookie_sig = cookie_sig

        page = await self._pw_context.new_page()
        try:
            def on_request(req: Any) -> None:
                req_url = req.url
                if (urlparse(req_url).hostname or "").lower() == base_host:
                    if req.resource_type in ("xhr", "fetch"):
                        self.http_tx_counts["browser_observed_xhr_fetch"] += 1
                        captured_urls.add(req_url)

            page.on("request", on_request)
            self.http_tx_counts["browser_page_navigations"] += 1
            resp = await page.goto(url, wait_until="domcontentloaded", timeout=15000)
            await page.wait_for_timeout(500)
            if resp:
                status_code = resp.status
                response_headers = await resp.all_headers()

            spa_routes = await page.evaluate(
                """() => {
                    const out = [];
                    document.querySelectorAll('[routerlink], [ng-reflect-router-link], [to], [data-href], a[href^="#/"]').forEach(el => {
                        const v = el.getAttribute('routerlink')
                            || el.getAttribute('ng-reflect-router-link')
                            || el.getAttribute('to')
                            || el.getAttribute('data-href')
                            || el.getAttribute('href');
                        if (v) out.push(v);
                    });
                    return out;
                }"""
            )
            final_url = page.url
            use_hash = "#/" in final_url or any(r.startswith("#/") for r in spa_routes)
            for route in spa_routes:
                if route.startswith("#/"):
                    captured_urls.add(f"{parsed_base.scheme}://{parsed_base.netloc}/{route}")
                elif route.startswith("/"):
                    if use_hash and not route.startswith(("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/assets/", "/static/")):
                        captured_urls.add(
                            f"{parsed_base.scheme}://{parsed_base.netloc}/#/{route.lstrip('/')}"
                        )
                    else:
                        captured_urls.add(urljoin(url, route))

            html = await page.content()
        finally:
            await page.close()

        self.guardrail.record_audit("BROWSER_FETCH", final_url, status_code=status_code)
        snapshot = self._parse_html(
            url=final_url,
            status_code=status_code,
            headers=response_headers,
            html=html,
        )
        if snapshot.scripts:
            use_hash = "#/" in final_url or any("#/" in u for u in captured_urls)
            async with httpx.AsyncClient(
                timeout=self.guardrail.config.timeout_seconds,
                verify=self.guardrail.config.verify_ssl,
                proxy=self.guardrail.config.proxy_url,
                follow_redirects=False,
            ) as client:
                js_links, js_findings = await self._discover_routes_from_scripts(
                    client, final_url, snapshot.scripts[:5], use_hash_routing=use_hash
                )
                captured_urls.update(js_links)
                snapshot.js_findings = (snapshot.js_findings + js_findings)[:20]

        snapshot.links = sorted(set(snapshot.links) | captured_urls)[:50]
        return snapshot

    async def check_options_and_cors(self, url: str) -> dict[str, Any]:
        """안전한 OPTIONS 프리플라이트 요청으로 불필요 HTTP 메서드 및 CORS Credentials 반사 점검."""
        probe_origin = "https://evil.example.invalid"
        try:
            await self.guardrail.acquire(url)
            async with httpx.AsyncClient(
                timeout=self.guardrail.config.timeout_seconds,
                verify=self.guardrail.config.verify_ssl,
                proxy=self.guardrail.config.proxy_url,
                follow_redirects=False,
            ) as client:
                res = await client.options(
                    url,
                    headers={"Origin": probe_origin, "Access-Control-Request-Method": "GET"},
                )
            self.guardrail.record_audit("OPTIONS_CHECK", url, status_code=res.status_code)
            hdrs = {k.lower(): v for k, v in res.headers.items()}
            allow_raw = hdrs.get("allow") or hdrs.get("access-control-allow-methods") or ""
            methods = sorted({m.strip().upper() for m in allow_raw.split(",") if m.strip()})
            dangerous_methods = [m for m in methods if m in ("TRACE", "PUT", "DELETE")]
            acao = hdrs.get("access-control-allow-origin", "").strip()
            acac = hdrs.get("access-control-allow-credentials", "").strip().lower() == "true"
            return {
                "status_code": res.status_code,
                "allowed_methods": methods,
                "dangerous_methods": dangerous_methods,
                "cors_credentials_reflection": acac and (acao == probe_origin),
            }
        except Exception:
            return {}

    async def _discover_routes_from_scripts(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        script_urls: list[str],
        use_hash_routing: bool = False,
    ) -> tuple[list[str], list[dict[str, str]]]:
        """동일 호스트의 JS 번들에서 API/SPA 라우트 및 보안 패턴을 캐시와 함께 추출."""
        discovered: set[str] = set()
        js_findings: list[dict[str, str]] = []
        base_host = (urlparse(base_url).hostname or "").lower()

        for script_url in script_urls:
            if (urlparse(script_url).hostname or "").lower() != base_host:
                continue
            cache_key = f"{script_url}|hash={use_hash_routing}"
            if cache_key in self._script_cache:
                cached_routes, cached_findings = self._script_cache[cache_key]
                discovered.update(cached_routes)
                js_findings.extend(cached_findings)
                continue
            try:
                res = await self._safe_get(client, script_url, category="js")
                if res.status_code != 200:
                    continue
                self.guardrail.record_audit("FETCH_JS", script_url, status_code=res.status_code)
                routes = extract_routes_from_js(base_url, res.text, use_hash_routing=use_hash_routing)
                findings = analyze_js_security_patterns(script_url, res.text)
                self._script_cache[cache_key] = (routes, findings)
                discovered.update(routes)
                js_findings.extend(findings)
            except Exception:
                continue

        return sorted(discovered), js_findings

    def load_har(self, har_path: str | Path) -> list[PageSnapshot]:
        """프록시/브라우저에서 내보낸 HAR 파일을 읽어 PageSnapshot 목록으로 변환."""
        data = json.loads(Path(har_path).read_text(encoding="utf-8"))
        entries = data.get("log", {}).get("entries", [])
        snapshots: list[PageSnapshot] = []

        for entry in entries:
            req = entry.get("request", {})
            res = entry.get("response", {})
            url = req.get("url", "")
            if not url:
                continue
            headers = {
                h["name"].lower(): h["value"]
                for h in res.get("headers", [])
                if "name" in h and "value" in h
            }
            content_text = res.get("content", {}).get("text", "") or ""
            mime = res.get("content", {}).get("mimeType", "")
            if "html" in mime.lower():
                snap = self._parse_html(
                    url=url,
                    status_code=int(res.get("status", 0)),
                    headers=headers,
                    html=content_text,
                    method=req.get("method", "GET"),
                )
            else:
                snap = PageSnapshot(
                    url=url,
                    method=req.get("method", "GET"),
                    status_code=int(res.get("status", 0)),
                    headers=headers,
                    missing_security_headers=find_missing_security_headers(headers),
                    body_findings=scan_response_body(url, content_text),
                    text_excerpt=content_text[:500],
                    body_hash=self._hash_text(content_text),
                )
            snapshots.append(snap)

        self.guardrail.record_audit("LOAD_HAR", str(har_path), count=len(snapshots))
        return snapshots

    def _parse_html(
        self,
        url: str,
        status_code: int,
        headers: dict[str, str],
        html: str,
        method: str = "GET",
    ) -> PageSnapshot:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        soup = BeautifulSoup(html, "html.parser")

        title = soup.title.string.strip() if soup.title and soup.title.string else ""
        links = sorted(
            {
                urljoin(url, a["href"])
                for a in soup.find_all("a", href=True)
                if a["href"]
                and not a["href"].startswith("javascript:")
                and (not a["href"].startswith("#") or a["href"].startswith("#/"))
            }
        )
        scripts = sorted({urljoin(url, s["src"]) for s in soup.find_all("script", src=True)})
        inline_js_findings: list[dict[str, str]] = []
        for s_tag in soup.find_all("script"):
            if not s_tag.get("src") and s_tag.string:
                inline_js_findings.extend(analyze_js_security_patterns(url, s_tag.string))

        forms: list[dict[str, Any]] = []
        for form in soup.find_all("form"):
            inputs = [
                {
                    "name": inp.get("name", ""),
                    "type": (inp.get("type") or "text").lower(),
                    "accept": inp.get("accept", ""),
                }
                for inp in form.find_all(["input", "textarea", "select"])
            ]
            forms.append(
                {
                    "action": urljoin(url, form.get("action", "")),
                    "method": (form.get("method") or "GET").upper(),
                    "inputs": inputs,
                }
            )

        text_excerpt = " ".join(soup.get_text(" ", strip=True).split())[:1000]
        return PageSnapshot(
            url=url,
            method=method,
            status_code=status_code,
            title=title,
            headers=lower_headers,
            missing_security_headers=find_missing_security_headers(lower_headers),
            links=links[:50],
            forms=forms[:20],
            scripts=scripts[:30],
            js_findings=inline_js_findings[:20],
            body_findings=scan_response_body(url, html),
            text_excerpt=text_excerpt,
            body_hash=self._hash_text(html),
        )

"""VSAI v4.3 브라우저 비종속 관측 수집기 (httpx / Playwright CDP -> NormalizedObservationBundle).

특정 웹 사이트·특정 사용자 이름·특정 업무 순서에 의존하지 않고,
승인된 로컬 환경의 정상 업무 HTTP·브라우저 관측을 공통 중첩 불변·강제 비식별화 모델로 정규화한다.

관측 주체(actor_role_id) vs 최초 배정 주체(assigned_actor_role_id) 의미 분리 (P0-1):
- `assigned_actor_role_id`: 실험/워크플로 시작 시 배정된 사용자(참고 메타데이터).
- `actor_role_id`: 해당 HTTP 요청 발신 시점 또는 UI 화면 시점에 실제 관측된 세션 주체.
  - 로그인 전·로그아웃 이후·HTTP 401 응답: `anonymous`
  - `POST /api/auth/login` 요청 자체: 발신 시점의 기존 주체(미인증 시 `anonymous`),
    응답(200)에서 실제 인증 사용자 식별자를 추출해 이후 요청·화면에 반영(추출 불가 시 `UNKNOWN`)
  - `GET /api/auth/me` 응답(200): 실제 세션 사용자 식별자로 현재 관측 주체를 동기화(추출 불가 시 `UNKNOWN`)
  - `POST /api/auth/logout` 요청 자체: 발신 시점의 기존 인증 주체, 응답(200) 이후 `anonymous`로 전이
  - 확인 불가 시: `UNKNOWN` (최초 배정 사용자로 추측·대체 금지)
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

import httpx

from vsai.web.observation_model import (
    AuthSessionState,
    BrowserApiCounts,
    BrowserHealthCounts,
    BrowserStorageCounts,
    CookieSecurityFlags,
    NetworkInitiatorKind,
    NormalizedApplicationState,
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    ObservationCollectorAdapter,
)

RECOMMENDED_SECURITY_HEADERS: tuple[str, ...] = (
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "content-security-policy",
)


def parse_set_cookie_flags(set_cookie_headers: list[str] | tuple[str, ...]) -> tuple[CookieSecurityFlags, ...]:
    """Set-Cookie 헤더에서 쿠키 값은 폐기하고 쿠키 이름과 보안 속성만 추출한다."""
    parsed: list[CookieSecurityFlags] = []
    for raw in set_cookie_headers:
        parts = [p.strip() for p in str(raw).split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        http_only = False
        secure = False
        same_site: str = "Missing"
        path = "/"
        for attr in parts[1:]:
            low = attr.lower()
            if low == "httponly":
                http_only = True
            elif low == "secure":
                secure = True
            elif low.startswith("samesite="):
                val = attr.split("=", 1)[1].strip().capitalize()
                if val in ("Strict", "Lax", "None"):
                    same_site = val
            elif low.startswith("path="):
                path = attr.split("=", 1)[1].strip() or "/"
        parsed.append(
            CookieSecurityFlags(
                cookie_name=name,
                http_only=http_only,
                secure=secure,
                same_site=same_site,  # type: ignore[arg-type]
                path=path,
            )
        )
    return tuple(parsed)


def compute_json_structure_hash(payload: Any) -> str:
    """JSON 응답 본문의 값 대신 키·타입 구조만의 결정론적 SHA-256 해시를 계산한다."""

    def _shape(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {str(k): _shape(obj[k]) for k in sorted(obj.keys())}
        if isinstance(obj, list):
            if not obj:
                return []
            return [_shape(obj[0])]
        return type(obj).__name__

    canonical = json.dumps(_shape(payload), ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def extract_observed_actor_from_auth_payload(payload: Any) -> str | None:
    """인증 API 응답 JSON에서 비민감 사용자 식별자만 일반화된 구조로 추출한다(없으면 None)."""
    if not isinstance(payload, dict):
        return None
    if payload.get("authenticated") is False:
        return "anonymous"
    user_obj = payload.get("user")
    if isinstance(user_obj, dict):
        for key in ("role_id", "actor_role_id", "username", "user_id", "id"):
            val = user_obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for key in ("role_id", "actor_role_id", "username", "user_id"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _extract_synthetic_resource_ids(payload: Any) -> tuple[str, ...]:
    found: set[str] = set()

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            val = obj.get("synthetic_resource_id")
            if isinstance(val, str) and val:
                found.add(val)
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(payload)
    return tuple(sorted(found))


def _canonicalize_path(url: str) -> tuple[str, tuple[str, ...]]:
    sp = urlsplit(url)
    path = sp.path or "/"
    qnames = tuple(sorted({k for k, _ in parse_qsl(sp.query, keep_blank_values=True)}))
    return path, qnames


def _extract_security_headers(headers: dict[str, str]) -> tuple[dict[str, str], tuple[str, ...]]:
    lower_map = {str(k).lower(): str(v) for k, v in headers.items()}
    present = {h: lower_map[h] for h in RECOMMENDED_SECURITY_HEADERS if h in lower_map}
    missing = tuple(h for h in RECOMMENDED_SECURITY_HEADERS if h not in lower_map)
    return present, missing


def _resolve_request_and_next_actor(
    *,
    canonical_path: str,
    status_code: int,
    parsed_json: Any,
    current_actor: str,
) -> tuple[str, str]:
    """요청 시점 관측 주체와 응답 이후 갱신될 관측 주체를 일반 규칙으로 계산한다(P0-1).

    - 로그인 전/로그아웃 후/401: `anonymous`
    - `/api/auth/login` (200): 요청 자체는 발신 시점 주체(미인증이면 `anonymous`),
      응답 이후 주체는 응답 JSON의 실제 인증 주체(확인 불가 시 `UNKNOWN`)
    - `/api/auth/me` (200): 응답 JSON의 실제 인증 주체로 요청·이후 주체 모두 확정(확인 불가 시 `UNKNOWN`)
    - `/api/auth/logout` (200): 요청 자체는 발신 시점 주체, 응답 이후 주체는 `anonymous`
    """
    low_path = canonical_path.lower()
    if status_code == 401:
        return "anonymous", "anonymous"

    if low_path.endswith("/auth/login") and status_code in (200, 201):
        extracted = extract_observed_actor_from_auth_payload(parsed_json)
        next_actor = extracted if extracted and extracted != "anonymous" else "UNKNOWN"
        req_actor = current_actor if current_actor != "UNKNOWN" else "anonymous"
        return req_actor, next_actor

    if low_path.endswith("/auth/me") and status_code == 200:
        extracted = extract_observed_actor_from_auth_payload(parsed_json)
        confirmed = extracted if extracted else "UNKNOWN"
        return confirmed, confirmed

    if low_path.endswith("/auth/logout") and status_code in (200, 204):
        req_actor = current_actor
        return req_actor, "anonymous"

    return current_actor, current_actor


class HttpxObservationCollector(ObservationCollectorAdapter):
    """httpx 기반 브라우저 비종속 관측 수집기 (실제 HTTP 요청/응답 정규화)."""

    collector_kind = "httpx_client"

    def __init__(
        self,
        *,
        client: httpx.Client | None = None,
        workflow_steps: list[dict[str, Any]] | None = None,
        target_app_version: str = "UNKNOWN",
    ) -> None:
        self._external_client = client
        self._workflow_steps = workflow_steps or []
        self._target_app_version = target_app_version

    def record_response(
        self,
        *,
        response: httpx.Response,
        actor_role_id: str,
        assigned_actor_role_id: str | None = None,
        initiator: NetworkInitiatorKind = "api_client",
        body_field_names: tuple[str, ...] = (),
        latency_ms: float = 0.0,
        origin_netloc: str | None = None,
    ) -> NormalizedNetworkEvent:
        req = response.request
        raw_url = str(req.url)
        final_url = str(response.url)
        canonical_path, qnames = _canonicalize_path(raw_url)
        history_codes = [h.status_code for h in response.history]
        first_status = history_codes[0] if history_codes else response.status_code
        redirect_chain = tuple(str(h.url) for h in response.history)

        resp_headers = dict(response.headers)
        sec_present, sec_missing = _extract_security_headers(resp_headers)
        set_cookies = response.headers.get_list("set-cookie")
        cookie_flags = parse_set_cookie_flags(set_cookies)

        ctype = resp_headers.get("content-type", "")
        struct_hash: str | None = None
        res_ids: tuple[str, ...] = ()
        if "application/json" in ctype.lower():
            try:
                parsed = response.json()
                struct_hash = compute_json_structure_hash(parsed)
                res_ids = _extract_synthetic_resource_ids(parsed)
            except Exception:
                pass

        req_netloc = urlsplit(raw_url).netloc
        same_origin = (origin_netloc is None) or (req_netloc == origin_netloc)

        return NormalizedNetworkEvent(
            event_id=f"net-httpx-{uuid.uuid4().hex[:10]}",
            collector_kind="httpx_client",
            initiator=initiator,
            request=NormalizedHttpRequest(
                request_id=req.headers.get("x-request-id"),
                method=req.method.upper(),
                raw_url=raw_url,
                canonical_path=canonical_path,
                query_param_names=qnames,
                redacted_headers=dict(req.headers),
                content_type=req.headers.get("content-type"),
                body_field_names=body_field_names,
                actor_role_id=actor_role_id,
                assigned_actor_role_id=assigned_actor_role_id,
            ),
            response=NormalizedHttpResponse(
                first_status_code=first_status,
                final_status_code=response.status_code,
                redirect_chain=redirect_chain,
                final_url=final_url,
                content_type=ctype,
                body_size_bytes=len(response.content),
                structural_schema_hash=struct_hash,
                observed_resource_ids=res_ids,
                security_headers=sec_present,
                missing_security_headers=sec_missing,
                set_cookie_flags=cookie_flags,
                response_request_id=response.headers.get("x-request-id"),
            ),
            latency_ms=round(latency_ms, 3),
            same_origin=same_origin,
            tls_protocol="https" if urlsplit(final_url).scheme == "https" else None,
        )

    def collect(
        self,
        *,
        target_app_id: str,
        actor_role_id: str,
        entry_url: str,
        max_steps: int = 20,
    ) -> NormalizedObservationBundle:
        own_client = self._external_client is None
        client = self._external_client or httpx.Client(follow_redirects=True, timeout=5.0)
        origin_netloc = urlsplit(entry_url).netloc
        events: list[NormalizedNetworkEvent] = []
        app_states: list[NormalizedApplicationState] = []

        steps = self._workflow_steps[:max_steps] if self._workflow_steps else [
            {"method": "GET", "url": entry_url, "actor_role_id": actor_role_id}
        ]
        # 세션 기반 관측 주체 추적: 쿠키가 없으면 미인증(anonymous)으로 시작, 응답으로 실제 인증 주체 갱신
        current_observed_actor = "anonymous" if len(client.cookies) == 0 else "UNKNOWN"

        try:
            for step in steps:
                method = str(step.get("method", "GET")).upper()
                url = str(step.get("url", entry_url))
                step_assigned = str(step.get("assigned_actor_role_id", actor_role_id))
                json_body = step.get("json")
                headers = dict(step.get("headers") or {})
                if "X-Request-Id" not in headers and "x-request-id" not in headers:
                    headers["X-Request-Id"] = f"vsai-hx-{uuid.uuid4().hex[:10]}"
                body_fields = tuple(sorted(json_body.keys())) if isinstance(json_body, dict) else ()

                t0 = time.perf_counter()
                resp = client.request(method, url, json=json_body, headers=headers)
                dt_ms = (time.perf_counter() - t0) * 1000.0

                parsed_json: Any = None
                if "application/json" in resp.headers.get("content-type", "").lower():
                    try:
                        parsed_json = resp.json()
                    except Exception:
                        parsed_json = None

                canonical_path, _ = _canonicalize_path(str(resp.request.url))
                req_actor, next_actor = _resolve_request_and_next_actor(
                    canonical_path=canonical_path,
                    status_code=resp.status_code,
                    parsed_json=parsed_json,
                    current_actor=current_observed_actor,
                )
                current_observed_actor = next_actor

                ev = self.record_response(
                    response=resp,
                    actor_role_id=req_actor,
                    assigned_actor_role_id=step_assigned,
                    initiator=step.get("initiator", "api_client"),
                    body_field_names=body_fields,
                    latency_ms=dt_ms,
                    origin_netloc=origin_netloc,
                )
                events.append(ev)

                auth_state: AuthSessionState = "unknown"
                basis = f"{method} {ev.request.canonical_path} -> HTTP {resp.status_code}"
                if current_observed_actor == "anonymous":
                    auth_state = "anonymous"
                elif current_observed_actor != "UNKNOWN":
                    auth_state = "authenticated"

                app_states.append(
                    NormalizedApplicationState(
                        route_path=ev.request.canonical_path,
                        actor_role_id=current_observed_actor,
                        assigned_actor_role_id=step_assigned,
                        auth_state=auth_state,
                        auth_state_basis=basis,
                        visible_api_endpoints=(ev.request.canonical_path,) if ev.request.canonical_path.startswith("/api/") else (),
                        cookie_flags=ev.response.set_cookie_flags,
                    )
                )
        finally:
            if own_client:
                client.close()

        return NormalizedObservationBundle(
            bundle_id=f"obs-httpx-{uuid.uuid4().hex[:10]}",
            target_app_id=target_app_id,
            target_app_version=self._target_app_version,
            collector_kind="httpx_client",
            collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            network_events=tuple(events),
            application_states=tuple(app_states),
            unmeasured_cost_notes=("client_js_execution_not_applicable_for_httpx_collector",),
        )


class _BrowserApiCounter:
    """Track request lifetimes, including attempts with no HTTP response. Never retain error text."""

    def __init__(self, entry_url: str) -> None:
        origin = urlsplit(entry_url)
        self.origin = (origin.scheme, origin.netloc)
        self.active: dict[Any, bool] = {}
        self.started = self.responses = self.before = self.after = 0

    def on_request(self, request: Any) -> None:
        url = urlsplit(request.url)
        if ((url.scheme, url.netloc) == self.origin and url.path.startswith("/api/")
                and url.path != "/api/health" and request not in self.active):
            self.active[request] = False
            self.started += 1

    def on_response(self, request: Any) -> None:
        if self.active.get(request) is False:
            self.active[request] = True
            self.responses += 1

    def on_finished(self, request: Any) -> None:
        # A finish without an observed response is an unresolved observation gap.
        if self.active.get(request) is True:
            del self.active[request]

    def on_failed(self, request: Any) -> None:
        received = self.active.pop(request, None)
        if received is True:
            self.after += 1
        elif received is False:
            self.before += 1

    def snapshot(self) -> BrowserApiCounts:
        return BrowserApiCounts(started=self.started, responses=self.responses,
                                failed_before_response=self.before, failed_after_response=self.after,
                                pending=len(self.active))


class _BrowserHealthCounter:
    """Count event types only. Never read message text, arguments or exceptions."""

    def __init__(self) -> None:
        self.warnings = 0
        self.errors = 0
        self.page_errors = 0

    def on_console(self, message: Any) -> None:
        kind = message.type
        if kind == "warning":
            self.warnings += 1
        elif kind == "error":
            self.errors += 1

    def on_page_error(self, _error: Any) -> None:
        self.page_errors += 1

    def snapshot(self) -> BrowserHealthCounts:
        return BrowserHealthCounts(
            console_warnings=self.warnings,
            console_errors=self.errors,
            uncaught_page_errors=self.page_errors,
        )


class PlaywrightObservationCollector(ObservationCollectorAdapter):
    """Playwright(Chromium) 기반 브라우저 관측 수집기 — 동일 NormalizedObservationBundle 계약 출력."""

    collector_kind = "playwright_cdp"

    def __init__(
        self,
        *,
        workflow_fn: Callable[[Any, str, Callable[[str, AuthSessionState, str], None]], None] | None = None,
        target_app_version: str = "UNKNOWN",
        headless: bool = True,
    ) -> None:
        self._workflow_fn = workflow_fn
        self._target_app_version = target_app_version
        self._headless = headless

    def collect(
        self,
        *,
        target_app_id: str,
        actor_role_id: str,
        entry_url: str,
        max_steps: int = 20,
    ) -> NormalizedObservationBundle:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright

        events: list[NormalizedNetworkEvent] = []
        app_states: list[NormalizedApplicationState] = []
        req_start_ts: dict[int, float] = {}
        observed_api_paths: set[str] = set()
        # 새 브라우저 컨텍스트는 세션 쿠키가 없으므로 미인증(anonymous)으로 시작한다.
        # 이후 실제 인증 응답(/auth/login, /auth/me, /auth/logout, 401)에서만 관측 주체를 갱신한다(P0-1).
        current_observed_actor: dict[str, str] = {"role": "anonymous"}

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=self._headless)
            context = browser.new_context()
            page = context.new_page()
            health = _BrowserHealthCounter()
            api = _BrowserApiCounter(entry_url)
            health_unavailable = False
            skipped_snapshots = 0
            try:
                page.on("console", health.on_console)
                page.on("pageerror", health.on_page_error)
            except PlaywrightError:
                # A partial listener set cannot establish zero. Workflow errors still propagate.
                health_unavailable = True

            def _on_request(req: Any) -> None:
                req_start_ts[id(req)] = time.perf_counter()
                api.on_request(req)

            def _on_failed(req: Any) -> None:
                req_start_ts.pop(id(req), None)
                api.on_failed(req)

            def _on_response(resp: Any) -> None:
                try:
                    req = resp.request
                    api.on_response(req)
                    raw_url = str(req.url)
                    final_url = str(resp.url)
                    canonical_path, qnames = _canonicalize_path(raw_url)
                    if canonical_path.startswith("/api/"):
                        observed_api_paths.add(canonical_path)

                    t0 = req_start_ts.pop(id(req), None)
                    latency_ms = ((time.perf_counter() - t0) * 1000.0) if t0 is not None else 0.0

                    rtype = str(req.resource_type or "")
                    initiator: NetworkInitiatorKind = "unknown"
                    if rtype == "document":
                        initiator = "navigation"
                    elif rtype in ("fetch", "xhr"):
                        initiator = rtype  # type: ignore[assignment]

                    req_headers = dict(req.headers)
                    resp_headers = dict(resp.headers)
                    sec_present, sec_missing = _extract_security_headers(resp_headers)

                    set_cookie_list: list[str] = []
                    for k, v in resp.headers_array():
                        if str(k).lower() == "set-cookie":
                            set_cookie_list.append(str(v))
                    cookie_flags = parse_set_cookie_flags(set_cookie_list)

                    body_fields: tuple[str, ...] = ()
                    try:
                        post_data = req.post_data
                        if post_data and "json" in str(req_headers.get("content-type", "")).lower():
                            parsed_req = json.loads(post_data)
                            if isinstance(parsed_req, dict):
                                body_fields = tuple(sorted(parsed_req.keys()))
                    except Exception:
                        pass

                    ctype = resp_headers.get("content-type", "")
                    body_size = 0
                    struct_hash: str | None = None
                    res_ids: tuple[str, ...] = ()
                    parsed_resp: Any = None
                    try:
                        raw_bytes = resp.body()
                        body_size = len(raw_bytes)
                        if "application/json" in ctype.lower() and raw_bytes:
                            parsed_resp = json.loads(raw_bytes.decode("utf-8", errors="ignore"))
                            struct_hash = compute_json_structure_hash(parsed_resp)
                            res_ids = _extract_synthetic_resource_ids(parsed_resp)
                    except Exception:
                        pass

                    req_observed_actor, next_actor = _resolve_request_and_next_actor(
                        canonical_path=canonical_path,
                        status_code=int(resp.status),
                        parsed_json=parsed_resp,
                        current_actor=current_observed_actor["role"],
                    )
                    current_observed_actor["role"] = next_actor

                    parsed_url = urlsplit(raw_url)
                    same_origin = (parsed_url.scheme, parsed_url.netloc) == api.origin
                    events.append(
                        NormalizedNetworkEvent(
                            event_id=f"net-pw-{uuid.uuid4().hex[:10]}",
                            collector_kind="playwright_cdp",
                            initiator=initiator,
                            request=NormalizedHttpRequest(
                                request_id=req_headers.get("x-request-id"),
                                method=str(req.method).upper(),
                                raw_url=raw_url,
                                canonical_path=canonical_path,
                                query_param_names=qnames,
                                redacted_headers=req_headers,
                                content_type=req_headers.get("content-type"),
                                body_field_names=body_fields,
                                actor_role_id=req_observed_actor,
                                assigned_actor_role_id=actor_role_id,
                            ),
                            response=NormalizedHttpResponse(
                                first_status_code=int(resp.status),
                                final_status_code=int(resp.status),
                                redirect_chain=(),
                                final_url=final_url,
                                content_type=ctype,
                                body_size_bytes=body_size,
                                structural_schema_hash=struct_hash,
                                observed_resource_ids=res_ids,
                                security_headers=sec_present,
                                missing_security_headers=sec_missing,
                                set_cookie_flags=cookie_flags,
                                response_request_id=resp_headers.get("x-request-id"),
                            ),
                            latency_ms=round(latency_ms, 3),
                            same_origin=same_origin,
                            tls_protocol="https" if urlsplit(final_url).scheme == "https" else None,
                        )
                    )
                except Exception:
                    pass

            page.on("request", _on_request)
            page.on("response", _on_response)
            page.on("requestfinished", api.on_finished)
            page.on("requestfailed", _on_failed)

            def _snapshot_state(step_label: str, auth_state: AuthSessionState, basis: str) -> None:
                route_path = urlsplit(page.url).path or "/"
                # Names can contain user data. Count inside the browser so neither
                # names nor values cross into Python, even before serialization.
                storage_counts = BrowserStorageCounts.model_validate(page.evaluate("""() => {
                    const size = name => {
                        try { return window[name].length; }
                        catch (error) {
                            if (error.name === 'SecurityError') return null;
                            throw error;
                        }
                    };
                    return {local: size('localStorage'), session: size('sessionStorage')};
                }"""))
                form_ids: list[str] = page.evaluate(
                    "() => Array.from(document.querySelectorAll('form')).map((f, i) => f.getAttribute('data-testid') || f.getAttribute('action') || ('form_' + i))"
                )
                ctx_cookies = context.cookies()
                ck_flags = tuple(
                    CookieSecurityFlags(
                        cookie_name=str(c.get("name", "")),
                        http_only=bool(c.get("httpOnly", False)),
                        secure=bool(c.get("secure", False)),
                        same_site=(
                            str(c.get("sameSite"))
                            if str(c.get("sameSite")) in ("Strict", "Lax", "None")
                            else "Missing"
                        ),  # type: ignore[arg-type]
                        path=str(c.get("path", "/")),
                    )
                    for c in ctx_cookies
                    if c.get("name")
                )
                # 화면 상태 관측 주체는 최초 배정 사용자(actor_role_id)로 추측하지 않고
                # 실제 세션 응답에서 관측된 current_observed_actor를 사용한다(확인 불가 시 UNKNOWN).
                live_actor = current_observed_actor["role"]
                if auth_state in ("anonymous", "revoked", "expired"):
                    observed_state_actor = "anonymous"
                elif auth_state == "authenticated":
                    observed_state_actor = live_actor if live_actor not in ("anonymous", "") else "UNKNOWN"
                else:
                    observed_state_actor = live_actor if live_actor not in ("", "anonymous") else "UNKNOWN"

                app_states.append(
                    NormalizedApplicationState(
                        route_path=route_path,
                        page_title=page.title(),
                        actor_role_id=observed_state_actor,
                        assigned_actor_role_id=actor_role_id,
                        auth_state=auth_state,
                        auth_state_basis=f"{step_label}: {basis}",
                        visible_form_actions=tuple(sorted(set(form_ids))),
                        visible_api_endpoints=tuple(sorted(observed_api_paths)),
                        storage_counts=storage_counts,
                        cookie_flags=ck_flags,
                    )
                )

            def _bounded_snapshot(step_label: str, auth_state: AuthSessionState, basis: str) -> None:
                nonlocal skipped_snapshots
                if len(app_states) < max_steps:
                    _snapshot_state(step_label, auth_state, basis)
                else:
                    skipped_snapshots += 1

            if self._workflow_fn is not None:
                self._workflow_fn(page, entry_url, _bounded_snapshot)
            else:
                page.goto(entry_url, wait_until="networkidle")
                _bounded_snapshot("initial_load", "unknown", "entry_navigation_complete")

            # Freeze before teardown so closing a page cannot turn pending work into a network failure.
            api_counts = api.snapshot()
            health_counts = None if health_unavailable else health.snapshot()
            page.remove_listener("request", _on_request)
            page.remove_listener("response", _on_response)
            context.close()
            browser.close()

        return NormalizedObservationBundle(
            bundle_id=f"obs-playwright-{uuid.uuid4().hex[:10]}",
            target_app_id=target_app_id,
            target_app_version=self._target_app_version,
            collector_kind="playwright_cdp",
            collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            network_events=tuple(events),
            application_states=tuple(app_states),
            browser_health=health_counts,
            browser_health_unavailable=health_unavailable,
            skipped_snapshots=skipped_snapshots,
            browser_api=api_counts,
            unmeasured_cost_notes=("browser_gpu_and_chromium_subprocess_rss_not_included_in_python_rusage",),
        )

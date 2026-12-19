"""VSAI v4.3 설계 인터페이스 — 브라우저 비종속 정규화 웹 관측 데이터 모델.

Chrome DevTools(Request / Response / Network / Application)의 관측 개념을 참고하되
특정 브라우저(Playwright/CDP)·HTTP 클라이언트(httpx)·HAR·합성 환경에 종속되지 않도록
공통 중첩 불변 스키마, 전 필드 강제 비식별화·데이터 최소화 및 해시 안정성 계약을 정의한다.

데이터 최소화 및 비식별화 범위 (P0-2):
- HTTP 요청/응답 헤더·URL 자격증명·민감 쿼리 파라미터·경로·컨텐츠 타입·식별자
- 애플리케이션 상태의 route_path, page_title, actor_role_id, assigned_actor_role_id,
  auth_state_basis, visible_form_actions, visible_api_endpoints,
  storage_counts (이전 기록은 저장소 키 이름), cookie_flags(name/path)
- 번들 메타데이터(target_app_id, target_app_version, unmeasured_cost_notes)
- 탐지·치환 패턴: Bearer 토큰, JWT, 이메일(URL 인코딩 포함), 전화번호,
  합성 주민등록번호/SSN/16자리 카드번호 형식, API/세션 키 접두사(sk-/syn-sess- 등),
  인라인 key=value 비밀 할당(password/passcode/secret/token/api_key/sid 등).
"""
from __future__ import annotations

import hashlib
import json
import re
from abc import ABC, abstractmethod
from collections import Counter
from typing import Annotated, Any, Literal
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

ObservationCollectorKind = Literal[
    "playwright_cdp",
    "httpx_client",
    "har_archive",
    "synthetic_local_lab",
]
NetworkInitiatorKind = Literal["navigation", "xhr", "fetch", "form_submit", "api_client", "unknown"]
AuthSessionState = Literal["anonymous", "authenticated", "revoked", "expired", "unknown"]

SENSITIVE_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
)
SENSITIVE_PARAM_SUBSTRINGS: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passcode",
    "passwd",
    "pwd",
    "api_key",
    "api-key",
    "apikey",
    "auth",
    "session",
    "sid",
    "jwt",
    "cookie",
    "email",
    "phone",
    "mobile",
    "ssn",
    "rrn",
    "resident",
    "card",
)

_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,3}\)?[-.\s])\d{3,4}[-.\s]\d{4}(?!\d)"
)
_KR_RRN_RE = re.compile(r"(?<!\d)\d{6}-[1-8]\d{6}(?!\d)")
_US_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}[-\s]){3}\d{4}(?!\d)")
_SECRET_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk|pk|ghp|gho|xoxb|syn-sess)-[A-Za-z0-9_-]{6,}\b"
)
_INLINE_SECRET_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(password|passcode|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|sid)\s*([:=])\s*(\[REDACTED\]|[^\s&;,'\"}\]]+)"
)
_URL_USERINFO_RE = re.compile(r"https?://([^/@\s]+)@")


def redact_inline_secrets_and_pii(text: str) -> str:
    """자유 문자열 및 식별자 내 비밀·합성 개인정보를 강제 비식별화한다."""
    if not text:
        return ""
    # URL 인코딩된 이메일(%40) 등 우회 패턴도 탐지해 원문 노출을 차단한다.
    s = str(text)
    if "%40" in s or "%2B" in s or "%2b" in s:
        decoded_probe = unquote(s)
        if _EMAIL_RE.search(decoded_probe) or _PHONE_RE.search(decoded_probe):
            s = decoded_probe
    s = _BEARER_RE.sub("Bearer [REDACTED]", s)
    s = _JWT_RE.sub("[REDACTED_JWT]", s)
    s = _SECRET_TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", s)
    s = _INLINE_SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]" if m.group(3) != "[REDACTED]" else m.group(0),
        s,
    )
    s = _EMAIL_RE.sub("[REDACTED_EMAIL]", s)
    s = _KR_RRN_RE.sub("[REDACTED_ID_NUM]", s)
    s = _US_SSN_RE.sub("[REDACTED_ID_NUM]", s)
    s = _CARD_RE.sub("[REDACTED_CARD]", s)
    s = _PHONE_RE.sub("[REDACTED_PHONE]", s)
    return s


def redact_url_secrets(url: str) -> str:
    """URL 내 사용자 자격증명(user:pass@), 경로 내 합성 PII, 민감 쿼리 파라미터 값을 강제 마스킹한다."""
    if not url:
        return ""
    raw = str(url)
    parts = urlsplit(raw)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "REDACTED@" + netloc.split("@", 1)[1]
    path = redact_inline_secrets_and_pii(parts.path)
    query = parts.query
    if query:
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(query, keep_blank_values=True):
            lk = k.lower()
            if any(sub in lk for sub in SENSITIVE_PARAM_SUBSTRINGS):
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, redact_inline_secrets_and_pii(v)))
        query = urlencode(redacted_pairs, safe="[]")
    return urlunsplit((parts.scheme, netloc, path, query, ""))


def redact_sensitive_headers(headers: dict[str, str] | tuple[tuple[str, str], ...]) -> dict[str, str]:
    """자격증명·토큰·쿠키 원문을 저장하지 않고 헤더 이름과 마스킹 표시만 보존한다."""
    items = headers.items() if isinstance(headers, dict) else headers
    out: dict[str, str] = {}
    for k, v in items:
        lk = str(k).strip().lower()
        if lk in SENSITIVE_HEADER_KEYS or any(sub in lk for sub in ("token", "secret", "password", "cookie", "auth")):
            out[lk] = "[REDACTED]"
        elif lk in {"referer", "location", "content-location"}:
            # Sanitize the entire URL before limiting its stored length.
            # An invalid URL must never fall back to the original header.
            try:
                cleaned = redact_url_secrets(str(v))
                out[lk] = redact_inline_secrets_and_pii(cleaned) if len(cleaned) <= 300 else "[REDACTED]"
            except ValueError:
                out[lk] = "[REDACTED]"
        else:
            out[lk] = redact_inline_secrets_and_pii(str(v)[:300])
    return out


def _sanitize_str_tuple(v: Any, *, is_url_like: bool = False) -> tuple[str, ...]:
    if not v:
        return ()
    out: list[str] = []
    for item in v:
        s = str(item)
        if is_url_like and ("://" in s or "?" in s):
            out.append(redact_url_secrets(s))
        else:
            out.append(redact_inline_secrets_and_pii(s))
    return tuple(out)


def _freeze_redacted_header_pairs(v: Any) -> tuple[tuple[str, str], ...]:
    if isinstance(v, dict):
        cleaned = redact_sensitive_headers(v)
        return tuple(sorted(cleaned.items()))
    if isinstance(v, (list, tuple)):
        pairs = [(str(k), str(val)) for k, val in v]
        cleaned = redact_sensitive_headers(tuple(pairs))
        return tuple(sorted(cleaned.items()))
    raise TypeError(f"Expected dict or sequence of (k, v) pairs for headers, got {type(v).__name__}")


class CookieSecurityFlags(BaseModel):
    """쿠키 값은 저장하지 않고 보안 속성(HttpOnly/Secure/SameSite)만 관측 사실로 기록."""

    model_config = ConfigDict(frozen=True)

    cookie_name: str
    http_only: bool = False
    secure: bool = False
    same_site: Literal["Strict", "Lax", "None", "Missing"] = "Missing"
    path: str = "/"

    @field_validator("cookie_name", "path", mode="before")
    @classmethod
    def _sanitize_cookie_meta(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(str(v))


class NormalizedHttpRequest(BaseModel):
    """정규화 HTTP 요청 관측 — 중첩 불변(tuple) + 전 필드 생성 시 자동 비식별화 강제.

    `assigned_actor_role_id`는 실험·워크플로에 배정된 사용자이며,
    `actor_role_id`는 해당 요청 시점에 실제 관측된 세션 주체(예: 로그인 전/로그아웃 후 `anonymous`)를 기록한다.
    """

    model_config = ConfigDict(frozen=True)

    request_id: str | None = None
    method: str
    raw_url: str
    canonical_path: str
    query_param_names: tuple[str, ...] = ()
    redacted_headers: tuple[tuple[str, str], ...] = ()
    content_type: str | None = None
    body_field_names: tuple[str, ...] = ()
    actor_role_id: str = "anonymous"
    assigned_actor_role_id: str | None = None

    @field_validator("raw_url", mode="before")
    @classmethod
    def _sanitize_raw_url(cls, v: str) -> str:
        return redact_url_secrets(str(v))

    @field_validator("method")
    @classmethod
    def _sanitize_method(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(v)

    @field_validator("canonical_path", "actor_role_id", mode="before")
    @classmethod
    def _sanitize_req_strings(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(str(v))

    @field_validator("request_id", "content_type", "assigned_actor_role_id", mode="before")
    @classmethod
    def _sanitize_optional_req_strings(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return redact_inline_secrets_and_pii(str(v))

    @field_validator("query_param_names", "body_field_names", mode="before")
    @classmethod
    def _sanitize_req_tuples(cls, v: Any) -> tuple[str, ...]:
        return _sanitize_str_tuple(v)

    @field_validator("redacted_headers", mode="before")
    @classmethod
    def _sanitize_and_freeze_headers(cls, v: Any) -> tuple[tuple[str, str], ...]:
        return _freeze_redacted_header_pairs(v)

    def headers_as_readonly_dict(self) -> dict[str, str]:
        return dict(self.redacted_headers)


class NormalizedHttpResponse(BaseModel):
    """정규화 HTTP 응답 관측 — 중첩 불변(tuple) + 전 필드 민감 정보 자동 마스킹."""

    model_config = ConfigDict(frozen=True)

    first_status_code: int
    final_status_code: int
    redirect_chain: tuple[str, ...] = ()
    final_url: str
    content_type: str = ""
    body_size_bytes: int = 0
    structural_schema_hash: str | None = None
    observed_resource_ids: tuple[str, ...] = ()
    security_headers: tuple[tuple[str, str], ...] = ()
    missing_security_headers: tuple[str, ...] = ()
    set_cookie_flags: tuple[CookieSecurityFlags, ...] = ()
    response_request_id: str | None = None

    @field_validator("final_url", mode="before")
    @classmethod
    def _sanitize_final_url(cls, v: str) -> str:
        return redact_url_secrets(str(v))

    @field_validator("redirect_chain", mode="before")
    @classmethod
    def _sanitize_redirects(cls, v: Any) -> tuple[str, ...]:
        return tuple(redact_url_secrets(str(u)) for u in (v or ()))

    @field_validator("content_type", mode="before")
    @classmethod
    def _sanitize_resp_content_type(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(str(v))

    @field_validator("response_request_id", mode="before")
    @classmethod
    def _sanitize_resp_req_id(cls, v: str | None) -> str | None:
        return None if v is None else redact_inline_secrets_and_pii(str(v))

    @field_validator("observed_resource_ids", "missing_security_headers", mode="before")
    @classmethod
    def _sanitize_resp_tuples(cls, v: Any) -> tuple[str, ...]:
        return _sanitize_str_tuple(v)

    @field_validator("security_headers", mode="before")
    @classmethod
    def _freeze_sec_headers(cls, v: Any) -> tuple[tuple[str, str], ...]:
        return _freeze_redacted_header_pairs(v)


class NormalizedNetworkEvent(BaseModel):
    """정규화 네트워크 트랜잭션 (Request + Response + 전송/호출원 계측)."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    collector_kind: ObservationCollectorKind
    initiator: NetworkInitiatorKind = "unknown"
    request: NormalizedHttpRequest
    response: NormalizedHttpResponse
    latency_ms: float = 0.0
    same_origin: bool = True
    tls_protocol: str | None = None

    @field_validator("event_id", "tls_protocol")
    @classmethod
    def _sanitize_event_metadata(cls, v: str | None) -> str | None:
        return None if v is None else redact_inline_secrets_and_pii(v)


_Count = Annotated[int, Field(ge=0)]


class BrowserDocumentCounts(BaseModel):
    """Main document elements, including inert script tags. No load or execution inference."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")
    forms: _Count
    hidden_inputs: _Count
    scripts: _Count
    inline: _Count
    same_origin: _Count
    other_origin: _Count
    unclassified: _Count

    @model_validator(mode="after")
    def _partition(self) -> "BrowserDocumentCounts":
        if self.scripts != self.inline + self.same_origin + self.other_origin + self.unclassified:
            raise ValueError("Script categories must sum to the observed total")
        return self


class BrowserCookieCounts(BaseModel):
    """Browser-effective attributes for the current URL. Flags can overlap."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")
    total: _Count
    http_only: _Count
    secure: _Count
    strict: _Count
    lax: _Count
    none: _Count
    unknown: _Count

    @model_validator(mode="after")
    def _bounds(self) -> "BrowserCookieCounts":
        if (max(self.http_only, self.secure) > self.total
                or self.strict + self.lax + self.none + self.unknown != self.total):
            raise ValueError("Cookie attributes disagree with the observed total")
        return self


class BrowserPageCounts(BaseModel):
    """Null explicitly denotes a failed measurement of this channel."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")
    document: BrowserDocumentCounts | None
    cookies: BrowserCookieCounts | None


class BrowserStorageCounts(BaseModel):
    """Per-snapshot item counts. None denotes inaccessible storage, not an empty store."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    local: int | None = Field(ge=0)
    session: int | None = Field(ge=0)


class NormalizedApplicationState(BaseModel):
    """정규화 애플리케이션 상태 관측. 새 브라우저 기록은 저장소별 항목 수만 포함한다.

    `assigned_actor_role_id`: 실험·워크플로에 배정된 사용자 ID.
    `actor_role_id`: 해당 화면 시점의 실제 관측된 세션 주체(`anonymous` / 인증 사용자).
    """

    model_config = ConfigDict(frozen=True)

    route_path: str
    page_title: str = ""
    actor_role_id: str = "anonymous"
    assigned_actor_role_id: str | None = None
    auth_state: AuthSessionState = "unknown"
    auth_state_basis: str = ""
    visible_form_actions: tuple[str, ...] = ()
    visible_api_endpoints: tuple[str, ...] = ()
    storage_counts: BrowserStorageCounts | None = None
    page_counts: BrowserPageCounts | None = None
    # Retained for round-tripping existing offline archives only.
    local_storage_key_names: tuple[str, ...] = ()
    session_storage_key_names: tuple[str, ...] = ()
    cookie_flags: tuple[CookieSecurityFlags, ...] = ()

    @model_validator(mode="after")
    def _validate_storage_format(self) -> "NormalizedApplicationState":
        if self.page_counts is not None and (self.visible_form_actions or self.cookie_flags):
            raise ValueError("Page counts cannot be combined with legacy identifiers")
        if self.storage_counts is not None and (self.local_storage_key_names or self.session_storage_key_names):
            raise ValueError("Storage counts cannot be combined with legacy key names")
        return self

    @model_serializer(mode="wrap")
    def _serialize_storage_format(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        if self.page_counts is None:
            data.pop("page_counts", None)
        else:
            data.pop("visible_form_actions", None)
            data.pop("cookie_flags", None)
        if self.storage_counts is None:
            data.pop("storage_counts", None)
        # Only archived inputs that explicitly used the legacy schema retain it.
        # HTTP and HAR states never measured Web Storage.
        if self.storage_counts is not None or self.model_fields_set.isdisjoint(
            {"local_storage_key_names", "session_storage_key_names"}
        ):
            data.pop("local_storage_key_names", None)
            data.pop("session_storage_key_names", None)
        return data

    @field_validator("route_path", mode="before")
    @classmethod
    def _sanitize_route_path(cls, v: str) -> str:
        s = str(v)
        return redact_url_secrets(s) if ("?" in s or "://" in s) else redact_inline_secrets_and_pii(s)

    @field_validator("page_title", "actor_role_id", "auth_state_basis", mode="before")
    @classmethod
    def _sanitize_text_fields(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(str(v))

    @field_validator("assigned_actor_role_id", mode="before")
    @classmethod
    def _sanitize_assigned_actor(cls, v: str | None) -> str | None:
        return None if v is None else redact_inline_secrets_and_pii(str(v))

    @field_validator("visible_form_actions", "visible_api_endpoints", mode="before")
    @classmethod
    def _sanitize_url_like_tuples(cls, v: Any) -> tuple[str, ...]:
        return _sanitize_str_tuple(v, is_url_like=True)

    @field_validator("local_storage_key_names", "session_storage_key_names", mode="before")
    @classmethod
    def _sanitize_storage_key_tuples(cls, v: Any) -> tuple[str, ...]:
        return _sanitize_str_tuple(v, is_url_like=False)


class BrowserApiCounts(BaseModel):
    """Same-origin business API attempts. Responses count receipt of headers, not completion."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    started: int = Field(ge=0)
    responses: int = Field(ge=0)
    failed_before_response: int = Field(ge=0)
    failed_after_response: int = Field(ge=0)
    pending: int = Field(ge=0)

    @model_validator(mode="after")
    def check_partition(self) -> "BrowserApiCounts":
        waiting_for_headers = self.started - self.responses - self.failed_before_response
        waiting_for_body = self.pending - waiting_for_headers
        if (not 0 <= waiting_for_headers <= self.pending
                or self.failed_after_response + waiting_for_body > self.responses):
            raise ValueError("Inconsistent browser API counts")
        return self

    def failure_reasons(self) -> list[str]:
        if not self.started:
            return ["browser_api_no_attempts"]
        return [f"browser_api_{name}" for name in ("failed_before_response", "failed_after_response", "pending")
                if getattr(self, name)]

    def describe(self) -> str:
        return (f"브라우저 업무 API 요청 {self.started}건, 응답 헤더 수신 {self.responses}건, "
                f"응답 전 실패 {self.failed_before_response}건, 응답 후 실패 {self.failed_after_response}건, "
                f"종료 시 미완료 {self.pending}건")


class BrowserHealthCounts(BaseModel):
    """Counts for a single page workflow. A page error and a console error can overlap."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    console_warnings: int = Field(ge=0)
    console_errors: int = Field(ge=0)
    uncaught_page_errors: int = Field(ge=0)


class NormalizedObservationBundle(BaseModel):
    """4계층 근거 분리 불변식 + 중첩 불변성 + 직렬화 비식별화를 강제하는 브라우저 비종속 관측 번들."""

    model_config = ConfigDict(frozen=True)

    bundle_id: str
    target_app_id: str
    target_app_version: str = "UNKNOWN"
    collector_kind: ObservationCollectorKind
    collected_at_utc: str
    evidence_layer: Literal["OBSERVED_FACT"] = "OBSERVED_FACT"
    can_confirm_finding_alone: Literal[False] = False
    network_events: tuple[NormalizedNetworkEvent, ...] = ()
    application_states: tuple[NormalizedApplicationState, ...] = ()
    browser_health: BrowserHealthCounts | None = None
    browser_health_unavailable: bool = Field(default=False, strict=True)
    skipped_snapshots: int | None = Field(default=None, ge=0, strict=True)
    browser_api: BrowserApiCounts | None = None
    unmeasured_cost_notes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _browser_measurements(self) -> "NormalizedObservationBundle":
        if self.browser_health_unavailable and self.browser_health is not None:
            raise ValueError("Unavailable browser listeners cannot supply measured counts")
        if self.collector_kind != "playwright_cdp" and (
                self.browser_health is not None or self.browser_health_unavailable or self.skipped_snapshots is not None
                or any(state.page_counts is not None for state in self.application_states)):
            raise ValueError("Browser counters require browser observations")
        return self

    @model_serializer(mode="wrap")
    def _omit_unmeasured_browser_fields(self, handler: Any) -> dict[str, Any]:
        # Old bundles must retain their hashes. An observed zero is meaningful.
        data = handler(self)
        if not self.browser_health_unavailable:
            data.pop("browser_health_unavailable", None)
        if self.skipped_snapshots is None:
            data.pop("skipped_snapshots", None)
        if self.browser_health is None:
            data.pop("browser_health", None)
        if self.browser_api is None:
            data.pop("browser_api", None)
        return data

    @field_validator("collected_at_utc")
    @classmethod
    def _sanitize_collection_time(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(v)

    @field_validator("bundle_id", "target_app_id", "target_app_version", mode="before")
    @classmethod
    def _sanitize_bundle_meta(cls, v: str) -> str:
        return redact_inline_secrets_and_pii(str(v))

    @field_validator("unmeasured_cost_notes", mode="before")
    @classmethod
    def _sanitize_notes(cls, v: Any) -> tuple[str, ...]:
        return _sanitize_str_tuple(v)

    def compute_bundle_sha256(self) -> str:
        return hashlib.sha256(
            json.dumps(self.model_dump(mode="json"), ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()


def scan_serialized_text_for_unredacted_secrets_or_pii(serialized: str) -> list[str]:
    """직렬화된 관측·감사 산출물 전체에서 비식별화 누락 비밀·합성 개인정보 패턴을 검출한다."""
    issues: list[str] = []
    if _JWT_RE.search(serialized):
        issues.append("unredacted_jwt_detected")
    if _EMAIL_RE.search(serialized):
        issues.append("unredacted_email_pii_detected")
    if _PHONE_RE.search(serialized):
        issues.append("unredacted_phone_pii_detected")
    if _KR_RRN_RE.search(serialized):
        issues.append("unredacted_kr_rrn_pii_detected")
    if _US_SSN_RE.search(serialized):
        issues.append("unredacted_us_ssn_pii_detected")
    if _CARD_RE.search(serialized):
        issues.append("unredacted_card_number_pii_detected")
    if _SECRET_TOKEN_PREFIX_RE.search(serialized):
        issues.append("unredacted_secret_token_prefix_detected")
    for m in _BEARER_RE.finditer(serialized):
        if "[REDACTED]" not in m.group(0):
            issues.append("unredacted_bearer_token_detected")
            break
    for m in _INLINE_SECRET_KV_RE.finditer(serialized):
        if m.group(3) != "[REDACTED]":
            issues.append(f"unredacted_inline_secret_kv_detected:{m.group(1).lower()}")
            break
    for m in _URL_USERINFO_RE.finditer(serialized):
        if m.group(1) != "REDACTED":
            issues.append("unredacted_url_userinfo_detected")
            break
    return issues


def audit_observation_bundle_protection(bundle: NormalizedObservationBundle) -> dict[str, Any]:
    """생성된 관측 번들의 전 필드 비식별화·중첩 불변성·해시 안정성·증거 계층 분리를 독립 검증한다."""
    serialized = json.dumps(bundle.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)
    issues = [f"{code}_in_serialized_bundle" for code in scan_serialized_text_for_unredacted_secrets_or_pii(serialized)]

    # 중첩 가변 컨테이너(dict/list/set) 잔존 여부 검사
    def _check_no_mutable(obj: Any, path: str) -> None:
        if isinstance(obj, (dict, list, set)):
            issues.append(f"mutable_container_detected_at_{path}:{type(obj).__name__}")
            return
        if isinstance(obj, tuple):
            for i, item in enumerate(obj):
                _check_no_mutable(item, f"{path}[{i}]")
        elif isinstance(obj, BaseModel):
            for fname in type(obj).model_fields:
                _check_no_mutable(getattr(obj, fname), f"{path}.{fname}")

    _check_no_mutable(bundle, "bundle")

    h1 = bundle.compute_bundle_sha256()
    roundtrip = NormalizedObservationBundle.model_validate(bundle.model_dump(mode="json"))
    h2 = roundtrip.compute_bundle_sha256()
    if h1 != h2:
        issues.append(f"hash_instability_after_roundtrip({h1[:12]} != {h2[:12]})")

    if bundle.evidence_layer != "OBSERVED_FACT" or bundle.can_confirm_finding_alone is not False:
        issues.append("evidence_layer_separation_violated")

    return {
        "bundle_id": bundle.bundle_id,
        "bundle_sha256": h1,
        "hash_stable_after_roundtrip": h1 == h2,
        "issues_count": len(issues),
        "issues": issues,
        "passed": len(issues) == 0,
    }


def correlate_observation_with_audit_events(
    bundles: list[NormalizedObservationBundle],
    raw_audit_events: list[dict[str, Any]],
    *,
    healthcheck_paths: tuple[str, ...] = ("/api/health",),
    auth_transition_paths: tuple[str, ...] = ("/api/auth/login", "/api/auth/logout"),
) -> dict[str, Any]:
    """관측 이벤트와 SQLite 감사 로그를 대조해 요청 ID·중복(관측/SQLite 각각)·사용자 일치를 분리 보고한다(P0-1·P0-2·P1-2)."""
    audit_by_req_id: dict[str, dict[str, Any]] = {}
    sqlite_business_req_ids: set[str] = set()
    sqlite_req_id_counter: Counter[str] = Counter()
    sqlite_healthcheck_count = 0
    sqlite_business_count = 0
    for ev in raw_audit_events:
        rid = str(ev.get("request_id", ""))
        path = str(ev.get("path", ""))
        if path in healthcheck_paths:
            sqlite_healthcheck_count += 1
        else:
            sqlite_business_count += 1
            if rid:
                sqlite_business_req_ids.add(rid)
        if rid:
            sqlite_req_id_counter[rid] += 1
            audit_by_req_id[rid] = ev

    sqlite_duplicate_req_id_count = sum(c - 1 for c in sqlite_req_id_counter.values() if c > 1)

    total_observed = 0
    non_target_count = 0
    healthcheck_observed_count = 0
    business_observed_count = 0
    business_5xx = browser_4xx = browser_5xx = 0
    missing_req_id_count = 0
    observed_business_req_ids: list[str] = []
    sanitized_records: list[dict[str, Any]] = []

    fields_matched = fields_mismatched = 0
    non_auth_business_checked = 0
    non_auth_actor_matched = 0
    non_auth_actor_mismatched = 0
    auth_transition_actor_mismatched = 0
    unknown_actor_business_count = 0
    actor_mismatch_records: list[dict[str, Any]] = []

    for b in bundles:
        for ev in b.network_events:
            total_observed += 1
            cpath = ev.request.canonical_path
            if not cpath.startswith("/api/"):
                non_target_count += 1
                continue
            is_health = cpath in healthcheck_paths
            is_auth_transition = cpath in auth_transition_paths
            rid = ev.response.response_request_id or ev.request.request_id
            if is_health:
                healthcheck_observed_count += 1
            else:
                business_observed_count += 1
                status = ev.response.final_status_code
                business_5xx += 500 <= status < 600
                if b.collector_kind == "playwright_cdp":
                    browser_4xx += 400 <= status < 500
                    browser_5xx += 500 <= status < 600
                if not rid:
                    missing_req_id_count += 1
                else:
                    observed_business_req_ids.append(rid)

            audit_row = audit_by_req_id.get(rid) if rid else None
            # Compare before discarding the server row. A repeated ID cannot identify a unique event.
            fields_match: bool | None = None
            if not is_health and audit_row is not None and sqlite_req_id_counter[rid] == 1:
                fields_match = (
                    audit_row.get("method") == ev.request.method
                    and audit_row.get("path") == cpath
                    and type(audit_row.get("status_code")) is int
                    and audit_row["status_code"] == ev.response.final_status_code
                )
                if fields_match:
                    fields_matched += 1
                else:
                    fields_mismatched += 1
            obs_actor = ev.request.actor_role_id
            sql_actor = (
                redact_inline_secrets_and_pii(str(audit_row.get("actor_role_id", "")))
                if audit_row is not None
                else None
            )
            actor_matched: bool | None = None
            if not is_health and audit_row is not None:
                if obs_actor == "UNKNOWN":
                    unknown_actor_business_count += 1
                actor_matched = obs_actor == sql_actor
                if is_auth_transition:
                    if not actor_matched:
                        auth_transition_actor_mismatched += 1
                else:
                    non_auth_business_checked += 1
                    if actor_matched:
                        non_auth_actor_matched += 1
                    else:
                        non_auth_actor_mismatched += 1
                        actor_mismatch_records.append(
                            {
                                "bundle_id": b.bundle_id,
                                "collector_kind": b.collector_kind,
                                "request_id": redact_inline_secrets_and_pii(rid) if rid else None,
                                "method": ev.request.method,
                                "canonical_path": cpath,
                                "observed_actor_role_id": obs_actor,
                                "sqlite_audit_actor_role_id": sql_actor,
                                "assigned_actor_role_id": ev.request.assigned_actor_role_id,
                            }
                        )

            sanitized_records.append(
                {
                    "bundle_id": b.bundle_id,
                    "collector_kind": b.collector_kind,
                    "event_id": ev.event_id,
                    "request_id": redact_inline_secrets_and_pii(rid) if rid else None,
                    "method": ev.request.method,
                    "canonical_path": cpath,
                    "status_code": ev.response.final_status_code,
                    "observed_actor_role_id": obs_actor,
                    "assigned_actor_role_id": ev.request.assigned_actor_role_id,
                    "record_kind": (
                        "healthcheck"
                        if is_health
                        else ("auth_transition" if is_auth_transition else "normal_business")
                    ),
                    "matched_in_sqlite_audit": audit_row is not None,
                    "audit_fields_match": fields_match,
                    "sqlite_audit_actor_role_id": sql_actor,
                    "actor_matches_sqlite_audit": actor_matched,
                    "sqlite_audit_policy_version": (
                        redact_inline_secrets_and_pii(str(audit_row.get("policy_version", "")))
                        if audit_row is not None
                        else None
                    ),
                }
            )

    counts = Counter(observed_business_req_ids)
    observed_duplicate_req_id_count = sum(c - 1 for c in counts.values() if c > 1)
    unique_business_req_ids = set(counts.keys())
    matched_ids = unique_business_req_ids & sqlite_business_req_ids
    observed_only_ids = sorted(unique_business_req_ids - sqlite_business_req_ids)
    sqlite_only_ids = sorted(sqlite_business_req_ids - unique_business_req_ids)
    total_actor_mismatched = non_auth_actor_mismatched + auth_transition_actor_mismatched
    bidirectional_complete = (
        len(unique_business_req_ids) > 0
        and len(sqlite_business_req_ids) > 0
        and len(observed_only_ids) == 0
        and len(sqlite_only_ids) == 0
        and missing_req_id_count == 0
        and observed_duplicate_req_id_count == 0
        and sqlite_duplicate_req_id_count == 0
    )

    summary = {
        "total_observed_events_count": total_observed,
        "non_target_static_or_page_events_count": non_target_count,
        "healthcheck_observed_events_count": healthcheck_observed_count,
        "business_api_observed_events_count": business_observed_count,
        "business_api_5xx_count": business_5xx,
        "browser_business_api_4xx_count": browser_4xx,
        "browser_business_api_5xx_count": browser_5xx,
        "audit_fields_matched_count": fields_matched,
        "audit_fields_mismatch_count": fields_mismatched,
        "audit_fields_unverified_count": business_observed_count - fields_matched - fields_mismatched,
        "missing_request_id_count": missing_req_id_count,
        "duplicate_request_id_count": observed_duplicate_req_id_count,
        "observed_duplicate_request_id_count": observed_duplicate_req_id_count,
        "sqlite_duplicate_request_id_count": sqlite_duplicate_req_id_count,
        "unique_business_request_ids_count": len(unique_business_req_ids),
        "sqlite_unique_business_request_ids_count": len(sqlite_business_req_ids),
        "matched_business_request_ids_count": len(matched_ids),
        "unmatched_business_request_ids_count": len(observed_only_ids),
        "observed_only_business_request_ids_count": len(observed_only_ids),
        "sqlite_only_business_request_ids_count": len(sqlite_only_ids),
        "bidirectional_completeness_passed": bidirectional_complete,
        "counting_policy": {
            "healthcheck_paths_excluded_from_business_id_diff": list(healthcheck_paths),
            "static_and_non_api_paths_counted_as_non_target": True,
        },
        "business_request_id_match_ratio": round(
            len(matched_ids) / max(1, max(len(unique_business_req_ids), len(sqlite_business_req_ids))), 4
        ),
        "sqlite_total_audit_events_count": len(raw_audit_events),
        "sqlite_healthcheck_audit_events_count": sqlite_healthcheck_count,
        "sqlite_business_audit_events_count": sqlite_business_count,
        "business_non_auth_checked_count": non_auth_business_checked,
        "business_non_auth_actor_matched_count": non_auth_actor_matched,
        "business_non_auth_actor_mismatch_count": non_auth_actor_mismatched,
        "auth_transition_actor_mismatch_count": auth_transition_actor_mismatched,
        "total_actor_mismatch_count": total_actor_mismatched,
        "unknown_actor_business_events_count": unknown_actor_business_count,
        "actor_accuracy_passed": (
            non_auth_business_checked > 0
            and total_actor_mismatched == 0
            and unknown_actor_business_count == 0
        ),
    }
    serialized_check = json.dumps(
        {
            "summary": summary,
            "actor_mismatch_records": actor_mismatch_records,
            "records": sanitized_records,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    pii_issues = scan_serialized_text_for_unredacted_secrets_or_pii(serialized_check)
    return {
        "summary": summary,
        "actor_mismatch_records": actor_mismatch_records,
        "sanitized_records": sanitized_records,
        "privacy_audit_passed": len(pii_issues) == 0,
        "privacy_audit_issues": pii_issues,
    }


class ObservationCollectorAdapter(ABC):
    """Playwright·httpx·HAR·합성 환경을 동일 관측 모델로 정규화하는 수집 어댑터 계약."""

    collector_kind: ObservationCollectorKind

    @abstractmethod
    def collect(
        self,
        *,
        target_app_id: str,
        actor_role_id: str,
        entry_url: str,
        max_steps: int = 20,
    ) -> NormalizedObservationBundle:
        """승인된 범위에서 비파괴 관측을 수집해 NormalizedObservationBundle을 반환한다."""

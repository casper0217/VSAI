"""VSAI v4.3 Stack A 공통 런타임 계층 (도메인 독립 수명주기·인증·감사·SPA 서빙·초기화 계보).

Stack A(React + TypeScript + FastAPI + SQLite)의 공통 기능으로
수명주기 관리, 결정론적 SQLite 스냅샷 해시, HttpOnly 세션 인증, X-Request-Id 감사 미들웨어,
보안 헤더, React SPA 정적 번들 서빙, 초기화 실패 시 임시 자원 정리를 제공한다.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ValidationError

from vsai.web.observation_model import BrowserApiCounts

from vsai.arena.environments.stack_contracts import (
    DatabaseAdapter,
    EnvironmentLifecycleManager,
    EnvironmentRuntimeHandle,
    FrontendAdapter,
    NormalBusinessAppBlueprint,
    StackExecutionPurpose,
    StackProfileSpec,
    assert_stack_allowed_for_purpose,
)

# 합성 전용 계정 테이블 (실제 개인정보·실제 자격증명 없음, 도메인 공통 재사용)
SYNTHETIC_USERS: tuple[dict[str, str], ...] = (
    {
        "role_id": "syn_alice",
        "display_name": "Synthetic Member Alice",
        "role_kind": "member",
        "team_id": "team_alpha",
        "passcode": "syn-pass-alice",
    },
    {
        "role_id": "syn_bob",
        "display_name": "Synthetic Member Bob",
        "role_kind": "member",
        "team_id": "team_alpha",
        "passcode": "syn-pass-bob",
    },
    {
        "role_id": "syn_carol",
        "display_name": "Synthetic Lead Carol",
        "role_kind": "team_lead",
        "team_id": "team_alpha",
        "passcode": "syn-pass-carol",
    },
    {
        "role_id": "syn_dave",
        "display_name": "Synthetic Member Dave",
        "role_kind": "member",
        "team_id": "team_beta",
        "passcode": "syn-pass-dave",
    },
    {
        "role_id": "syn_erin",
        "display_name": "Synthetic Auditor Erin",
        "role_kind": "auditor",
        "team_id": "team_audit",
        "passcode": "syn-pass-erin",
    },
)


def hash_synthetic_passcode(role_id: str, passcode: str) -> str:
    return hashlib.sha256(f"vsai-stack-a-syn:{role_id}:{passcode}".encode("utf-8")).hexdigest()


def init_common_auth_and_audit_tables(conn: sqlite3.Connection) -> None:
    """도메인 공통 사용자·세션·감사 테이블 초기화 및 합성 계정 적재."""
    conn.executescript(
        """
        DROP TABLE IF EXISTS audit_events;
        DROP TABLE IF EXISTS sessions;
        DROP TABLE IF EXISTS users;

        CREATE TABLE users (
            role_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            role_kind TEXT NOT NULL,
            team_id TEXT NOT NULL,
            passcode_hash TEXT NOT NULL
        );

        CREATE TABLE sessions (
            session_token TEXT PRIMARY KEY,
            role_id TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        );

        CREATE TABLE audit_events (
            event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            actor_role_id TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            policy_version TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        );
        """
    )
    for u in SYNTHETIC_USERS:
        conn.execute(
            "INSERT INTO users(role_id, display_name, role_kind, team_id, passcode_hash) VALUES (?, ?, ?, ?, ?)",
            (
                u["role_id"],
                u["display_name"],
                u["role_kind"],
                u["team_id"],
                hash_synthetic_passcode(u["role_id"], u["passcode"]),
            ),
        )


ALLOWED_STATE_HASH_QUERIES: dict[tuple[str, str], str] = {
    ("users", "role_id"): "SELECT * FROM users ORDER BY role_id ASC",
    ("work_items", "item_id"): "SELECT * FROM work_items ORDER BY item_id ASC",
    ("team_notices", "notice_id"): "SELECT * FROM team_notices ORDER BY notice_id ASC",
}


EXCLUDED_LOGICAL_TIMESTAMP_COLUMNS: tuple[str, ...] = ("updated_at_utc", "created_at_utc")
LOGICAL_TIMESTAMP_EXCLUSION_RATIONALE: str = (
    "wall-clock timestamp columns (updated_at_utc, created_at_utc) naturally vary across execution timestamps "
    "even when identical business workflows produce identical logical DB rows; all primary keys, foreign keys, "
    "statuses, actors, titles, scopes, notes, visibility, capacities, and row counts are hashed verbatim."
)


def compute_sqlite_logical_business_state(
    db_path: str,
    table_order_specs: tuple[tuple[str, str], ...],
    *,
    excluded_timestamp_columns: tuple[str, ...] = EXCLUDED_LOGICAL_TIMESTAMP_COLUMNS,
) -> dict[str, Any]:
    """업무 테이블의 최종 논리 상태 SHA-256을 계산한다(명시적 타임스탬프 열만 제외하고 사유를 함께 기록)."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    excluded_set = set(excluded_timestamp_columns)
    try:
        snapshot: dict[str, list[dict[str, Any]]] = {}
        row_counts: dict[str, int] = {}
        actually_excluded: set[str] = set()
        for spec in table_order_specs:
            sql = ALLOWED_STATE_HASH_QUERIES.get(spec)
            if sql is None:
                raise ValueError(f"Table spec {spec!r} not in ALLOWED_STATE_HASH_QUERIES")
            rows = conn.execute(sql).fetchall()
            cleaned_rows: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                for col in list(d.keys()):
                    if col in excluded_set:
                        d.pop(col, None)
                        actually_excluded.add(col)
                cleaned_rows.append(d)
            snapshot[spec[0]] = cleaned_rows
            row_counts[spec[0]] = len(cleaned_rows)
        canonical = json.dumps(snapshot, ensure_ascii=False, sort_keys=True)
        return {
            "logical_state_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            "excluded_timestamp_columns": sorted(actually_excluded),
            "configured_excluded_columns": list(excluded_timestamp_columns),
            "exclusion_rationale": LOGICAL_TIMESTAMP_EXCLUSION_RATIONALE,
            "table_row_counts": row_counts,
        }
    finally:
        conn.close()


def compute_sqlite_tables_state_sha256(
    db_path: str,
    table_order_specs: tuple[tuple[str, str], ...],
) -> str:
    """지정된 도메인 업무 테이블의 정규화 결정론적 SHA-256 해시를 계산한다(정적 화이트리스트 SQL만 허용)."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        snapshot: dict[str, list[dict[str, Any]]] = {}
        for spec in table_order_specs:
            sql = ALLOWED_STATE_HASH_QUERIES.get(spec)
            if sql is None:
                raise ValueError(f"Table spec {spec!r} not in ALLOWED_STATE_HASH_QUERIES")
            rows = conn.execute(sql).fetchall()
            snapshot[spec[0]] = [dict(r) for r in rows]
        canonical = json.dumps(snapshot, ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    finally:
        conn.close()


class CommonLoginRequest(BaseModel):
    role_id: str
    passcode: str


def attach_stack_a_common_api(
    app: FastAPI,
    *,
    session_cookie_name: str,
) -> tuple[Callable[[], sqlite3.Connection], Callable[[Request], dict[str, str] | None], Callable[[Request], dict[str, str]]]:
    """공통 SQLite 연결, HttpOnly 쿠키 인증(/api/auth/*), X-Request-Id 감사 미들웨어 및 보안 헤더를 부착한다."""

    def _conn() -> sqlite3.Connection:
        c = sqlite3.connect(app.state.db_path)
        c.row_factory = sqlite3.Row
        return c

    def _get_current_user(request: Request) -> dict[str, str] | None:
        sid = request.cookies.get(session_cookie_name)
        if not sid:
            return None
        conn = _conn()
        try:
            row = conn.execute(
                """
                SELECT u.role_id, u.display_name, u.role_kind, u.team_id
                FROM sessions s JOIN users u ON s.role_id = u.role_id
                WHERE s.session_token = ?
                """,
                (sid,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def _require_user(request: Request) -> dict[str, str]:
        user = _get_current_user(request)
        if user is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        return user

    @app.middleware("http")
    async def request_id_and_audit_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        req_id = request.headers.get("X-Request-Id") or f"req-{uuid.uuid4().hex[:12]}"
        user = _get_current_user(request)
        actor = user["role_id"] if user else "anonymous"
        response: Response = await call_next(request)
        response.headers["X-Request-Id"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        if request.url.path.startswith("/api/") and request.url.path != "/api/internal/audit-events":
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            post_user = _get_current_user(request)
            eff_actor = post_user["role_id"] if post_user else actor
            conn = _conn()
            try:
                conn.execute(
                    """
                    INSERT INTO audit_events(
                        request_id, actor_role_id, method, path, status_code, policy_version, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        req_id,
                        eff_actor,
                        request.method,
                        request.url.path,
                        response.status_code,
                        app.state.policy_version,
                        now,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return response

    @app.post("/api/auth/login")
    def login(body: CommonLoginRequest, response: Response) -> dict[str, Any]:
        conn = _conn()
        try:
            row = conn.execute(
                "SELECT role_id, display_name, role_kind, team_id, passcode_hash FROM users WHERE role_id = ?",
                (body.role_id,),
            ).fetchone()
            if row is None or row["passcode_hash"] != hash_synthetic_passcode(body.role_id, body.passcode):
                raise HTTPException(status_code=401, detail="Invalid synthetic credentials")
            token = f"syn-sess-{secrets.token_hex(16)}"
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            conn.execute(
                "INSERT INTO sessions(session_token, role_id, created_at_utc) VALUES (?, ?, ?)",
                (token, row["role_id"], now),
            )
            conn.commit()
        finally:
            conn.close()

        response.set_cookie(
            key=session_cookie_name,
            value=token,
            httponly=True,
            samesite="lax",
            secure=False,  # 127.0.0.1 로컬 격리 HTTP 환경용 (운영 배포는 TLS+Secure 필수)
            path="/",
        )
        return {
            "authenticated": True,
            "user": {
                "role_id": row["role_id"],
                "display_name": row["display_name"],
                "role_kind": row["role_kind"],
                "team_id": row["team_id"],
            },
        }

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response) -> dict[str, Any]:
        sid = request.cookies.get(session_cookie_name)
        if sid:
            conn = _conn()
            try:
                conn.execute("DELETE FROM sessions WHERE session_token = ?", (sid,))
                conn.commit()
            finally:
                conn.close()
        response.delete_cookie(session_cookie_name, path="/")
        return {"authenticated": False}

    @app.get("/api/auth/me")
    def me(request: Request) -> dict[str, Any]:
        user = _require_user(request)
        return {"authenticated": True, "user": user}

    return _conn, _get_current_user, _require_user


def mount_stack_a_spa_bundle(app: FastAPI, frontend_dist_dir: str | Path | None) -> None:
    """도메인 API 라우트 등록 이후 컴파일된 React+TypeScript SPA 정적 번들과 fallback을 연결한다."""
    dist_path = Path(frontend_dist_dir) if frontend_dist_dir else None
    if dist_path and (dist_path / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=str(dist_path / "assets")), name="spa_assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> Response:
        if full_path.startswith("api/"):
            return JSONResponse({"detail": "API route not found"}, status_code=404)
        if dist_path and (dist_path / "index.html").is_file():
            return FileResponse(str(dist_path / "index.html"))
        return JSONResponse({"status": "backend_only_mode", "path": f"/{full_path}"})


def find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class SharedStaticSpaFrontendAdapter(FrontendAdapter):
    """정적 빌드된 SPA 번들(React+TS / Vue+TS) 공통 검증 어댑터."""

    def __init__(self, frontend_dir: Path, *, frontend_framework: str = "react_ts") -> None:
        self.frontend_dir = frontend_dir
        self.dist_dir = self.frontend_dir / "dist"
        self.frontend_framework = frontend_framework

    def build_frontend_bundle(self, blueprint: NormalBusinessAppBlueprint, target_dir: str) -> dict[str, Any]:
        index_file = self.dist_dir / "index.html"
        assets = sorted((self.dist_dir / "assets").glob("*")) if (self.dist_dir / "assets").is_dir() else []
        return {
            "frontend_framework": self.frontend_framework,
            "blueprint_id": blueprint.blueprint_id,
            "source_dir": str(self.frontend_dir),
            "dist_dir": str(self.dist_dir),
            "bundle_ready": index_file.is_file() and len(assets) >= 1,
            "asset_files": [a.name for a in assets],
            "target_dir": target_dir,
        }


class SharedReactTsFrontendAdapter(SharedStaticSpaFrontendAdapter):
    """스택 A 도메인 공통 React + TypeScript 사전 빌드 정적 번들 검증 어댑터."""

    def __init__(self, frontend_dir: Path) -> None:
        super().__init__(frontend_dir, frontend_framework="react_ts")


def format_browser_health(counts: dict[str, int] | None) -> str:
    """Report independent counts without inferring a workflow failure."""
    if counts is None:
        return "미측정"
    return (
        f"경고 {counts['console_warnings']} · 오류 {counts['console_errors']} · "
        f"미처리 예외 {counts['uncaught_page_errors']}"
    )


def _status_trace_failures(
    trace: Any,
    required_keys: tuple[str, ...] | None,
    contract: tuple[tuple[str, str], ...] | None,
) -> tuple[list[str], list[str]]:
    """스택들이 같은 잘못된 상태를 기록해도 업무 규칙으로 판별한다."""
    if contract is None:
        return [], []
    expected = dict(contract)
    if (
        not expected or len(expected) != len(contract)
        or any(not key.strip() or not value.strip() for key, value in contract)
        or (required_keys is not None and set(expected) != set(required_keys))
    ):
        return ["invalid_status_trace_contract"], []
    mismatches = [
        key for key, value in contract
        if not isinstance(trace, dict) or trace.get(key) != value
    ]
    return (["business_status_trace_mismatch"] if mismatches else []), mismatches


def evaluate_domain_verification_gate(
    domain_summary: dict[str, Any],
    *,
    require_audit_event_match: bool = False,
    require_no_server_errors: bool = False,
    require_browser_api: bool = False,
    expected_http_keys: tuple[str, ...] | None = None,
    expected_spa_keys: tuple[str, ...] | None = None,
    expected_trace_keys: tuple[str, ...] | None = None,
    expected_status_trace: tuple[tuple[str, str], ...] | None = None,
) -> dict[str, Any]:
    """정상 업무(필수 HTTP·SPA 키)·관측 보호·감사 프라이버시·양방향 요청 ID 완전성·중복(양측)·사용자 정확성·상태 전이·초기화 계보를 모두 반영하는 종합 판정(v4.3 보완).

    어느 한 조건이라도 실패하거나 필수 키·관측·상태 전이·최종 논리 DB 해시가 누락·빈 값이면 `overall_passed=False`를 반환한다.
    """
    failed_gates: list[str] = []
    if not isinstance(domain_summary, dict) or not domain_summary:
        return {
            "gates": {},
            "failed_gates": ["empty_domain_summary"],
            "overall_passed": False,
        }

    nb = domain_summary.get("normal_business") or {}
    dc = domain_summary.get("data_contract") or {}
    corr = dc.get("audit_correlation_summary") or {}
    rl = domain_summary.get("reset_lineage") or {}

    # 1) 필수 업무 검사 (HTTP 필수 키 집합 + Playwright SPA 필수 키 집합 + 누락/빈 입력 차단 — [3-2])
    hx_total = int(nb.get("httpx_checks_total") or 0)
    hx_passed = int(nb.get("httpx_checks_passed") or 0)
    hx_req_total = int(nb.get("httpx_required_total") or 0)
    hx_req_passed = int(nb.get("httpx_required_passed") or 0)
    hx_missing = list(nb.get("httpx_missing_keys") or [])
    hx_checks_map = nb.get("httpx_checks")
    hx_key_set = set(nb.get("httpx_check_keys") or (hx_checks_map.keys() if isinstance(hx_checks_map, dict) else ()))

    hx_expected_ok = True
    if expected_http_keys is not None:
        if len(expected_http_keys) == 0:
            hx_expected_ok = False
        elif isinstance(hx_checks_map, dict):
            hx_expected_ok = all(hx_checks_map.get(k) is True for k in expected_http_keys)
        else:
            hx_expected_ok = all(k in hx_key_set for k in expected_http_keys) and len(hx_missing) == 0

    pw_total = int(nb.get("playwright_required_total") or 0)
    pw_passed = int(nb.get("playwright_required_passed") or 0)
    pw_missing = list(nb.get("playwright_missing_keys") or [])
    pw_checks_map = nb.get("playwright_checks")
    pw_key_set = set(nb.get("playwright_check_keys") or (pw_checks_map.keys() if isinstance(pw_checks_map, dict) else ()))

    pw_expected_ok = True
    if expected_spa_keys is not None:
        if len(expected_spa_keys) == 0:
            pw_expected_ok = False
        elif isinstance(pw_checks_map, dict):
            pw_expected_ok = all(pw_checks_map.get(k) is True for k in expected_spa_keys)
        else:
            pw_expected_ok = all(k in pw_key_set for k in expected_spa_keys) and len(pw_missing) == 0

    business_ok = (
        hx_req_total > 0
        and hx_req_passed == hx_req_total
        and hx_total >= hx_req_total
        and hx_passed == hx_total
        and len(hx_missing) == 0
        and nb.get("httpx_all_passed") is True
        and hx_expected_ok
        and pw_total > 0
        and pw_passed == pw_total
        and len(pw_missing) == 0
        and nb.get("playwright_all_passed") is True
        and pw_expected_ok
    )
    if not business_ok:
        failed_gates.append("required_business_checks_failed_or_missing")

    # 1b) Playwright 핵심 상태 전이 기록 비어있음 차단 ([3-3])
    status_trace = nb.get("playwright_status_trace")
    trace_ok = isinstance(status_trace, dict) and len(status_trace) > 0 and all(
        isinstance(v, str) and bool(v.strip()) for v in status_trace.values()
    )
    if trace_ok and expected_trace_keys is not None:
        trace_ok = len(expected_trace_keys) > 0 and all(
            isinstance(status_trace.get(k), str) and bool(str(status_trace.get(k)).strip())
            for k in expected_trace_keys
        )
    if not trace_ok:
        failed_gates.append("playwright_status_trace_empty_or_incomplete")

    trace_failures, mismatches = _status_trace_failures(
        status_trace, expected_trace_keys, expected_status_trace
    )
    failed_gates.extend(trace_failures)

    # 2) 관측 번들 보호 결과
    bundles_count = int(dc.get("bundles_count") or 0)
    bundle_privacy_ok = bundles_count > 0 and dc.get("all_bundles_protected") is True
    if not bundle_privacy_ok:
        failed_gates.append("observation_bundle_protection_failed")

    # 3) 감사 대조 자료 개인정보 보호 결과
    audit_privacy_ok = dc.get("audit_correlation_privacy_passed") is True
    if not audit_privacy_ok:
        failed_gates.append("audit_correlation_privacy_failed")

    # 4) 요청 ID 결측·미일치·양방향 완전성(관측에만 존재 + SQLite에만 존재 모두 0) 및 빈 관측 차단 ([3-1])
    biz_obs = int(corr.get("business_api_observed_events_count") or 0)
    uniq_req = int(corr.get("unique_business_request_ids_count") or 0)
    matched_req = int(corr.get("matched_business_request_ids_count") or 0)
    missing_req = int(corr.get("missing_request_id_count") if corr.get("missing_request_id_count") is not None else -1)
    unmatched_req = int(
        corr.get("unmatched_business_request_ids_count")
        if corr.get("unmatched_business_request_ids_count") is not None
        else -1
    )
    req_id_integrity_ok = (
        biz_obs > 0
        and uniq_req > 0
        and missing_req == 0
        and unmatched_req == 0
        and matched_req == uniq_req
    )
    if not req_id_integrity_ok:
        failed_gates.append("request_id_missing_or_unmatched_or_empty")

    obs_only_req = int(
        corr.get("observed_only_business_request_ids_count")
        if corr.get("observed_only_business_request_ids_count") is not None
        else -1
    )
    sql_only_req = int(
        corr.get("sqlite_only_business_request_ids_count")
        if corr.get("sqlite_only_business_request_ids_count") is not None
        else -1
    )
    sql_uniq_req = int(corr.get("sqlite_unique_business_request_ids_count") or 0)
    bidirectional_ok = (
        uniq_req > 0
        and sql_uniq_req > 0
        and uniq_req == sql_uniq_req
        and obs_only_req == 0
        and sql_only_req == 0
        and corr.get("bidirectional_completeness_passed") is True
    )
    if not bidirectional_ok:
        failed_gates.append("bidirectional_observation_completeness_failed")

    # 5) 관측 측과 SQLite 측 각각의 요청 ID 중복 여부
    obs_dup = int(
        corr.get("observed_duplicate_request_id_count")
        if corr.get("observed_duplicate_request_id_count") is not None
        else (corr.get("duplicate_request_id_count") if corr.get("duplicate_request_id_count") is not None else -1)
    )
    sql_dup = int(
        corr.get("sqlite_duplicate_request_id_count")
        if corr.get("sqlite_duplicate_request_id_count") is not None
        else -1
    )
    no_dup_ok = obs_dup == 0 and sql_dup == 0
    if not no_dup_ok:
        if obs_dup != 0:
            failed_gates.append("observed_duplicate_request_id_detected")
        if sql_dup != 0:
            failed_gates.append("sqlite_duplicate_request_id_detected")

    # 6) 관측 업무 사용자 정확성 (SQLite 감사 주체와 일치 + UNKNOWN 금지)
    non_auth_checked = int(corr.get("business_non_auth_checked_count") or 0)
    non_auth_mis = int(
        corr.get("business_non_auth_actor_mismatch_count")
        if corr.get("business_non_auth_actor_mismatch_count") is not None
        else -1
    )
    total_actor_mis = int(
        corr.get("total_actor_mismatch_count")
        if corr.get("total_actor_mismatch_count") is not None
        else -1
    )
    unk_actor = int(
        corr.get("unknown_actor_business_events_count")
        if corr.get("unknown_actor_business_events_count") is not None
        else -1
    )
    actor_ok = (
        non_auth_checked > 0
        and non_auth_mis == 0
        and total_actor_mis == 0
        and unk_actor == 0
        and corr.get("actor_accuracy_passed") is True
    )
    if not actor_ok:
        failed_gates.append("observed_actor_accuracy_failed")

    # 7) 초기화 및 실행 메타데이터 일관성 + 초기/최종 논리 DB 상태 변이 검증 ([3-3])
    init_logical_sha = str(rl.get("initial_logical_db_sha256") or "")
    final_logical_sha = str(rl.get("final_logical_db_sha256") or "")
    logical_db_ok = (
        len(init_logical_sha) == 64
        and len(final_logical_sha) == 64
        and init_logical_sha != final_logical_sha
    )
    reset_meta_ok = (
        domain_summary.get("health_before_stop") is True
        and domain_summary.get("health_after_stop") is False
        and domain_summary.get("temp_dir_cleaned_after_stop") is True
        and domain_summary.get("frontend_bundle_ready") is True
        and rl.get("same_seed_reset_matches") is True
        and rl.get("cross_seed_data_changed") is True
        and rl.get("cross_seed_lineage_consistent") is True
        and rl.get("overall_reset_passed") is True
        and logical_db_ok
    )
    if not reset_meta_ok:
        failed_gates.append("reset_or_runtime_metadata_inconsistent")

    gates = {
        "required_business_checks_passed": business_ok,
        "playwright_status_trace_non_empty": trace_ok,
        "observation_bundle_protection_passed": bundle_privacy_ok,
        "audit_correlation_privacy_passed": audit_privacy_ok,
        "request_id_integrity_passed": req_id_integrity_ok,
        "bidirectional_observation_completeness_passed": bidirectional_ok,
        "request_id_no_duplicates_both_sides": no_dup_ok,
        "observed_actor_accuracy_passed": actor_ok,
        "reset_and_runtime_metadata_consistent": reset_meta_ok,
    }
    # Older summaries did not measure these fields. The current Stack A writer requires them.
    if require_audit_event_match or "audit_fields_matched_count" in corr:
        event_match = (
            biz_obs > 0
            and type(corr.get("business_api_observed_events_count")) is int
            and all(type(corr.get(key)) is int and corr[key] == expected for key, expected in (
                ("audit_fields_matched_count", biz_obs),
                ("audit_fields_mismatch_count", 0),
                ("audit_fields_unverified_count", 0),
            ))
        )
        gates["audit_event_match_passed"] = event_match
        if not event_match:
            failed_gates.append("audit_event_mismatch_or_unverified")
    # An accurate audit can faithfully record an outage. Check the outcome separately.
    if require_no_server_errors or "business_api_5xx_count" in corr:
        server_errors = corr.get("business_api_5xx_count")
        valid = type(server_errors) is int and 0 <= server_errors <= biz_obs
        gates["business_api_no_server_errors"] = valid and server_errors == 0
        if not valid:
            failed_gates.append("business_api_server_error_count_invalid")
        elif server_errors:
            failed_gates.append("business_api_server_error")
    if require_browser_api or "browser_api" in nb:
        try:
            issues = BrowserApiCounts.model_validate(nb.get("browser_api")).failure_reasons()
        except ValidationError:
            issues = ["browser_api_counts_invalid"]
        gates["browser_api_complete"] = not issues
        failed_gates.extend(issues)
    if expected_status_trace is not None:
        gates["business_status_trace_matches"] = not trace_failures
    return {
        "status_trace_mismatches": mismatches,
        "gates": gates,
        "failed_gates": failed_gates,
        "overall_passed": len(failed_gates) == 0,
    }


def evaluate_stacks_logical_equivalence(
    stack_summaries: dict[str, dict[str, Any]],
    *,
    required_trace_keys: tuple[str, ...],
    expected_status_trace: tuple[tuple[str, str], ...] | None = None,
) -> dict[str, Any]:
    """다중 기술 스택(A/B 또는 A/B/C)의 논리적 업무 결과 동일성을 검증한다([3-3]).

    - 빈 `playwright_status_trace` 또는 필수 전이 키 누락은 모든 스택이 동일하게 비어 있어도 FAIL.
    - 초기 시드 DB 해시, 초기 논리 DB 해시, 최종 논리 DB 해시(명시적 타임스탬프 열 제외),
      UI/SQLite 상태 전이, 방문 라우트, 각 스택의 `overall_passed`가 모두 충족·일치해야 PASS.
    """
    failed_reasons: list[str] = []
    stack_names = list(stack_summaries.keys())
    if len(stack_names) < 2:
        return {
            "stacks_compared": stack_names,
            "failed_reasons": ["fewer_than_two_stacks_compared"],
            "logical_business_outcome_equivalent": False,
        }

    per_stack_init_sha: dict[str, str] = {}
    per_stack_init_logical_sha: dict[str, str] = {}
    per_stack_final_logical_sha: dict[str, str] = {}
    per_stack_traces: dict[str, dict[str, Any]] = {}
    per_stack_routes: dict[str, list[str]] = {}
    per_stack_pw_events: dict[str, int] = {}
    excluded_cols_union: set[str] = set()

    all_traces_non_empty = True
    all_httpx_passed = True
    all_spa_passed = True
    all_overall_passed = True
    all_mutated_logically = True

    for name, s in stack_summaries.items():
        nb = s.get("normal_business") or {}
        rl = s.get("reset_lineage") or {}
        ru = s.get("resource_usage") or {}

        trace = nb.get("playwright_status_trace")
        trace_failures, _ = _status_trace_failures(trace, required_trace_keys, expected_status_trace)
        failed_reasons.extend(f"{name}:{reason}" for reason in trace_failures)
        if not isinstance(trace, dict) or len(trace) == 0:
            all_traces_non_empty = False
            per_stack_traces[name] = {}
        else:
            per_stack_traces[name] = dict(trace)
            for rk in required_trace_keys:
                val = trace.get(rk)
                if not isinstance(val, str) or not val.strip():
                    all_traces_non_empty = False

        routes = list(nb.get("visited_routes") or [])
        per_stack_routes[name] = routes
        if len(routes) == 0:
            failed_reasons.append(f"{name}:visited_routes_empty")

        init_sha = str(rl.get("initial_sha256") or "")
        init_log = str(rl.get("initial_logical_db_sha256") or "")
        final_log = str(rl.get("final_logical_db_sha256") or "")
        per_stack_init_sha[name] = init_sha
        per_stack_init_logical_sha[name] = init_log
        per_stack_final_logical_sha[name] = final_log
        if len(init_log) != 64 or len(final_log) != 64 or init_log == final_log:
            all_mutated_logically = False

        for c in (rl.get("excluded_timestamp_columns") or ()):
            excluded_cols_union.add(str(c))

        per_stack_pw_events[name] = int(ru.get("network_events_playwright") or 0)
        if nb.get("httpx_all_passed") is not True:
            all_httpx_passed = False
        if nb.get("playwright_all_passed") is not True:
            all_spa_passed = False
        if s.get("overall_passed") is not True or nb.get("overall_passed") is not True:
            all_overall_passed = False

    if not all_traces_non_empty:
        failed_reasons.append("playwright_status_trace_empty_or_missing_required_keys")
    if not all_mutated_logically:
        failed_reasons.append("logical_db_state_missing_or_unmutated")
    if not all_httpx_passed:
        failed_reasons.append("not_all_stacks_httpx_passed")
    if not all_spa_passed:
        failed_reasons.append("not_all_stacks_spa_passed")
    if not all_overall_passed:
        failed_reasons.append("not_all_stacks_overall_passed")

    init_sha_identical = len(set(per_stack_init_sha.values())) == 1 and all(len(v) == 64 for v in per_stack_init_sha.values())
    init_logical_identical = len(set(per_stack_init_logical_sha.values())) == 1 and all(len(v) == 64 for v in per_stack_init_logical_sha.values())
    final_logical_identical = len(set(per_stack_final_logical_sha.values())) == 1 and all(len(v) == 64 for v in per_stack_final_logical_sha.values())

    first_name = stack_names[0]
    traces_identical = all_traces_non_empty and all(per_stack_traces[n] == per_stack_traces[first_name] for n in stack_names[1:])
    routes_identical = len(per_stack_routes[first_name]) > 0 and all(
        per_stack_routes[n] == per_stack_routes[first_name] for n in stack_names[1:]
    )

    if not init_sha_identical:
        failed_reasons.append("initial_seed_db_sha256_mismatch")
    if not init_logical_identical:
        failed_reasons.append("initial_logical_db_sha256_mismatch")
    if not final_logical_identical:
        failed_reasons.append("final_logical_db_sha256_mismatch")
    if not traces_identical:
        failed_reasons.append("spa_status_transitions_mismatch_or_empty")
    if not routes_identical:
        failed_reasons.append("visited_routes_mismatch")

    return {
        "stacks_compared": stack_names,
        "required_trace_keys": list(required_trace_keys),
        "all_status_traces_non_empty_and_complete": all_traces_non_empty,
        "initial_seed_db_sha256_identical": init_sha_identical,
        "initial_logical_db_sha256_identical": init_logical_identical,
        "final_logical_db_sha256_identical": final_logical_identical,
        "spa_status_transitions_identical": traces_identical,
        "visited_routes_identical": routes_identical,
        "all_httpx_passed": all_httpx_passed,
        "all_spa_passed": all_spa_passed,
        "all_overall_passed": all_overall_passed,
        "per_stack_initial_logical_db_sha256": per_stack_init_logical_sha,
        "per_stack_final_logical_db_sha256": per_stack_final_logical_sha,
        "per_stack_playwright_network_events": per_stack_pw_events,
        "excluded_timestamp_columns": sorted(excluded_cols_union) or list(EXCLUDED_LOGICAL_TIMESTAMP_COLUMNS),
        "timestamp_exclusion_rationale": LOGICAL_TIMESTAMP_EXCLUSION_RATIONALE,
        "failed_reasons": failed_reasons,
        "logical_business_outcome_equivalent": len(failed_reasons) == 0,
    }


class SharedStackALifecycleManager(EnvironmentLifecycleManager):
    """스택 A 도메인 공통 로컬 격리 수명주기 관리자.

    P1-1 보완:
    - `reset_state(handle, seed)` 호출 시 DB 재초기화와 함께 `app.state.seed`,
      `app.state.policy_version`, 활성 메타데이터, 반환 `EnvironmentRuntimeHandle`을 동시 갱신한다.
    - `boot` 또는 초기화 중 예외 발생 시에도 임시 SQLite 디렉터리와 서버 자원을 즉시 정리한다.
    """

    def __init__(
        self,
        *,
        db_adapter: DatabaseAdapter,
        app_factory: Callable[..., FastAPI],
        state_hash_fn: Callable[[str], str],
        logical_state_fn: Callable[[str], dict[str, Any]] | None = None,
        frontend_dist_dir: Path,
        instance_prefix: str = "stacka",
        purpose: StackExecutionPurpose = "dev",
    ) -> None:
        self.db_adapter = db_adapter
        self.app_factory = app_factory
        self.state_hash_fn = state_hash_fn
        self.logical_state_fn = logical_state_fn
        self.frontend_dist_dir = frontend_dist_dir
        self.instance_prefix = instance_prefix
        self.purpose = purpose
        self.frontend_adapter = SharedReactTsFrontendAdapter(frontend_dist_dir.parent)
        self._active: dict[str, dict[str, Any]] = {}

    @staticmethod
    def format_policy_version(blueprint: NormalBusinessAppBlueprint, seed: int) -> str:
        return f"{blueprint.version}-seed{seed}"

    def boot(
        self,
        blueprint: NormalBusinessAppBlueprint,
        stack: StackProfileSpec,
        seed: int,
    ) -> EnvironmentRuntimeHandle:
        assert_stack_allowed_for_purpose(stack, self.purpose)
        # A shared backend does not make a Vue profile a React execution.
        if (stack.stack_id != "stack_a_react_ts_fastapi_sqlite"
                or stack.frontend_framework != self.frontend_adapter.frontend_framework
                or stack.backend_framework != "fastapi" or stack.database_engine != "sqlite"):
            raise ValueError("Stack A runtime requires the React, FastAPI and SQLite profile")

        instance_id = f"{self.instance_prefix}-{uuid.uuid4().hex[:8]}"
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"vsai_{instance_id}_"))
        db_path = str(tmp_dir / f"{self.instance_prefix}.sqlite3")
        server: uvicorn.Server | None = None
        thread: threading.Thread | None = None

        try:
            seed_info = self.db_adapter.initialize_and_seed(blueprint, db_path, seed)
            port = find_free_loopback_port()
            policy_ver = self.format_policy_version(blueprint, seed)
            app = self.app_factory(
                db_path=db_path,
                policy_version=policy_ver,
                seed=seed,
                frontend_dist_dir=self.frontend_dist_dir,
                stack_id=stack.stack_id,
            )

            config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
            server = uvicorn.Server(config)
            thread = threading.Thread(target=server.run, name=f"uvicorn-{instance_id}", daemon=True)
            thread.start()

            base_url = f"http://127.0.0.1:{port}"
            handle = EnvironmentRuntimeHandle(
                instance_id=instance_id,
                stack_id=stack.stack_id,
                blueprint_id=blueprint.blueprint_id,
                frontend_base_url=base_url,
                backend_base_url=base_url,
                sqlite_db_path=db_path,
                policy_version=policy_ver,
                active_seed=seed,
            )
            self._active[instance_id] = {
                "server": server,
                "thread": thread,
                "tmp_dir": tmp_dir,
                "blueprint": blueprint,
                "stack_id": stack.stack_id,
                "app": app,
                "handle": handle,
                "active_seed": seed,
                "policy_version": policy_ver,
                "initial_state_sha256": seed_info["initial_state_sha256"],
            }

            deadline = time.monotonic() + 5.0
            ready = False
            while time.monotonic() < deadline:
                if self.healthcheck(handle):
                    ready = True
                    break
                time.sleep(0.05)
            if not ready:
                raise RuntimeError(f"Stack A server failed healthcheck within 5s on {base_url}")
            return handle
        except Exception:
            # 초기화·기동 실패 시 서버와 임시 디렉터리를 누수 없이 정리한다(P1-1).
            self._active.pop(instance_id, None)
            if server is not None:
                server.should_exit = True
            if thread is not None and thread.is_alive():
                thread.join(timeout=3.0)
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

    def reset_state(self, handle: EnvironmentRuntimeHandle, seed: int) -> EnvironmentRuntimeHandle:
        """DB와 감사 로그를 지정 seed로 초기화하고 활성 seed·policy_version 메타데이터를 동기 갱신한다(P1-1)."""
        meta = self._active.get(handle.instance_id)
        if meta is None:
            raise KeyError(f"Unknown active Stack A instance: {handle.instance_id}")
        blueprint: NormalBusinessAppBlueprint = meta["blueprint"]
        new_policy_ver = self.format_policy_version(blueprint, seed)
        info = self.db_adapter.initialize_and_seed(blueprint, handle.sqlite_db_path, seed)
        meta["app"].state.seed = seed
        meta["app"].state.policy_version = new_policy_ver
        meta["active_seed"] = seed
        meta["policy_version"] = new_policy_ver
        meta["initial_state_sha256"] = info["initial_state_sha256"]
        refreshed = handle.model_copy(update={"policy_version": new_policy_ver, "active_seed": seed})
        meta["handle"] = refreshed
        return refreshed

    def get_active_runtime_metadata(self, handle: EnvironmentRuntimeHandle) -> dict[str, Any]:
        """현재 실행 중인 인스턴스의 활성 시드·정책 버전·DB 스냅샷 해시를 반환한다."""
        meta = self._active.get(handle.instance_id)
        if meta is None:
            raise KeyError(f"Unknown active Stack A instance: {handle.instance_id}")
        return {
            "instance_id": handle.instance_id,
            "blueprint_id": handle.blueprint_id,
            "active_seed": int(meta["active_seed"]),
            "policy_version": str(meta["policy_version"]),
            "initial_state_sha256": str(meta["initial_state_sha256"]),
            "current_state_sha256": self.get_current_db_state_sha256(handle),
        }

    def get_current_db_state_sha256(self, handle: EnvironmentRuntimeHandle) -> str:
        return self.state_hash_fn(handle.sqlite_db_path)

    def get_current_logical_db_state(self, handle: EnvironmentRuntimeHandle) -> dict[str, Any]:
        if self.logical_state_fn is not None:
            return self.logical_state_fn(handle.sqlite_db_path)
        return {
            "logical_state_sha256": self.state_hash_fn(handle.sqlite_db_path),
            "excluded_timestamp_columns": [],
            "configured_excluded_columns": [],
            "exclusion_rationale": "fallback_full_state_hash",
            "table_row_counts": {},
        }

    def healthcheck(self, handle: EnvironmentRuntimeHandle) -> bool:
        try:
            with httpx.Client(base_url=handle.backend_base_url, timeout=1.0) as client:
                r = client.get("/api/health")
            return r.status_code == 200 and r.json().get("status") == "ok"
        except Exception:
            return False

    def collect_raw_audit_events(self, handle: EnvironmentRuntimeHandle) -> list[dict[str, Any]]:
        conn = sqlite3.connect(handle.sqlite_db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY event_seq ASC").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def stop(self, handle: EnvironmentRuntimeHandle) -> None:
        meta = self._active.pop(handle.instance_id, None)
        if meta is None:
            return
        server: uvicorn.Server = meta["server"]
        thread: threading.Thread = meta["thread"]
        server.should_exit = True
        thread.join(timeout=3.0)
        tmp_dir: Path = meta["tmp_dir"]
        shutil.rmtree(tmp_dir, ignore_errors=True)


# FastAPI + SQLite 공통 수명주기 관리자 별칭
SharedFastApiSqliteLifecycleManager = SharedStackALifecycleManager

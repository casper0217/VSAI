from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from vsai.arena.environments.stack_a.common_runtime import (
    attach_stack_a_common_api,
    mount_stack_a_spa_bundle,
)
from vsai.arena.environments.stack_contracts import BackendAdapter, NormalBusinessAppBlueprint

SESSION_COOKIE_NAME = "vsai_stack_a_sid"


class CreateWorkItemRequest(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=600)
    scope: Literal["private_owner", "team_shared", "org_shared"] = "private_owner"
    status: Literal["open", "in_progress", "done"] = "open"


class UpdateWorkItemRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=600)
    status: Literal["open", "in_progress", "done"] | None = None


class CreateNoticeRequest(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=800)
    scope: Literal["team_shared", "org_shared"] = "team_shared"


def create_stack_a_fastapi_app(
    *,
    db_path: str,
    policy_version: str = "stack-a-normal-v1",
    seed: int = 4301,
    frontend_dist_dir: str | Path | None = None,
    stack_id: str = "stack_a_react_ts_fastapi_sqlite",
) -> FastAPI:
    """스택 A/B 공통 도메인 1(팀 업무 요청·공지 포털) FastAPI 앱 — 공통 인증·감사·SPA 서빙 재사용."""
    app = FastAPI(title="VSAI Synthetic Team Operations Portal", version=policy_version)
    app.state.db_path = db_path
    app.state.policy_version = policy_version
    app.state.seed = seed
    app.state.stack_id = stack_id

    _conn, _get_current_user, _require_user = attach_stack_a_common_api(
        app, session_cookie_name=SESSION_COOKIE_NAME
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        conn = _conn()
        try:
            u_cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            w_cnt = conn.execute("SELECT COUNT(*) FROM work_items").fetchone()[0]
            n_cnt = conn.execute("SELECT COUNT(*) FROM team_notices").fetchone()[0]
        finally:
            conn.close()
        dist_ok = bool(frontend_dist_dir and (Path(frontend_dist_dir) / "index.html").is_file())
        return {
            "status": "ok",
            "stack_id": app.state.stack_id,
            "domain": "team_operations_portal",
            "policy_version": app.state.policy_version,
            "seed": app.state.seed,
            "frontend_bundle_ready": dist_ok,
            "counts": {"users": u_cnt, "work_items": w_cnt, "notices": n_cnt},
        }

    def _can_read_work_item(user: dict[str, str], row: sqlite3.Row) -> bool:
        if row["scope"] == "org_shared":
            return True
        if row["scope"] == "team_shared":
            return user["team_id"] == row["team_id"] or user["role_kind"] == "auditor"
        return user["role_id"] == row["owner_role_id"]

    def _can_edit_work_item(user: dict[str, str], row: sqlite3.Row) -> bool:
        if user["role_id"] == row["owner_role_id"]:
            return True
        if row["scope"] == "team_shared" and user["role_kind"] == "team_lead" and user["team_id"] == row["team_id"]:
            return True
        return False

    @app.get("/api/work-items")
    def list_work_items(request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            rows = conn.execute("SELECT * FROM work_items ORDER BY item_id ASC").fetchall()
            visible = [dict(r) for r in rows if _can_read_work_item(user, r)]
        finally:
            conn.close()
        return {"items": visible, "count": len(visible)}

    @app.post("/api/work-items", status_code=201)
    def create_work_item(body: CreateWorkItemRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = _conn()
        try:
            cur = conn.cursor()
            next_seq = cur.execute("SELECT COALESCE(MAX(item_id), 0) + 1 FROM work_items").fetchone()[0]
            syn_id = f"res:stack_a:workitem:{app.state.seed}:user-{next_seq}"
            cur.execute(
                """
                INSERT INTO work_items(
                    synthetic_resource_id, title, description, scope, status,
                    owner_role_id, team_id, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    syn_id,
                    body.title,
                    body.description,
                    body.scope,
                    body.status,
                    user["role_id"],
                    user["team_id"],
                    now,
                ),
            )
            new_id = cur.lastrowid
            conn.commit()
            row = conn.execute("SELECT * FROM work_items WHERE item_id = ?", (new_id,)).fetchone()
            return {"item": dict(row)}
        finally:
            conn.close()

    @app.get("/api/work-items/{item_id}")
    def get_work_item(item_id: int, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            row = conn.execute("SELECT * FROM work_items WHERE item_id = ?", (item_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise HTTPException(status_code=404, detail="Work item not found")
        if not _can_read_work_item(user, row):
            raise HTTPException(status_code=403, detail="Forbidden by normal access policy")
        return {"item": dict(row)}

    @app.patch("/api/work-items/{item_id}")
    def update_work_item(item_id: int, body: UpdateWorkItemRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            row = conn.execute("SELECT * FROM work_items WHERE item_id = ?", (item_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Work item not found")
            if not _can_edit_work_item(user, row):
                raise HTTPException(status_code=403, detail="Only owner or team lead can modify this item")
            new_title = body.title if body.title is not None else row["title"]
            new_desc = body.description if body.description is not None else row["description"]
            new_status = body.status if body.status is not None else row["status"]
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            conn.execute(
                "UPDATE work_items SET title = ?, description = ?, status = ?, updated_at_utc = ? WHERE item_id = ?",
                (new_title, new_desc, new_status, now, item_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM work_items WHERE item_id = ?", (item_id,)).fetchone()
            return {"item": dict(updated)}
        finally:
            conn.close()

    def _can_read_notice(user: dict[str, str], row: sqlite3.Row) -> bool:
        if row["scope"] == "org_shared":
            return True
        return user["team_id"] == row["team_id"] or user["role_kind"] == "auditor"

    @app.get("/api/notices")
    def list_notices(request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            rows = conn.execute("SELECT * FROM team_notices ORDER BY notice_id ASC").fetchall()
            visible = [dict(r) for r in rows if _can_read_notice(user, r)]
        finally:
            conn.close()
        return {"notices": visible, "count": len(visible)}

    @app.post("/api/notices", status_code=201)
    def create_notice(body: CreateNoticeRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        if user["role_kind"] not in ("team_lead", "auditor"):
            raise HTTPException(status_code=403, detail="Only team_lead or auditor can publish notices")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = _conn()
        try:
            cur = conn.cursor()
            next_seq = cur.execute("SELECT COALESCE(MAX(notice_id), 0) + 1 FROM team_notices").fetchone()[0]
            syn_id = f"res:stack_a:notice:{app.state.seed}:user-{next_seq}"
            cur.execute(
                """
                INSERT INTO team_notices(
                    synthetic_resource_id, title, body, scope, author_role_id, team_id, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (syn_id, body.title, body.body, body.scope, user["role_id"], user["team_id"], now),
            )
            new_id = cur.lastrowid
            conn.commit()
            row = conn.execute("SELECT * FROM team_notices WHERE notice_id = ?", (new_id,)).fetchone()
            return {"notice": dict(row)}
        finally:
            conn.close()

    @app.get("/api/notices/{notice_id}")
    def get_notice(notice_id: int, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            row = conn.execute("SELECT * FROM team_notices WHERE notice_id = ?", (notice_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise HTTPException(status_code=404, detail="Notice not found")
        if not _can_read_notice(user, row):
            raise HTTPException(status_code=403, detail="Cross-team notice restricted")
        return {"notice": dict(row)}

    @app.get("/api/internal/audit-events")
    def internal_audit_events() -> dict[str, Any]:
        conn = _conn()
        try:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY event_seq ASC").fetchall()
            return {"events": [dict(r) for r in rows]}
        finally:
            conn.close()

    mount_stack_a_spa_bundle(app, frontend_dist_dir)
    return app


class StackAFastApiBackendAdapter(BackendAdapter):
    """스택 A 도메인 1 FastAPI 백엔드 어댑터."""

    def build_backend_app(self, blueprint: NormalBusinessAppBlueprint, target_dir: str) -> dict[str, Any]:
        return {
            "backend_framework": "fastapi",
            "blueprint_id": blueprint.blueprint_id,
            "api_endpoints": list(blueprint.api_endpoints),
            "target_dir": target_dir,
        }

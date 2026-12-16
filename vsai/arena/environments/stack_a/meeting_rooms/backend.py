from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field

from vsai.arena.environments.stack_a.common_runtime import (
    attach_stack_a_common_api,
    mount_stack_a_spa_bundle,
)
from vsai.arena.environments.stack_contracts import BackendAdapter, NormalBusinessAppBlueprint

ROOMS_SESSION_COOKIE_NAME = "vsai_stack_a_rooms_sid"
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class CreateBookingRequest(BaseModel):
    room_id: int
    booking_date: str = Field(min_length=10, max_length=10)
    start_hour: int = Field(ge=9, le=17)
    end_hour: int = Field(ge=10, le=18)
    title: str = Field(min_length=1, max_length=120)
    visibility: Literal["personal", "team"] = "team"
    attendee_count: int = Field(default=2, ge=1, le=100)


class BookingDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=300)


def _format_room(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    try:
        d["equipment"] = json.loads(d.pop("equipment_json", "[]"))
    except Exception:
        d["equipment"] = []
    d["requires_approval"] = bool(d["requires_approval"])
    return d


def create_meeting_rooms_fastapi_app(
    *,
    db_path: str,
    policy_version: str = "stack-a-rooms-normal-v1",
    seed: int = 4401,
    frontend_dist_dir: str | Path | None = None,
    stack_id: str = "stack_a_react_ts_fastapi_sqlite",
) -> FastAPI:
    """도메인 2(회의실 예약 및 승인 시스템) FastAPI 앱 — Stack A/B 공통 백엔드·SQLite·감사·SPA 서빙 재사용."""
    app = FastAPI(title="VSAI Synthetic Meeting Room Booking & Approval System", version=policy_version)
    app.state.db_path = db_path
    app.state.policy_version = policy_version
    app.state.seed = seed
    app.state.stack_id = stack_id

    _conn, _get_current_user, _require_user = attach_stack_a_common_api(
        app, session_cookie_name=ROOMS_SESSION_COOKIE_NAME
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        conn = _conn()
        try:
            u_cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            r_cnt = conn.execute("SELECT COUNT(*) FROM meeting_rooms").fetchone()[0]
            b_cnt = conn.execute("SELECT COUNT(*) FROM room_bookings").fetchone()[0]
        finally:
            conn.close()
        dist_ok = bool(frontend_dist_dir and (Path(frontend_dist_dir) / "index.html").is_file())
        return {
            "status": "ok",
            "stack_id": app.state.stack_id,
            "domain": "meeting_room_booking_and_approval",
            "policy_version": app.state.policy_version,
            "seed": app.state.seed,
            "frontend_bundle_ready": dist_ok,
            "counts": {"users": u_cnt, "rooms": r_cnt, "bookings": b_cnt},
        }

    def _can_approve_booking(user: dict[str, str], booking_row: sqlite3.Row) -> bool:
        if user["role_kind"] == "auditor":
            return True
        return user["role_kind"] == "team_lead" and user["team_id"] == booking_row["team_id"]

    def _can_view_booking(user: dict[str, str], booking_row: sqlite3.Row) -> bool:
        if booking_row["requester_role_id"] == user["role_id"]:
            return True
        if user["role_kind"] == "auditor":
            return True
        if booking_row["visibility"] == "team" and booking_row["team_id"] == user["team_id"]:
            return True
        if user["role_kind"] == "team_lead" and booking_row["team_id"] == user["team_id"]:
            return True
        return False

    @app.get("/api/rooms")
    def list_rooms(request: Request) -> dict[str, Any]:
        _require_user(request)
        conn = _conn()
        try:
            rows = conn.execute("SELECT * FROM meeting_rooms ORDER BY room_id ASC").fetchall()
            rooms = [_format_room(r) for r in rows]
        finally:
            conn.close()
        return {"rooms": rooms, "count": len(rooms)}

    @app.get("/api/rooms/{room_id}")
    def get_room(room_id: int, request: Request) -> dict[str, Any]:
        _require_user(request)
        conn = _conn()
        try:
            row = conn.execute("SELECT * FROM meeting_rooms WHERE room_id = ?", (room_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise HTTPException(status_code=404, detail="Meeting room not found")
        return {"room": _format_room(row)}

    @app.get("/api/rooms/{room_id}/availability")
    def get_room_availability(
        room_id: int,
        request: Request,
        date: str = Query(default="2026-12-20"),
    ) -> dict[str, Any]:
        _require_user(request)
        if not _DATE_RE.match(date):
            raise HTTPException(status_code=400, detail="Invalid date format, expected YYYY-MM-DD")
        conn = _conn()
        try:
            room = conn.execute("SELECT * FROM meeting_rooms WHERE room_id = ?", (room_id,)).fetchone()
            if room is None:
                raise HTTPException(status_code=404, detail="Meeting room not found")
            active_rows = conn.execute(
                """
                SELECT booking_id, start_hour, end_hour, status, team_id
                FROM room_bookings
                WHERE room_id = ? AND booking_date = ? AND status IN ('pending', 'approved')
                ORDER BY start_hour ASC
                """,
                (room_id, date),
            ).fetchall()
        finally:
            conn.close()

        slots: list[dict[str, Any]] = []
        for hr in range(9, 18):
            blocking = [
                r for r in active_rows if int(r["start_hour"]) <= hr < int(r["end_hour"])
            ]
            slots.append(
                {
                    "start_hour": hr,
                    "end_hour": hr + 1,
                    "label": f"{hr:02d}:00-{hr + 1:02d}:00",
                    "available": len(blocking) == 0,
                    "blocking_status": blocking[0]["status"] if blocking else None,
                    "blocking_booking_id": blocking[0]["booking_id"] if blocking else None,
                }
            )
        return {
            "room": _format_room(room),
            "date": date,
            "slots": slots,
            "available_hours": [s["start_hour"] for s in slots if s["available"]],
        }

    @app.post("/api/bookings", status_code=201)
    def create_booking(body: CreateBookingRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        if not _DATE_RE.match(body.booking_date):
            raise HTTPException(status_code=400, detail="Invalid booking_date format, expected YYYY-MM-DD")
        if body.end_hour <= body.start_hour:
            raise HTTPException(status_code=400, detail="end_hour must be greater than start_hour")

        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = _conn()
        try:
            # 시간 중복 경합 방지를 위해 즉시 쓰기 트랜잭션(BEGIN IMMEDIATE) 내에서 겹침 검사
            conn.execute("BEGIN IMMEDIATE")
            room = conn.execute("SELECT * FROM meeting_rooms WHERE room_id = ?", (body.room_id,)).fetchone()
            if room is None:
                conn.rollback()
                raise HTTPException(status_code=404, detail="Meeting room not found")
            if body.attendee_count > int(room["capacity"]):
                conn.rollback()
                raise HTTPException(
                    status_code=400,
                    detail=f"Attendee count {body.attendee_count} exceeds room capacity {room['capacity']}",
                )
            overlap = conn.execute(
                """
                SELECT booking_id, start_hour, end_hour, status
                FROM room_bookings
                WHERE room_id = ?
                  AND booking_date = ?
                  AND status IN ('pending', 'approved')
                  AND start_hour < ?
                  AND end_hour > ?
                LIMIT 1
                """,
                (body.room_id, body.booking_date, body.end_hour, body.start_hour),
            ).fetchone()
            if overlap is not None:
                conn.rollback()
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"Time slot conflict with booking #{overlap['booking_id']} "
                        f"({overlap['start_hour']:02d}:00-{overlap['end_hour']:02d}:00, status={overlap['status']})"
                    ),
                )

            initial_status = "pending" if int(room["requires_approval"]) == 1 else "approved"
            next_seq = conn.execute("SELECT COALESCE(MAX(booking_id), 0) + 1 FROM room_bookings").fetchone()[0]
            syn_id = f"res:stack_a_rooms:booking:{app.state.seed}:user-{next_seq}"
            cur = conn.execute(
                """
                INSERT INTO room_bookings(
                    synthetic_resource_id, room_id, requester_role_id, team_id,
                    booking_date, start_hour, end_hour, title, visibility,
                    attendee_count, status, approver_role_id, decision_note, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    syn_id,
                    body.room_id,
                    user["role_id"],
                    user["team_id"],
                    body.booking_date,
                    body.start_hour,
                    body.end_hour,
                    body.title,
                    body.visibility,
                    body.attendee_count,
                    initial_status,
                    None,
                    "Auto-confirmed (no approval required)" if initial_status == "approved" else "",
                    now,
                ),
            )
            new_id = cur.lastrowid
            conn.commit()
            row = conn.execute(
                """
                SELECT b.*, r.name AS room_name, r.room_code AS room_code
                FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                WHERE b.booking_id = ?
                """,
                (new_id,),
            ).fetchone()
            return {"booking": dict(row)}
        finally:
            conn.close()

    @app.get("/api/bookings/{booking_id}")
    def get_booking(booking_id: int, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            row = conn.execute(
                """
                SELECT b.*, r.name AS room_name, r.room_code AS room_code
                FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                WHERE b.booking_id = ?
                """,
                (booking_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            raise HTTPException(status_code=404, detail="Booking not found")
        if not _can_view_booking(user, row):
            raise HTTPException(status_code=403, detail="Forbidden by normal booking visibility policy")
        return {"booking": dict(row)}

    @app.post("/api/bookings/{booking_id}/decision")
    def decide_booking(booking_id: int, body: BookingDecisionRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = _conn()
        try:
            row = conn.execute("SELECT * FROM room_bookings WHERE booking_id = ?", (booking_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Booking not found")
            if not _can_approve_booking(user, row):
                raise HTTPException(status_code=403, detail="Only team_lead (same team) or auditor can approve/reject")
            if row["status"] != "pending":
                raise HTTPException(
                    status_code=409,
                    detail=f"Booking is already '{row['status']}' and cannot be decided again",
                )
            conn.execute(
                """
                UPDATE room_bookings
                SET status = ?, approver_role_id = ?, decision_note = ?, updated_at_utc = ?
                WHERE booking_id = ?
                """,
                (body.decision, user["role_id"], body.note, now, booking_id),
            )
            conn.commit()
            updated = conn.execute(
                """
                SELECT b.*, r.name AS room_name, r.room_code AS room_code
                FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                WHERE b.booking_id = ?
                """,
                (booking_id,),
            ).fetchone()
            return {"booking": dict(updated)}
        finally:
            conn.close()

    @app.post("/api/bookings/{booking_id}/cancel")
    def cancel_booking(booking_id: int, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = _conn()
        try:
            row = conn.execute("SELECT * FROM room_bookings WHERE booking_id = ?", (booking_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Booking not found")
            is_owner = row["requester_role_id"] == user["role_id"]
            if not (is_owner or _can_approve_booking(user, row)):
                raise HTTPException(status_code=403, detail="Only requester or approver can cancel booking")
            if row["status"] not in ("pending", "approved"):
                raise HTTPException(
                    status_code=409,
                    detail=f"Booking in status '{row['status']}' cannot be cancelled",
                )
            conn.execute(
                "UPDATE room_bookings SET status = 'cancelled', decision_note = ?, updated_at_utc = ? WHERE booking_id = ?",
                (f"Cancelled by {user['role_id']}", now, booking_id),
            )
            conn.commit()
            updated = conn.execute(
                """
                SELECT b.*, r.name AS room_name, r.room_code AS room_code
                FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                WHERE b.booking_id = ?
                """,
                (booking_id,),
            ).fetchone()
            return {"booking": dict(updated)}
        finally:
            conn.close()

    @app.get("/api/schedules/personal")
    def personal_schedule(request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            rows = conn.execute(
                """
                SELECT b.*, r.name AS room_name, r.room_code AS room_code
                FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                WHERE b.requester_role_id = ?
                ORDER BY b.booking_date ASC, b.start_hour ASC, b.booking_id ASC
                """,
                (user["role_id"],),
            ).fetchall()
            items = [dict(r) for r in rows]
        finally:
            conn.close()
        return {"bookings": items, "count": len(items)}

    @app.get("/api/schedules/team")
    def team_schedule(request: Request) -> dict[str, Any]:
        user = _require_user(request)
        conn = _conn()
        try:
            if user["role_kind"] == "auditor":
                rows = conn.execute(
                    """
                    SELECT b.*, r.name AS room_name, r.room_code AS room_code
                    FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                    ORDER BY b.booking_date ASC, b.start_hour ASC, b.booking_id ASC
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT b.*, r.name AS room_name, r.room_code AS room_code
                    FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                    WHERE b.team_id = ? AND (b.visibility = 'team' OR b.requester_role_id = ?)
                    ORDER BY b.booking_date ASC, b.start_hour ASC, b.booking_id ASC
                    """,
                    (user["team_id"], user["role_id"]),
                ).fetchall()
            items = [dict(r) for r in rows]
        finally:
            conn.close()
        return {"bookings": items, "count": len(items), "team_id": user["team_id"]}

    @app.get("/api/approvals/pending")
    def pending_approvals(request: Request) -> dict[str, Any]:
        user = _require_user(request)
        if user["role_kind"] not in ("team_lead", "auditor"):
            raise HTTPException(status_code=403, detail="Only team_lead or auditor can view approval queue")
        conn = _conn()
        try:
            if user["role_kind"] == "auditor":
                rows = conn.execute(
                    """
                    SELECT b.*, r.name AS room_name, r.room_code AS room_code
                    FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                    WHERE b.status = 'pending'
                    ORDER BY b.booking_id ASC
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT b.*, r.name AS room_name, r.room_code AS room_code
                    FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
                    WHERE b.status = 'pending' AND b.team_id = ?
                    ORDER BY b.booking_id ASC
                    """,
                    (user["team_id"],),
                ).fetchall()
            items = [dict(r) for r in rows]
        finally:
            conn.close()
        return {"pending_bookings": items, "count": len(items)}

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


class MeetingRoomsFastApiBackendAdapter(BackendAdapter):
    """스택 A 도메인 2 FastAPI 백엔드 어댑터."""

    def build_backend_app(self, blueprint: NormalBusinessAppBlueprint, target_dir: str) -> dict[str, Any]:
        return {
            "backend_framework": "fastapi",
            "blueprint_id": blueprint.blueprint_id,
            "api_endpoints": list(blueprint.api_endpoints),
            "target_dir": target_dir,
        }

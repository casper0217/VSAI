"""VSAI v4.3 Stack A 도메인 2 — 회의실 예약 및 승인 시스템 (React + TS + FastAPI + SQLite)."""
from __future__ import annotations

from vsai.arena.environments.stack_a.meeting_rooms.backend import (
    ROOMS_SESSION_COOKIE_NAME,
    MeetingRoomsFastApiBackendAdapter,
    create_meeting_rooms_fastapi_app,
)
from vsai.arena.environments.stack_a.meeting_rooms.blueprint import build_meeting_room_booking_blueprint
from vsai.arena.environments.stack_a.meeting_rooms.database import (
    MEETING_ROOMS_STATE_TABLES,
    MeetingRoomsSqliteDatabaseAdapter,
    compute_meeting_rooms_state_sha256,
)
from vsai.arena.environments.stack_a.meeting_rooms.lifecycle import (
    DEFAULT_MEETING_ROOMS_FRONTEND_DIR,
    DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
    MeetingRoomsLifecycleManager,
    MeetingRoomsReactFrontendAdapter,
)

__all__ = [
    "DEFAULT_MEETING_ROOMS_FRONTEND_DIR",
    "DEFAULT_MEETING_ROOMS_FRONTEND_DIST",
    "MEETING_ROOMS_STATE_TABLES",
    "MeetingRoomsFastApiBackendAdapter",
    "MeetingRoomsLifecycleManager",
    "MeetingRoomsReactFrontendAdapter",
    "MeetingRoomsSqliteDatabaseAdapter",
    "ROOMS_SESSION_COOKIE_NAME",
    "build_meeting_room_booking_blueprint",
    "compute_meeting_rooms_state_sha256",
    "create_meeting_rooms_fastapi_app",
]

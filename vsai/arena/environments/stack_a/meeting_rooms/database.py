from __future__ import annotations

import json
import random
import sqlite3
from pathlib import Path
from typing import Any

from vsai.arena.environments.stack_a.common_runtime import (
    SYNTHETIC_USERS,
    compute_sqlite_logical_business_state,
    compute_sqlite_tables_state_sha256,
    init_common_auth_and_audit_tables,
)
from vsai.arena.environments.stack_contracts import DatabaseAdapter, NormalBusinessAppBlueprint

MEETING_ROOMS_STATE_TABLES: tuple[tuple[str, str], ...] = (
    ("users", "role_id"),
    ("meeting_rooms", "room_id"),
    ("room_bookings", "booking_id"),
)


class MeetingRoomsSqliteDatabaseAdapter(DatabaseAdapter):
    """스택 A 도메인 2(회의실 예약 및 승인 시스템) SQLite 데이터베이스 어댑터."""

    def initialize_and_seed(
        self,
        blueprint: NormalBusinessAppBlueprint,
        db_path: str,
        seed: int,
    ) -> dict[str, Any]:
        p = Path(db_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(p))
        try:
            conn.execute("PRAGMA foreign_keys = OFF;")
            conn.executescript(
                """
                DROP TABLE IF EXISTS room_bookings;
                DROP TABLE IF EXISTS meeting_rooms;
                """
            )
            init_common_auth_and_audit_tables(conn)
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(
                """
                CREATE TABLE meeting_rooms (
                    room_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    synthetic_resource_id TEXT NOT NULL UNIQUE,
                    room_code TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    floor_label TEXT NOT NULL,
                    capacity INTEGER NOT NULL CHECK(capacity > 0),
                    equipment_json TEXT NOT NULL,
                    requires_approval INTEGER NOT NULL CHECK(requires_approval IN (0, 1)),
                    owner_team_id TEXT NOT NULL
                );

                CREATE TABLE room_bookings (
                    booking_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    synthetic_resource_id TEXT NOT NULL UNIQUE,
                    room_id INTEGER NOT NULL REFERENCES meeting_rooms(room_id),
                    requester_role_id TEXT NOT NULL REFERENCES users(role_id),
                    team_id TEXT NOT NULL,
                    booking_date TEXT NOT NULL,
                    start_hour INTEGER NOT NULL CHECK(start_hour >= 9 AND start_hour <= 17),
                    end_hour INTEGER NOT NULL CHECK(end_hour >= 10 AND end_hour <= 18 AND end_hour > start_hour),
                    title TEXT NOT NULL,
                    visibility TEXT NOT NULL CHECK(visibility IN ('personal', 'team')),
                    attendee_count INTEGER NOT NULL CHECK(attendee_count > 0),
                    status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected', 'cancelled')),
                    approver_role_id TEXT,
                    decision_note TEXT NOT NULL DEFAULT '',
                    updated_at_utc TEXT NOT NULL
                );
                """
            )

            rng = random.Random(f"vsai-stack-a-rooms-seed:{blueprint.blueprint_id}:{seed}")
            wing = rng.choice(["North", "South", "East", "West"])
            code_num = 200 + rng.randrange(700)
            base_date = "2026-12-20"
            base_ts = "2026-12-16T00:00:00Z"

            rooms_seed = [
                (
                    f"res:stack_a_rooms:room:{seed}:1",
                    f"RM-{code_num}-A",
                    f"{wing} Executive Boardroom",
                    "5F",
                    16,
                    json.dumps(["video_conf", "projector", "whiteboard"]),
                    1,  # 승인 필요
                    "team_alpha",
                ),
                (
                    f"res:stack_a_rooms:room:{seed}:2",
                    f"RM-{code_num}-B",
                    f"{wing} Alpha Focus Pod",
                    "4F",
                    6,
                    json.dumps(["display", "whiteboard"]),
                    0,  # 즉시 확정
                    "team_alpha",
                ),
                (
                    f"res:stack_a_rooms:room:{seed}:3",
                    f"RM-{code_num}-C",
                    f"{wing} Beta Design Studio",
                    "3F",
                    10,
                    json.dumps(["projector", "whiteboard"]),
                    1,  # 승인 필요
                    "team_beta",
                ),
                (
                    f"res:stack_a_rooms:room:{seed}:4",
                    f"RM-{code_num}-D",
                    f"{wing} Townhall Seminar Room",
                    "2F",
                    30,
                    json.dumps(["video_conf", "stage_mic", "projector"]),
                    1,  # 승인 필요
                    "team_audit",
                ),
            ]
            cur = conn.cursor()
            for r in rooms_seed:
                cur.execute(
                    """
                    INSERT INTO meeting_rooms(
                        synthetic_resource_id, room_code, name, floor_label,
                        capacity, equipment_json, requires_approval, owner_team_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    r,
                )

            bookings_seed = [
                # Room 1 (Boardroom), 09:00-11:00 approved (team_alpha) -> overlaps 09-11
                (
                    f"res:stack_a_rooms:booking:{seed}:1",
                    1,
                    "syn_alice",
                    "team_alpha",
                    base_date,
                    9,
                    11,
                    f"[{wing}] Alpha Architecture Review",
                    "team",
                    8,
                    "approved",
                    "syn_carol",
                    "Pre-approved quarterly architecture sync",
                ),
                # Room 1 (Boardroom), 11:00-12:00 pending (syn_bob, team_alpha)
                (
                    f"res:stack_a_rooms:booking:{seed}:2",
                    1,
                    "syn_bob",
                    "team_alpha",
                    base_date,
                    11,
                    12,
                    f"[{wing}] Alpha Sprint Grooming",
                    "team",
                    5,
                    "pending",
                    None,
                    "",
                ),
                # Room 2 (Focus Pod), 13:00-14:00 approved personal (syn_dave, team_beta)
                (
                    f"res:stack_a_rooms:booking:{seed}:3",
                    2,
                    "syn_dave",
                    "team_beta",
                    base_date,
                    13,
                    14,
                    f"[{wing}] Beta 1:1 Private Coaching",
                    "personal",
                    2,
                    "approved",
                    None,
                    "Auto-confirmed focus pod",
                ),
                # Room 3 (Beta Studio), 15:00-16:00 rejected (must NOT block 15:00-16:00 slot!)
                (
                    f"res:stack_a_rooms:booking:{seed}:4",
                    3,
                    "syn_dave",
                    "team_beta",
                    base_date,
                    15,
                    16,
                    f"[{wing}] Beta Cancelled Workshop Draft",
                    "team",
                    6,
                    "rejected",
                    "syn_erin",
                    "Equipment maintenance scheduled",
                ),
            ]
            for b in bookings_seed:
                cur.execute(
                    """
                    INSERT INTO room_bookings(
                        synthetic_resource_id, room_id, requester_role_id, team_id,
                        booking_date, start_hour, end_hour, title, visibility,
                        attendee_count, status, approver_role_id, decision_note, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*b, base_ts),
                )

            conn.commit()
            snap_hash = compute_meeting_rooms_state_sha256(str(p))
            return {
                "db_path": str(p),
                "seed": seed,
                "users_seeded": len(SYNTHETIC_USERS),
                "rooms_seeded": len(rooms_seed),
                "bookings_seeded": len(bookings_seed),
                "default_booking_date": base_date,
                "initial_state_sha256": snap_hash,
            }
        finally:
            conn.close()


def compute_meeting_rooms_state_sha256(db_path: str) -> str:
    """도메인 2 업무 테이블(users/meeting_rooms/room_bookings)의 결정론적 상태 해시를 계산한다."""
    return compute_sqlite_tables_state_sha256(db_path, MEETING_ROOMS_STATE_TABLES)


def compute_meeting_rooms_logical_state(db_path: str) -> dict[str, Any]:
    """도메인 2 업무 테이블의 최종 논리 상태 해시를 계산한다(명시적 타임스탬프 열 제외)."""
    return compute_sqlite_logical_business_state(db_path, MEETING_ROOMS_STATE_TABLES)

from __future__ import annotations

import random
import sqlite3
from pathlib import Path
from typing import Any

from vsai.arena.environments.stack_a.common_runtime import (
    SYNTHETIC_USERS,
    compute_sqlite_logical_business_state,
    compute_sqlite_tables_state_sha256,
    hash_synthetic_passcode,
    init_common_auth_and_audit_tables,
)
from vsai.arena.environments.stack_contracts import DatabaseAdapter, NormalBusinessAppBlueprint

DOMAIN_1_STATE_TABLES: tuple[tuple[str, str], ...] = (
    ("users", "role_id"),
    ("work_items", "item_id"),
    ("team_notices", "notice_id"),
)


class StackASqliteDatabaseAdapter(DatabaseAdapter):
    """스택 A 도메인 1(팀 업무 요청·공지 포털) SQLite 데이터베이스 어댑터."""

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
                DROP TABLE IF EXISTS work_items;
                DROP TABLE IF EXISTS team_notices;
                """
            )
            init_common_auth_and_audit_tables(conn)
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(
                """
                CREATE TABLE work_items (
                    item_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    synthetic_resource_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    scope TEXT NOT NULL CHECK(scope IN ('private_owner', 'team_shared', 'org_shared')),
                    status TEXT NOT NULL CHECK(status IN ('open', 'in_progress', 'done')),
                    owner_role_id TEXT NOT NULL REFERENCES users(role_id),
                    team_id TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE team_notices (
                    notice_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    synthetic_resource_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    scope TEXT NOT NULL CHECK(scope IN ('team_shared', 'org_shared')),
                    author_role_id TEXT NOT NULL REFERENCES users(role_id),
                    team_id TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """
            )

            rng = random.Random(f"vsai-stack-a-seed:{blueprint.blueprint_id}:{seed}")
            base_ts = "2026-12-16T00:00:00Z"
            quarter = rng.choice(["Q1", "Q2", "Q3", "Q4"])
            batch_code = 100 + (rng.randrange(800))

            seed_items = [
                (
                    f"res:stack_a:workitem:{seed}:1",
                    f"[{quarter}-{batch_code}] Alice Private Expense Draft",
                    "Synthetic personal draft visible only to owner syn_alice.",
                    "private_owner",
                    "open",
                    "syn_alice",
                    "team_alpha",
                ),
                (
                    f"res:stack_a:workitem:{seed}:2",
                    f"[{quarter}-{batch_code}] Alpha Sprint Checklist",
                    "Synthetic team-shared checklist visible to all team_alpha members.",
                    "team_shared",
                    "in_progress",
                    "syn_alice",
                    "team_alpha",
                ),
                (
                    f"res:stack_a:workitem:{seed}:3",
                    f"[{quarter}-{batch_code}] Beta Private Forecast",
                    "Synthetic personal item owned by syn_dave in team_beta.",
                    "private_owner",
                    "open",
                    "syn_dave",
                    "team_beta",
                ),
                (
                    f"res:stack_a:workitem:{seed}:4",
                    f"[{quarter}-{batch_code}] Org Holiday Maintenance Schedule",
                    "Synthetic organization-wide shared item visible to all authenticated users.",
                    "org_shared",
                    "done",
                    "syn_carol",
                    "team_alpha",
                ),
            ]
            cur = conn.cursor()
            for row in seed_items:
                cur.execute(
                    """
                    INSERT INTO work_items(
                        synthetic_resource_id, title, description, scope, status,
                        owner_role_id, team_id, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*row, base_ts),
                )

            seed_notices = [
                (
                    f"res:stack_a:notice:{seed}:1",
                    f"[{quarter}] Team Alpha Weekly Sync Notes",
                    "Synthetic team announcement shared within team_alpha.",
                    "team_shared",
                    "syn_carol",
                    "team_alpha",
                ),
                (
                    f"res:stack_a:notice:{seed}:2",
                    f"[{quarter}] Org-Wide Operations Bulletin",
                    "Synthetic organization-wide notice shared across all teams.",
                    "org_shared",
                    "syn_carol",
                    "team_alpha",
                ),
                (
                    f"res:stack_a:notice:{seed}:3",
                    f"[{quarter}] Team Beta Release Calendar",
                    "Synthetic team announcement shared within team_beta.",
                    "team_shared",
                    "syn_dave",
                    "team_beta",
                ),
            ]
            for row in seed_notices:
                cur.execute(
                    """
                    INSERT INTO team_notices(
                        synthetic_resource_id, title, body, scope, author_role_id, team_id, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*row, base_ts),
                )
            conn.commit()
            snap_hash = compute_sqlite_state_sha256(str(p))
            return {
                "db_path": str(p),
                "seed": seed,
                "users_seeded": len(SYNTHETIC_USERS),
                "work_items_seeded": len(seed_items),
                "notices_seeded": len(seed_notices),
                "initial_state_sha256": snap_hash,
            }
        finally:
            conn.close()


def compute_sqlite_state_sha256(db_path: str) -> str:
    """도메인 1 업무 테이블(users/work_items/team_notices)의 결정론적 상태 해시를 계산한다."""
    return compute_sqlite_tables_state_sha256(db_path, DOMAIN_1_STATE_TABLES)


def compute_domain1_logical_state(db_path: str) -> dict[str, Any]:
    """도메인 1 업무 테이블의 최종 논리 상태 해시를 계산한다(명시적 타임스탬프 열 제외)."""
    return compute_sqlite_logical_business_state(db_path, DOMAIN_1_STATE_TABLES)


__all__ = [
    "DOMAIN_1_STATE_TABLES",
    "SYNTHETIC_USERS",
    "StackASqliteDatabaseAdapter",
    "compute_domain1_logical_state",
    "compute_sqlite_state_sha256",
    "hash_synthetic_passcode",
]

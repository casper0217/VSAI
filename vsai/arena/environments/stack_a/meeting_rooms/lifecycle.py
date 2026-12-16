from __future__ import annotations

from pathlib import Path

from vsai.arena.environments.stack_a.common_runtime import (
    SharedReactTsFrontendAdapter,
    SharedStackALifecycleManager,
)
from vsai.arena.environments.stack_a.meeting_rooms.backend import (
    MeetingRoomsFastApiBackendAdapter,
    create_meeting_rooms_fastapi_app,
)
from vsai.arena.environments.stack_a.meeting_rooms.database import (
    MeetingRoomsSqliteDatabaseAdapter,
    compute_meeting_rooms_logical_state,
    compute_meeting_rooms_state_sha256,
)
from vsai.arena.environments.stack_contracts import StackExecutionPurpose

DEFAULT_MEETING_ROOMS_FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"
DEFAULT_MEETING_ROOMS_FRONTEND_DIST = DEFAULT_MEETING_ROOMS_FRONTEND_DIR / "dist"


class MeetingRoomsReactFrontendAdapter(SharedReactTsFrontendAdapter):
    """스택 A 도메인 2 React + TypeScript 프론트엔드 어댑터 (공통 어댑터 재사용)."""

    def __init__(self, frontend_dir: Path | None = None) -> None:
        super().__init__(frontend_dir or DEFAULT_MEETING_ROOMS_FRONTEND_DIR)


class MeetingRoomsLifecycleManager(SharedStackALifecycleManager):
    """스택 A 도메인 2(회의실 예약 및 승인 시스템) 수명주기 관리자 — SharedStackALifecycleManager 재사용."""

    def __init__(
        self,
        *,
        frontend_dist_dir: Path | None = None,
        purpose: StackExecutionPurpose = "dev",
    ) -> None:
        self.backend_adapter = MeetingRoomsFastApiBackendAdapter()
        super().__init__(
            db_adapter=MeetingRoomsSqliteDatabaseAdapter(),
            app_factory=create_meeting_rooms_fastapi_app,
            state_hash_fn=compute_meeting_rooms_state_sha256,
            logical_state_fn=compute_meeting_rooms_logical_state,
            frontend_dist_dir=frontend_dist_dir or DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
            instance_prefix="stacka_rooms",
            purpose=purpose,
        )

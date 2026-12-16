from __future__ import annotations

from pathlib import Path

from vsai.arena.environments.stack_a.common_runtime import (
    SharedFastApiSqliteLifecycleManager,
    SharedStaticSpaFrontendAdapter,
)
from vsai.arena.environments.stack_a.meeting_rooms.database import compute_meeting_rooms_logical_state
from vsai.arena.environments.stack_a.meeting_rooms import (
    MeetingRoomsFastApiBackendAdapter,
    MeetingRoomsSqliteDatabaseAdapter,
    compute_meeting_rooms_state_sha256,
    create_meeting_rooms_fastapi_app,
)
from vsai.arena.environments.stack_contracts import StackExecutionPurpose

DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"
DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIST = DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIR / "dist"


class StackBMeetingRoomsVueFrontendAdapter(SharedStaticSpaFrontendAdapter):
    """스택 B Vue 3 + TypeScript 사전 빌드 정적 번들 검증 어댑터."""

    def __init__(self, frontend_dir: Path | None = None) -> None:
        super().__init__(
            frontend_dir or DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIR,
            frontend_framework="vue",
        )


class StackBMeetingRoomsLifecycleManager(SharedFastApiSqliteLifecycleManager):
    """스택 B(Vue + TS + FastAPI + SQLite) 회의실 예약·승인 수명주기 관리자.

    FastAPI 업무 로직·SQLite 계층·공통 수명주기를 100% 재사용하고 프론트엔드 번들만 Vue로 연결한다.
    """

    def __init__(
        self,
        *,
        frontend_dist_dir: Path | None = None,
        purpose: StackExecutionPurpose = "dev",
    ) -> None:
        self.backend_adapter = MeetingRoomsFastApiBackendAdapter()
        dist = frontend_dist_dir or DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIST
        super().__init__(
            db_adapter=MeetingRoomsSqliteDatabaseAdapter(),
            app_factory=create_meeting_rooms_fastapi_app,
            state_hash_fn=compute_meeting_rooms_state_sha256,
            logical_state_fn=compute_meeting_rooms_logical_state,
            frontend_dist_dir=dist,
            instance_prefix="stackb_rooms",
            purpose=purpose,
        )
        self.frontend_adapter = StackBMeetingRoomsVueFrontendAdapter(dist.parent)

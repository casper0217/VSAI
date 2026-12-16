from __future__ import annotations

from pathlib import Path

from vsai.arena.environments.stack_a.backend import StackAFastApiBackendAdapter, create_stack_a_fastapi_app
from vsai.arena.environments.stack_a.common_runtime import (
    SharedReactTsFrontendAdapter,
    SharedStackALifecycleManager,
)
from vsai.arena.environments.stack_a.database import (
    StackASqliteDatabaseAdapter,
    compute_domain1_logical_state,
    compute_sqlite_state_sha256,
)
from vsai.arena.environments.stack_contracts import StackExecutionPurpose

DEFAULT_STACK_A_FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"
DEFAULT_STACK_A_FRONTEND_DIST = DEFAULT_STACK_A_FRONTEND_DIR / "dist"


class StackAReactFrontendAdapter(SharedReactTsFrontendAdapter):
    """스택 A 도메인 1 React + TypeScript 프론트엔드 어댑터 (공통 어댑터 재사용)."""

    def __init__(self, frontend_dir: Path | None = None) -> None:
        super().__init__(frontend_dir or DEFAULT_STACK_A_FRONTEND_DIR)


class StackALifecycleManager(SharedStackALifecycleManager):
    """스택 A 도메인 1(팀 업무 요청·공지 포털) 수명주기 관리자 — SharedStackALifecycleManager 재사용."""

    def __init__(
        self,
        *,
        frontend_dist_dir: Path | None = None,
        purpose: StackExecutionPurpose = "dev",
    ) -> None:
        self.backend_adapter = StackAFastApiBackendAdapter()
        super().__init__(
            db_adapter=StackASqliteDatabaseAdapter(),
            app_factory=create_stack_a_fastapi_app,
            state_hash_fn=compute_sqlite_state_sha256,
            logical_state_fn=compute_domain1_logical_state,
            frontend_dist_dir=frontend_dist_dir or DEFAULT_STACK_A_FRONTEND_DIST,
            instance_prefix="stacka",
            purpose=purpose,
        )

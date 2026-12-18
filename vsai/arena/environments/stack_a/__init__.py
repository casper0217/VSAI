"""VSAI v4.3 Stack A — React + TypeScript + FastAPI + SQLite 정상 업무용 합성 웹 환경."""
from __future__ import annotations

from vsai.arena.environments.stack_a.backend import StackAFastApiBackendAdapter, create_stack_a_fastapi_app
from vsai.arena.environments.stack_a.blueprint import build_default_stack_a_blueprint
from vsai.arena.environments.stack_a.common_runtime import (
    SharedFastApiSqliteLifecycleManager,
    SharedReactTsFrontendAdapter,
    SharedStackALifecycleManager,
    SharedStaticSpaFrontendAdapter,
    compute_sqlite_logical_business_state,
    evaluate_domain_verification_gate,
    evaluate_stacks_logical_equivalence,
)
from vsai.arena.environments.stack_a.database import (
    SYNTHETIC_USERS,
    StackASqliteDatabaseAdapter,
    compute_sqlite_state_sha256,
)
from vsai.arena.environments.stack_a.lifecycle import (
    DEFAULT_STACK_A_FRONTEND_DIR,
    DEFAULT_STACK_A_FRONTEND_DIST,
    StackALifecycleManager,
    StackAReactFrontendAdapter,
)
__all__ = [
    "DEFAULT_STACK_A_FRONTEND_DIR",
    "DEFAULT_STACK_A_FRONTEND_DIST",
    "SYNTHETIC_USERS",
    "SharedFastApiSqliteLifecycleManager",
    "SharedReactTsFrontendAdapter",
    "SharedStackALifecycleManager",
    "SharedStaticSpaFrontendAdapter",
    "StackAFastApiBackendAdapter",
    "StackALifecycleManager",
    "StackAReactFrontendAdapter",
    "StackASqliteDatabaseAdapter",
    "build_default_stack_a_blueprint",
    "compute_sqlite_logical_business_state",
    "compute_sqlite_state_sha256",
    "create_stack_a_fastapi_app",
    "evaluate_domain_verification_gate",
    "evaluate_stacks_logical_equivalence",
]

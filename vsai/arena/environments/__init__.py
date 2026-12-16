"""Arena 격리 합성 웹 환경 런타임 및 v4.3 다중 기술 스택 환경 계약."""
from __future__ import annotations

from vsai.arena.environments.stack_contracts import (
    ALLOWED_STACK_EXECUTION_PURPOSES,
    DEFAULT_V43_STACK_CATALOG,
    EXPECTED_STACK_TECH_COMBOS,
    HELDOUT_ONLY_TECH_COMBO,
    BackendAdapter,
    BusinessEntityField,
    BusinessEntitySchema,
    BusinessWorkflowStep,
    DatabaseAdapter,
    EnvironmentLifecycleManager,
    EnvironmentRuntimeHandle,
    FrontendAdapter,
    NormalBusinessAppBlueprint,
    StackExecutionPurpose,
    StackProfileId,
    StackProfileSpec,
    assert_stack_allowed_for_purpose,
)
from vsai.arena.isolated_workspace_app import IsolatedWorkspaceApp

__all__ = [
    "ALLOWED_STACK_EXECUTION_PURPOSES",
    "BackendAdapter",
    "BusinessEntityField",
    "BusinessEntitySchema",
    "BusinessWorkflowStep",
    "DEFAULT_V43_STACK_CATALOG",
    "DatabaseAdapter",
    "EXPECTED_STACK_TECH_COMBOS",
    "EnvironmentLifecycleManager",
    "EnvironmentRuntimeHandle",
    "FrontendAdapter",
    "HELDOUT_ONLY_TECH_COMBO",
    "IsolatedWorkspaceApp",
    "NormalBusinessAppBlueprint",
    "StackExecutionPurpose",
    "StackProfileId",
    "StackProfileSpec",
    "assert_stack_allowed_for_purpose",
]

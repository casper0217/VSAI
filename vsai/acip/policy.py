from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from vsai.acip.schemas import ExecutionMode, PolicyDecision


@dataclass(frozen=True)
class ToolSpec:
    """Tool Registry에 등록된 도구 스펙 (허용 모드 및 필수 인자 고정)."""

    tool_id: str
    allowed_modes: frozenset[ExecutionMode]
    required_args: frozenset[str] = field(default_factory=frozenset)
    forbidden_arg_keys: frozenset[str] = frozenset({"shell_cmd", "raw_command"})


class PolicyViolationError(PermissionError):
    """정책 엔진이 차단(DENY) 결정을 내렸을 때 발생하는 예외."""


class PolicyEngine:
    """Fail-closed(기본 차단) 독립 정책 엔진 및 Tool Registry."""

    def __init__(
        self,
        run_id: str,
        mode: ExecutionMode = ExecutionMode.OFFLINE_MOCK,
        model_version: str = "mock-llm-v1",
        approval_expires_at: datetime | None = None,
        allowed_scopes: set[str] | None = None,
    ) -> None:
        self.run_id = run_id
        self.mode = mode
        self.model_version = model_version
        self.approval_expires_at = approval_expires_at
        self.allowed_scopes = allowed_scopes or {"synthetic_offline", "localhost", "127.0.0.1"}
        self.decisions: list[PolicyDecision] = []
        self._registry: dict[str, ToolSpec] = {}
        self._config_hash = hashlib.sha256(
            json.dumps(
                {"mode": mode.value, "scopes": sorted(self.allowed_scopes)},
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:16]

        # 기본 안전한 오프라인 도구만 등록
        self.register_tool(
            ToolSpec(
                tool_id="offline_ingest",
                allowed_modes=frozenset({ExecutionMode.OFFLINE_MOCK, ExecutionMode.LOCAL_LAB}),
                required_args=frozenset({"dataset_path"}),
            )
        )
        self.register_tool(
            ToolSpec(
                tool_id="rule_evidence_check",
                allowed_modes=frozenset({ExecutionMode.OFFLINE_MOCK, ExecutionMode.LOCAL_LAB}),
                required_args=frozenset({"observation_id"}),
            )
        )
        self.register_tool(
            ToolSpec(
                tool_id="mock_llm_analyze",
                allowed_modes=frozenset({ExecutionMode.OFFLINE_MOCK}),
                required_args=frozenset({"observation_id"}),
            )
        )

    def register_tool(self, spec: ToolSpec) -> None:
        self._registry[spec.tool_id] = spec

    def authorize(
        self,
        tool_id: str,
        args: dict[str, Any] | None = None,
        scope: str = "synthetic_offline",
    ) -> PolicyDecision:
        """도구 실행 전 독립 검증. 미등록/만료/범위위반/인자오류 시 무조건 DENY(Fail-closed)."""
        args = args or {}

        # 1. 승인 유효 기간 만료 체크
        if self.approval_expires_at is not None:
            if datetime.now(timezone.utc) > self.approval_expires_at:
                return self._record(tool_id, "DENY", "approval_expired")

        # 2. 미등록 도구 차단 (임의 셸 실행 등 원천 금지)
        spec = self._registry.get(tool_id)
        if spec is None:
            return self._record(tool_id, "DENY", f"unregistered_tool:{tool_id}")

        # 3. 현재 실행 모드 허용 여부
        if self.mode not in spec.allowed_modes:
            return self._record(
                tool_id,
                "DENY",
                f"mode_not_allowed:{self.mode.value}_for_{tool_id}",
            )

        # 4. 범위(Scope) 검증
        if scope not in self.allowed_scopes:
            return self._record(tool_id, "DENY", f"scope_violation:{scope}")

        # 5. 금지된 인자 키 및 필수 인자 스키마 검증
        if any(k in args for k in spec.forbidden_arg_keys):
            return self._record(tool_id, "DENY", "forbidden_argument_detected")

        missing = [k for k in spec.required_args if k not in args or args[k] in (None, "")]
        if missing:
            return self._record(tool_id, "DENY", f"missing_required_args:{','.join(sorted(missing))}")

        return self._record(tool_id, "ALLOW", "policy_checks_passed")

    def require_allow(
        self,
        tool_id: str,
        args: dict[str, Any] | None = None,
        scope: str = "synthetic_offline",
    ) -> PolicyDecision:
        decision = self.authorize(tool_id, args=args, scope=scope)
        if decision.decision != "ALLOW":
            raise PolicyViolationError(f"정책 차단({tool_id}): {decision.reason}")
        return decision

    def _record(self, tool_id: str, decision: str, reason: str) -> PolicyDecision:
        rec = PolicyDecision(
            run_id=self.run_id,
            model_version=self.model_version,
            config_hash=self._config_hash,
            tool_id=tool_id,
            decision=decision,  # type: ignore[arg-type]
            reason=reason,
        )
        self.decisions.append(rec)
        return rec

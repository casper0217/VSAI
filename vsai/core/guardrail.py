from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from vsai.configs.settings import ScopeConfig


class ScopeViolationError(PermissionError):
    """허용되지 않은 호스트로 요청을 시도했을 때 발생하는 예외."""


class Guardrail:
    """Allowlist 검증, Rate Limiting, 감사 로그(Audit Log)를 강제하는 계층."""

    def __init__(self, config: ScopeConfig) -> None:
        self.config = config
        self._min_interval = 1.0 / config.rate_limit_rps
        self._last_request_ts = 0.0
        self._lock = asyncio.Lock()

        log_path = Path(config.audit_log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_path = log_path

    def validate_url(self, url: str) -> None:
        """URL의 호스트가 Allowlist에 포함되어 있는지 검증."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolationError(f"허용되지 않은 스킴입니다: {parsed.scheme}")

        hostname = (parsed.hostname or "").lower()
        allowed = {h.lower() for h in self.config.allowed_hosts}
        if hostname not in allowed:
            self.record_audit("BLOCKED", url, reason="host_not_in_allowlist")
            raise ScopeViolationError(
                f"Allowlist에 없는 호스트입니다: {hostname} (허용: {sorted(allowed)})"
            )

    async def acquire(self, url: str) -> None:
        """URL 검증 후 Rate Limit 간격을 준수하여 요청 허가."""
        self.validate_url(url)
        async with self._lock:
            now = time.monotonic()
            wait_time = self._min_interval - (now - self._last_request_ts)
            if wait_time > 0:
                await asyncio.sleep(wait_time)
            self._last_request_ts = time.monotonic()

    def record_audit(self, action: str, target: str, **meta: object) -> None:
        """모든 동작을 JSONL 감사 로그로 기록."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "target": target,
            **meta,
        }
        with self._log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

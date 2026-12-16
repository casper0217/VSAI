"""VSAI v4.3 Stack C(React + TypeScript + Express + SQLite) 회의실 예약·승인 수명주기 관리자.

- 프론트엔드 번들은 Stack A의 컴파일된 React+TypeScript(`dist/`)를 100% 재사용한다.
- 백엔드 서버만 Node.js Express + 내장 `node:sqlite`로 독립 기동하며,
  Stack A/B와 동일한 `EnvironmentLifecycleManager` 인터페이스, SQLite 시드·초기화 계보,
  `X-Request-Id` 감사 로그, 임시 자원 정리를 제공한다.
- Stack D(`vue + express + sqlite`)는 `assert_stack_allowed_for_purpose`로 개발·학습 목적 실행을 차단한다.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from vsai.arena.environments.stack_a.common_runtime import (
    SharedReactTsFrontendAdapter,
    find_free_loopback_port,
)
from vsai.arena.environments.stack_a.meeting_rooms import (
    DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
    MeetingRoomsSqliteDatabaseAdapter,
    compute_meeting_rooms_state_sha256,
)
from vsai.arena.environments.stack_a.meeting_rooms.database import compute_meeting_rooms_logical_state
from vsai.arena.environments.stack_contracts import (
    BackendAdapter,
    EnvironmentLifecycleManager,
    EnvironmentRuntimeHandle,
    NormalBusinessAppBlueprint,
    StackExecutionPurpose,
    StackProfileSpec,
    assert_stack_allowed_for_purpose,
)

DEFAULT_STACK_C_SERVER_DIR = Path(__file__).resolve().parent / "server"
DEFAULT_STACK_C_SERVER_SCRIPT = DEFAULT_STACK_C_SERVER_DIR / "server.mjs"


class MeetingRoomsExpressBackendAdapter(BackendAdapter):
    """스택 C 도메인 2 Node.js Express + SQLite 백엔드 어댑터."""

    def __init__(self, server_dir: Path | None = None) -> None:
        self.server_dir = server_dir or DEFAULT_STACK_C_SERVER_DIR
        self.server_script = self.server_dir / "server.mjs"

    def build_backend_app(self, blueprint: NormalBusinessAppBlueprint, target_dir: str) -> dict[str, Any]:
        node_modules_express = self.server_dir / "node_modules" / "express"
        return {
            "backend_framework": "express",
            "blueprint_id": blueprint.blueprint_id,
            "server_script": str(self.server_script),
            "backend_ready": self.server_script.is_file() and node_modules_express.is_dir(),
            "api_endpoints": list(blueprint.api_endpoints),
            "target_dir": target_dir,
        }


def _write_meta_atomic(meta_path: Path, payload: dict[str, Any]) -> None:
    tmp_path = meta_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, meta_path)


class StackCMeetingRoomsLifecycleManager(EnvironmentLifecycleManager):
    """스택 C(React+TS + Express + SQLite) 회의실 예약·승인 로컬 격리 수명주기 관리자."""

    def __init__(
        self,
        *,
        frontend_dist_dir: Path | None = None,
        server_dir: Path | None = None,
        purpose: StackExecutionPurpose = "dev",
    ) -> None:
        self.purpose = purpose
        self.db_adapter = MeetingRoomsSqliteDatabaseAdapter()
        self.frontend_dist_dir = frontend_dist_dir or DEFAULT_MEETING_ROOMS_FRONTEND_DIST
        self.frontend_adapter = SharedReactTsFrontendAdapter(self.frontend_dist_dir.parent)
        self.backend_adapter = MeetingRoomsExpressBackendAdapter(server_dir)
        self.server_script = self.backend_adapter.server_script
        self.state_hash_fn = compute_meeting_rooms_state_sha256
        self.logical_state_fn = compute_meeting_rooms_logical_state
        self.instance_prefix = "stackc_rooms"
        self._active: dict[str, dict[str, Any]] = {}

    @staticmethod
    def format_policy_version(blueprint: NormalBusinessAppBlueprint, seed: int) -> str:
        return f"{blueprint.version}-seed{seed}"

    def boot(
        self,
        blueprint: NormalBusinessAppBlueprint,
        stack: StackProfileSpec,
        seed: int,
    ) -> EnvironmentRuntimeHandle:
        assert_stack_allowed_for_purpose(stack, self.purpose)
        if stack.backend_framework != "express" or stack.database_engine != "sqlite":
            raise ValueError(
                f"StackCMeetingRoomsLifecycleManager requires express+sqlite backend, "
                f"got {stack.stack_id} ({stack.backend_framework}+{stack.database_engine})"
            )
        if not self.server_script.is_file():
            raise FileNotFoundError(f"Stack C Express server script not found: {self.server_script}")

        instance_id = f"{self.instance_prefix}-{uuid.uuid4().hex[:8]}"
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"vsai_{instance_id}_"))
        db_path = str(tmp_dir / f"{self.instance_prefix}.sqlite3")
        meta_path = tmp_dir / "runtime_meta.json"
        proc: subprocess.Popen[bytes] | None = None

        try:
            seed_info = self.db_adapter.initialize_and_seed(blueprint, db_path, seed)
            port = find_free_loopback_port()
            policy_ver = self.format_policy_version(blueprint, seed)
            _write_meta_atomic(
                meta_path,
                {
                    "active_seed": seed,
                    "policy_version": policy_ver,
                    "stack_id": stack.stack_id,
                    "blueprint_id": blueprint.blueprint_id,
                },
            )

            env = {
                **os.environ,
                "VSAI_PORT": str(port),
                "VSAI_DB_PATH": db_path,
                "VSAI_META_PATH": str(meta_path),
                "VSAI_FRONTEND_DIST_DIR": str(self.frontend_dist_dir),
            }
            proc = subprocess.Popen(
                ["node", "--no-warnings", str(self.server_script)],
                cwd=str(self.server_script.parent),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            base_url = f"http://127.0.0.1:{port}"
            handle = EnvironmentRuntimeHandle(
                instance_id=instance_id,
                stack_id=stack.stack_id,
                blueprint_id=blueprint.blueprint_id,
                frontend_base_url=base_url,
                backend_base_url=base_url,
                sqlite_db_path=db_path,
                policy_version=policy_ver,
                active_seed=seed,
            )
            self._active[instance_id] = {
                "proc": proc,
                "tmp_dir": tmp_dir,
                "meta_path": meta_path,
                "blueprint": blueprint,
                "stack_id": stack.stack_id,
                "handle": handle,
                "active_seed": seed,
                "policy_version": policy_ver,
                "initial_state_sha256": seed_info["initial_state_sha256"],
            }

            deadline = time.monotonic() + 6.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    stderr_out = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace")
                    raise RuntimeError(f"Stack C Express server exited prematurely (rc={proc.returncode}): {stderr_out}")
                if self.healthcheck(handle):
                    ready = True
                    break
                time.sleep(0.05)
            if not ready:
                raise RuntimeError(f"Stack C Express server failed healthcheck within 6s on {base_url}")
            return handle
        except Exception:
            self._active.pop(instance_id, None)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

    def reset_state(self, handle: EnvironmentRuntimeHandle, seed: int) -> EnvironmentRuntimeHandle:
        meta = self._active.get(handle.instance_id)
        if meta is None:
            raise KeyError(f"Unknown active Stack C instance: {handle.instance_id}")
        blueprint: NormalBusinessAppBlueprint = meta["blueprint"]
        new_policy_ver = self.format_policy_version(blueprint, seed)
        info = self.db_adapter.initialize_and_seed(blueprint, handle.sqlite_db_path, seed)
        _write_meta_atomic(
            meta["meta_path"],
            {
                "active_seed": seed,
                "policy_version": new_policy_ver,
                "stack_id": meta["stack_id"],
                "blueprint_id": blueprint.blueprint_id,
            },
        )
        meta["active_seed"] = seed
        meta["policy_version"] = new_policy_ver
        meta["initial_state_sha256"] = info["initial_state_sha256"]
        refreshed = handle.model_copy(update={"policy_version": new_policy_ver, "active_seed": seed})
        meta["handle"] = refreshed
        return refreshed

    def get_active_runtime_metadata(self, handle: EnvironmentRuntimeHandle) -> dict[str, Any]:
        meta = self._active.get(handle.instance_id)
        if meta is None:
            raise KeyError(f"Unknown active Stack C instance: {handle.instance_id}")
        return {
            "instance_id": handle.instance_id,
            "blueprint_id": handle.blueprint_id,
            "active_seed": int(meta["active_seed"]),
            "policy_version": str(meta["policy_version"]),
            "initial_state_sha256": str(meta["initial_state_sha256"]),
            "current_state_sha256": self.get_current_db_state_sha256(handle),
        }

    def get_current_db_state_sha256(self, handle: EnvironmentRuntimeHandle) -> str:
        return self.state_hash_fn(handle.sqlite_db_path)

    def get_current_logical_db_state(self, handle: EnvironmentRuntimeHandle) -> dict[str, Any]:
        return self.logical_state_fn(handle.sqlite_db_path)

    def healthcheck(self, handle: EnvironmentRuntimeHandle) -> bool:
        try:
            with httpx.Client(base_url=handle.backend_base_url, timeout=1.0) as client:
                r = client.get("/api/health")
            return r.status_code == 200 and r.json().get("status") == "ok"
        except Exception:
            return False

    def collect_raw_audit_events(self, handle: EnvironmentRuntimeHandle) -> list[dict[str, Any]]:
        conn = sqlite3.connect(handle.sqlite_db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY event_seq ASC").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def stop(self, handle: EnvironmentRuntimeHandle) -> None:
        meta = self._active.pop(handle.instance_id, None)
        if meta is None:
            return
        proc: subprocess.Popen[bytes] = meta["proc"]
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        shutil.rmtree(meta["tmp_dir"], ignore_errors=True)

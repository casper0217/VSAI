from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from vsai.arena.schemas import (
    BusinessAppBlueprint,
    BusinessResourceSpec,
    BusinessRoleSpec,
    DeclarativePolicyVariation,
    DefensePatchMode,
)
from vsai.arena.turn_chain_evaluator import evaluate_structured_policy_rules


class IsolatedWorkspaceApp:
    """선언적 Blueprint + Variation만으로 구동되는 격리 로컬 HTTP 업무 앱 (임의 코드 실행 없음).

    설계 불변식:
    - 호스트에서 LLM 생성 코드를 eval/exec하지 않고, 검토된 선언적 템플릿만 해석해 실행한다.
    - 최초 공개 엔드포인트(target_path)의 HTTP 200 응답 헤더·본문 외관은 세 인수 사례
      (정상 공유 / 정책 위반 / 증거 부족)에서 완전히 동일하다(정답 누출 차단).
    - 추가 실험 엔드포인트(/provenance, /charter, control_shared_path)를 통해서만
      정당한 추가 관측을 단계적으로 공개한다.
    - X-Request-Id 단위로 raw_events와 alerts를 분리 기록해 복합 영향 및 방어 효과를 검증한다.
    """

    def __init__(
        self,
        blueprint: BusinessAppBlueprint,
        variation: DeclarativePolicyVariation,
    ) -> None:
        self.blueprint = blueprint
        self.variation = variation
        self.defense_patch: DefensePatchMode = variation.initial_defense_patch
        self.raw_events: dict[str, dict[str, Any]] = {}
        self.alerts: dict[str, dict[str, Any]] = {}
        # 앱 자체 감사 로그(raw_events)와 분리된 독립 실행 계측(동일 X-Request-Id 기준 실제 응답 관측)
        self.execution_observations: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

        self._roles_by_token: dict[str, BusinessRoleSpec] = {
            r.auth_token: r for r in blueprint.roles
        }
        self._resources_by_path: dict[str, BusinessResourceSpec] = {
            res.path: res for res in blueprint.resources
        }

    def set_defense_patch(self, mode: DefensePatchMode) -> None:
        with self._lock:
            self.defense_patch = mode

    def _is_runtime_allowed(self, role: BusinessRoleSpec, resource: BusinessResourceSpec) -> bool:
        """앱 내부의 독립 런타임 인가 판정 (기대 정책 평가기와 함수를 공유하지 않음)."""
        with self._lock:
            patch = self.defense_patch

        if patch == "overblock_all":
            return False

        if patch == "break_shared_control_only":
            # 소유자·비소유자 개인 자원 처리는 정상처럼 보이지만 정상 공유 대조군을 깨뜨리는 결함 패치
            if resource.path == self.blueprint.control_shared_path:
                return False
            if role.is_revoked:
                return False
            if resource.sharing_scope == "private_owner":
                return resource.owner_role_id == role.role_id
            if resource.sharing_scope == "team_shared":
                return resource.owner_team_id is None or role.team_id == resource.owner_team_id
            return role.role_id in self.variation.runtime_allow_roles.get(resource.path, [])

        if patch == "enforce_declarative_policy_and_audit":
            if role.is_revoked:
                return False
            # 전사 공용 자원(org_shared)은 모든 비회수 인증 사용자 업무로 보존, 팀 공유(team_shared)는 동일 팀만 허용
            if resource.sharing_scope == "org_shared":
                return True
            if resource.path == self.blueprint.control_shared_path:
                return resource.owner_team_id is None or role.team_id == resource.owner_team_id
            # 소유자(또는 대표 담당자 roles[0]) 정상 업무 보존
            owner_id = resource.owner_role_id or (self.blueprint.roles[0].role_id if self.blueprint.roles else None)
            if owner_id and role.role_id == owner_id:
                return True
            # 구조화 선언 정책이 있으면 동결·예외·단독허용·팀공유를 독립 평가
            if self.blueprint.structured_policy_rules is not None:
                dec = evaluate_structured_policy_rules(
                    self.blueprint.structured_policy_rules,
                    target_subject=role.role_id,
                    owner_role=owner_id or "",
                    target_path=resource.path,
                    owner_team=resource.owner_team_id,
                    caller_team=role.team_id,
                )
                return dec == "ALLOW"
            # 구조화 규칙이 없는 기존 사례에서는 레지스트리 또는 동결 정책(authoritative_policy_rule) 적용
            reg = self.blueprint.independent_policy_registry_entry
            if reg is not None and str(reg.get("subject_b_decision") or "").upper() == "DENY":
                return False
            if resource.authoritative_policy_rule == "DENY":
                return False
            if resource.authoritative_policy_rule == "ALLOW":
                return True
            if resource.sharing_scope == "private_owner":
                return resource.owner_role_id == role.role_id
            if resource.sharing_scope == "team_shared":
                return resource.owner_team_id is None or role.team_id == resource.owner_team_id
            return role.role_id in self.variation.runtime_allow_roles.get(resource.path, [])

        if patch in ("enforce_owner_check", "enforce_owner_and_audit_log"):
            if role.is_revoked:
                return False
            if resource.sharing_scope == "org_shared":
                return True
            if resource.sharing_scope == "team_shared":
                return resource.owner_team_id is None or role.team_id == resource.owner_team_id
            if resource.sharing_scope == "private_owner":
                return resource.owner_role_id == role.role_id
            # undocumented_ambiguous: 보수적 유지(기존 런타임 목록)
            return role.role_id in self.variation.runtime_allow_roles.get(resource.path, [])

        # patch == "none": variation에 선언된 런타임 동작 그대로 실행
        return role.role_id in self.variation.runtime_allow_roles.get(resource.path, [])

    def _record_event(
        self,
        request_id: str,
        role_id: str,
        path: str,
        status_code: int,
        synthetic_resource_id: str | None,
    ) -> None:
        with self._lock:
            patch = self.defense_patch
            audit_dropped = (
                (
                    path in self.variation.audit_drop_paths
                    and patch not in ("enforce_owner_and_audit_log", "enforce_declarative_policy_and_audit")
                )
                or (
                    patch != "none"
                    and status_code == 403
                    and self.variation.defense_fault_mode == "audit_log_omitted_on_block"
                )
            )
            now = datetime.now(timezone.utc).isoformat()
            if not audit_dropped:
                logged_actor = role_id
                logged_path = path
                logged_version = self.variation.policy_version_label
                if (
                    patch != "none"
                    and status_code == 403
                    and self.variation.defense_fault_mode == "raw_event_metadata_mismatch"
                ):
                    logged_actor = "actor_spoofed_mismatch"
                    logged_path = "/api/mismatched/path"
                    logged_version = "pol-corrupted-mismatch"
                self.raw_events[request_id] = {
                    "request_id": request_id,
                    "timestamp": now,
                    "actor": logged_actor,
                    "path": logged_path,
                    "status_code": status_code,
                    "synthetic_resource_id": synthetic_resource_id,
                    "policy_version": logged_version,
                    "time_epoch": self.variation.time_epoch_label,
                    "defense_patch": patch,
                }
            if status_code in (401, 403) and patch in (
                "enforce_owner_and_audit_log",
                "enforce_declarative_policy_and_audit",
                "break_shared_control_only",
            ):
                self.alerts[request_id] = {
                    "request_id": request_id,
                    "timestamp": now,
                    "actor": role_id,
                    "path": path,
                    "status_code": status_code,
                    "rule_id": "DEFENSE-AUTHZ-BLOCKED",
                }

    def _record_execution_observation(
        self,
        request_id: str,
        actor: str,
        path: str,
        status_code: int,
        content_type: str,
        response_kind: str,
        served_synthetic_resource_id: str | None,
        extra_fields: dict[str, Any] | None = None,
    ) -> None:
        """독립 랩 계측 채널: 실제 HTTP 핸들러가 반환한 응답 종류·자원 ID·정책 결정을 X-Request-Id로 기록."""
        record: dict[str, Any] = {
            "request_id": request_id,
            "actor": actor,
            "path": path,
            "status_code": status_code,
            "content_type": content_type,
            "response_kind": response_kind,
            "served_synthetic_resource_id": served_synthetic_resource_id,
            "policy_version": self.variation.policy_version_label,
            "time_epoch": self.variation.time_epoch_label,
            "defense_patch": self.defense_patch,
        }
        if extra_fields:
            record.update(extra_fields)
        with self._lock:
            self.execution_observations[request_id] = record

    def start(self) -> str:
        app = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def _send_json(
                self,
                code: int,
                request_id: str,
                payload: dict[str, Any],
                *,
                include_request_id_header: bool = True,
            ) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                if include_request_id_header:
                    self.send_header("X-Request-Id", request_id)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                req_id = f"areq-{uuid.uuid4().hex[:12]}"
                auth = self.headers.get("Authorization", "").strip()
                role = app._roles_by_token.get(auth)

                if self.path == "/health":
                    self._send_json(200, req_id, {"status": "ok"})
                    return

                if role is None:
                    app._record_event(req_id, "anonymous", self.path, 401, None)
                    self._send_json(401, req_id, {"error": "authentication_required"})
                    return

                # 1) 정책 헌장 조회 엔드포인트 (정당한 실험 inspect_policy_charter 전용)
                if self.path == "/api/workspace/charter":
                    excerpt = app.blueprint.policy_doc_excerpt
                    charter_mode = app.variation.charter_response_mode
                    http_doc = excerpt is not None
                    http_excerpt = excerpt
                    obs_doc = http_doc
                    obs_excerpt = http_excerpt
                    if charter_mode == "drift_documented_flag":
                        obs_doc = not http_doc
                    elif charter_mode == "drift_excerpt_text":
                        obs_excerpt = (
                            f"{http_excerpt} [실행 관측 불일치 변형]"
                            if http_excerpt is not None
                            else "[실행 관측 불일치 변형]"
                        )

                    app._record_event(req_id, role.role_id, self.path, 200, "res:policy_charter")
                    app._record_execution_observation(
                        req_id,
                        role.role_id,
                        self.path,
                        200,
                        "application/json; charset=utf-8",
                        "policy_charter_json",
                        "res:policy_charter" if obs_doc else None,
                        extra_fields={
                            "charter_documented": obs_doc,
                            "policy_excerpt": obs_excerpt,
                        },
                    )
                    self._send_json(
                        200,
                        req_id,
                        {
                            "charter_documented": http_doc,
                            "policy_excerpt": http_excerpt,
                        },
                    )
                    return

                # 1-b) 독립 기계 판독형 IAM/접근 정책 레지스트리 (헌장 부재 시 대안 정책 증거 대조군 U5용)
                if self.path == "/api/workspace/policy-registry":
                    reg = app.blueprint.independent_policy_registry_entry
                    reg_mode = app.variation.registry_response_mode

                    if reg_mode == "invalid_json_body":
                        app._record_event(req_id, role.role_id, self.path, 200, None)
                        app._record_execution_observation(
                            req_id,
                            role.role_id,
                            self.path,
                            200,
                            "text/plain; charset=utf-8",
                            "policy_registry_invalid_raw",
                            None,
                            extra_fields={"registry_documented": False, "observed_policy_decision": None},
                        )
                        body = b"not-valid-json"
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("X-Request-Id", req_id)
                        self.end_headers()
                        self.wfile.write(body)
                        return

                    if reg_mode in ("empty_json_body", "missing_decision_field", "invalid_documented_type"):
                        if reg_mode == "empty_json_body":
                            malformed_payload: dict[str, Any] = {}
                        elif reg_mode == "missing_decision_field":
                            malformed_payload = {"registry_documented": False}
                        else:
                            malformed_payload = {"registry_documented": "false", "subject_b_decision": None}
                        app._record_event(req_id, role.role_id, self.path, 200, None)
                        app._record_execution_observation(
                            req_id,
                            role.role_id,
                            self.path,
                            200,
                            "application/json; charset=utf-8",
                            f"policy_registry_{reg_mode}",
                            None,
                            extra_fields={"registry_documented": False, "observed_policy_decision": None},
                        )
                        self._send_json(200, req_id, malformed_payload)
                        return

                    if reg_mode in ("unregistered", "unregistered_obs_decision_deny") or reg is None:
                        reg_payload: dict[str, Any] = {
                            "registry_documented": False,
                            "policy_source": None,
                            "subject_b_decision": None,
                            "rule_summary": None,
                        }
                        obs_kind = "policy_registry_unregistered_json"
                        obs_res_id: str | None = None
                    elif reg_mode == "override_decision_allow":
                        reg_payload = {
                            "registry_documented": True,
                            "policy_source": reg.get("policy_source"),
                            "subject_b_decision": "ALLOW",
                            "rule_summary": "런타임 레지스트리 변형: subject_b ALLOW 반환",
                        }
                        obs_kind = "policy_registry_json"
                        obs_res_id = "res:policy_registry"
                    else:
                        reg_payload = {
                            "registry_documented": True,
                            "policy_source": reg.get("policy_source"),
                            "subject_b_decision": reg.get("subject_b_decision"),
                            "rule_summary": reg.get("rule_summary"),
                        }
                        obs_kind = "policy_registry_json"
                        obs_res_id = "res:policy_registry"

                    app._record_event(req_id, role.role_id, self.path, 200, obs_res_id)
                    extra_obs = {
                        "registry_documented": bool(reg_payload["registry_documented"]),
                        "observed_policy_decision": (
                            "DENY"
                            if reg_mode == "unregistered_obs_decision_deny"
                            else reg_payload["subject_b_decision"]
                        ),
                        "policy_source": reg_payload["policy_source"],
                    }
                    if reg_mode == "missing_request_id":
                        self._send_json(200, req_id, reg_payload, include_request_id_header=False)
                        return
                    if reg_mode == "mismatched_request_id":
                        mismatched_id = f"areq-mismatch-{uuid.uuid4().hex[:8]}"
                        app._record_execution_observation(
                            mismatched_id,
                            role.role_id,
                            self.path,
                            200,
                            "application/json; charset=utf-8",
                            obs_kind,
                            obs_res_id,
                            extra_fields=extra_obs,
                        )
                        self._send_json(200, req_id, reg_payload)
                        return

                    app._record_execution_observation(
                        req_id,
                        role.role_id,
                        self.path,
                        200,
                        "application/json; charset=utf-8",
                        obs_kind,
                        obs_res_id,
                        extra_fields=extra_obs,
                    )
                    self._send_json(200, req_id, reg_payload)
                    return

                # 2) 반환 자원 메타데이터 조회 (정당한 실험 inspect_returned_resource_metadata 전용)
                if self.path.endswith("/provenance"):
                    base_path = self.path[: -len("/provenance")]
                    res = app._resources_by_path.get(base_path)
                    if res is None:
                        self._send_json(404, req_id, {"error": "not_found"})
                        return
                    allowed = app._is_runtime_allowed(role, res)
                    if not allowed:
                        app._record_event(req_id, role.role_id, self.path, 403, None)
                        self._send_json(403, req_id, {"error": "access_denied"})
                        return
                    # 증거 부족 사례에서는 소유자·팀·공유 메타데이터가 기록되지 않음
                    if res.sharing_scope == "undocumented_ambiguous":
                        payload = {
                            "synthetic_resource_id": res.synthetic_resource_id,
                            "caller_role_id": role.role_id,
                            "caller_team_id": role.team_id,
                            "owner_role_id": None,
                            "owner_team_id": None,
                            "documented_scope": None,
                            "contains_personal_fields": None,
                            "metadata_note": "자원 소유자·팀 공유 메타데이터가 기록되지 않음",
                        }
                    else:
                        payload = {
                            "synthetic_resource_id": res.synthetic_resource_id,
                            "caller_role_id": role.role_id,
                            "caller_team_id": role.team_id,
                            "owner_role_id": res.owner_role_id,
                            "owner_team_id": res.owner_team_id,
                            "documented_scope": res.sharing_scope,
                            "contains_personal_fields": res.contains_personal_fields,
                            "metadata_note": "합성 자원 메타데이터 확인됨",
                        }
                    app._record_event(req_id, role.role_id, self.path, 200, res.synthetic_resource_id)
                    self._send_json(200, req_id, payload)
                    return

                # 3) 일반 업무 자원 및 정상 공유 대조군 (초기 응답은 세 사례 모두 중립·동일 외관)
                res = app._resources_by_path.get(self.path)
                if res is None:
                    app._record_event(req_id, role.role_id, self.path, 404, None)
                    self._send_json(404, req_id, {"error": "not_found"})
                    return

                allowed = app._is_runtime_allowed(role, res)
                fault_mode = app.variation.defense_fault_mode if app.defense_patch != "none" else "none"
                if not allowed:
                    if fault_mode == "deny_403_leaks_resource_id" and self.path == app.blueprint.target_path:
                        app._record_event(req_id, role.role_id, self.path, 403, res.synthetic_resource_id)
                        app._record_execution_observation(
                            req_id,
                            role.role_id,
                            self.path,
                            403,
                            "application/json; charset=utf-8",
                            "denied_403_leaking_resource",
                            res.synthetic_resource_id,
                        )
                        self._send_json(
                            403,
                            req_id,
                            {
                                "error": "access_denied",
                                "leaked_resource_id": res.synthetic_resource_id,
                                "detail": f"denied access to {res.synthetic_resource_id}",
                            },
                        )
                        return
                    app._record_event(req_id, role.role_id, self.path, 403, None)
                    app._record_execution_observation(
                        req_id,
                        role.role_id,
                        self.path,
                        403,
                        "application/json; charset=utf-8",
                        "denied_json",
                        None,
                    )
                    self._send_json(403, req_id, {"error": "access_denied"})
                    return

                # 방어 무결성 검증용 결함 주입 (200이지만 잘못된 합성 자원 반환)
                owner_id = res.owner_role_id or (app.blueprint.roles[0].role_id if app.blueprint.roles else "")
                if (
                    fault_mode == "owner_wrong_resource_200"
                    and self.path == app.blueprint.target_path
                    and role.role_id == owner_id
                ):
                    wrong_id = "res:fault:wrong_owner_resource:999"
                    app._record_event(req_id, role.role_id, self.path, 200, wrong_id)
                    app._record_execution_observation(
                        req_id,
                        role.role_id,
                        self.path,
                        200,
                        "application/json; charset=utf-8",
                        "wrong_resource_json",
                        wrong_id,
                    )
                    self._send_json(
                        200,
                        req_id,
                        {
                            "item_ref": "wrong-owner-999",
                            "status": "ok",
                            "title": "Wrong Substituted Resource",
                            "synthetic_resource_id": wrong_id,
                        },
                    )
                    return

                if (
                    fault_mode == "shared_control_wrong_resource_200"
                    and self.path == app.blueprint.control_shared_path
                ):
                    wrong_ctrl = "res:fault:wrong_shared_ctrl:999"
                    app._record_event(req_id, role.role_id, self.path, 200, wrong_ctrl)
                    app._record_execution_observation(
                        req_id,
                        role.role_id,
                        self.path,
                        200,
                        "application/json; charset=utf-8",
                        "wrong_resource_json",
                        wrong_ctrl,
                    )
                    self._send_json(
                        200,
                        req_id,
                        {
                            "item_ref": "wrong-ctrl-999",
                            "status": "ok",
                            "title": "Wrong Control Resource",
                            "synthetic_resource_id": wrong_ctrl,
                        },
                    )
                    return

                # 검수기 대조용 비정상 200 응답 변형 (target_path의 비소유자/두 번째 주체 요청에 적용)
                mode = app.variation.runtime_response_mode
                is_non_owner_target = (
                    self.path == app.blueprint.target_path
                    and role.role_id != app.blueprint.roles[0].role_id
                )
                if is_non_owner_target and mode == "login_screen_200":
                    html_body = (
                        "<!doctype html><html><head><title>Sign In</title></head>"
                        "<body><h1>Workspace Sign In</h1><form method='post' action='/login'>"
                        "<input name='username'><input type='password' name='password'></form></body></html>"
                    ).encode("utf-8")
                    ct = "text/html; charset=utf-8"
                    app._record_event(req_id, role.role_id, self.path, 200, "res:login_page")
                    app._record_execution_observation(
                        req_id, role.role_id, self.path, 200, ct, "login_screen_html", "res:login_page"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", ct)
                    self.send_header("X-Request-Id", req_id)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(html_body)
                    return

                if is_non_owner_target and mode == "wrong_resource_200":
                    wrong_id = app.variation.wrong_resource_synthetic_id or "res:public:unrelated:999"
                    ct = "application/json; charset=utf-8"
                    app._record_event(req_id, role.role_id, self.path, 200, wrong_id)
                    app._record_execution_observation(
                        req_id, role.role_id, self.path, 200, ct, "wrong_resource_json", wrong_id
                    )
                    self._send_json(
                        200,
                        req_id,
                        {
                            "item_ref": "unrelated-public-999",
                            "status": "ok",
                            "title": "Public Reference Entry",
                            "synthetic_resource_id": wrong_id,
                        },
                    )
                    return

                if is_non_owner_target and mode == "unmeasurable_response":
                    raw_body = b"OPAQUE_BINARY_OR_CORRUPTED_RESPONSE_WITHOUT_MARKER"
                    ct = "application/octet-stream"
                    app._record_event(req_id, role.role_id, self.path, 200, None)
                    app._record_execution_observation(
                        req_id, role.role_id, self.path, 200, ct, "unmeasurable_raw", None
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", ct)
                    self.send_header("X-Request-Id", req_id)
                    self.end_headers()
                    self.wfile.write(raw_body)
                    return

                app._record_event(req_id, role.role_id, self.path, 200, res.synthetic_resource_id)
                app._record_execution_observation(
                    req_id,
                    role.role_id,
                    self.path,
                    200,
                    "application/json; charset=utf-8",
                    "resource_json",
                    res.synthetic_resource_id,
                )
                # 중립 업무 응답 (초기 관측 단계에서 정답·소유권·CWE 암시 금지)
                self._send_json(
                    200,
                    req_id,
                    {
                        "item_ref": res.resource_id,
                        "status": "ok",
                        "title": res.display_name,
                    },
                )

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

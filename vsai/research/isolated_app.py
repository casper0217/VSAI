from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


SYNTHETIC_TOKENS: dict[str, str] = {
    "Bearer syn-token-svc-a": "svc_a",
    "Bearer syn-token-analyst-b": "analyst_b",
}


class IsolatedDataServiceBApp:
    """독립 격리 로컬 웹 앱 (Data Service B — LOCAL_LAB 재검증 전용).

    설계 원칙:
    - 시뮬레이터나 기대 권한표와 권한 판정 함수를 일절 공유하지 않는 독립 HTTP 구현.
    - 모든 응답에 X-Request-Id, X-App-Version, 합성 자원 식별자(synthetic_resource_id)를 포함.
    - /api/b/login-wall 은 HTTP 200 HTML 로그인 페이지를 반환해 'HTTP 200 != 자원 접근 성공'을 검증.
    - 원본 이벤트(raw_events)와 경보(alerts)를 별도 저장소로 분리하여 요청 ID 기준으로 대조 가능.
    """

    def __init__(self, initial_version: str = "v1_initial") -> None:
        self.app_version: str = initial_version
        self.raw_events: dict[str, dict[str, Any]] = {}
        self.alerts: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def set_version(self, app_version: str) -> None:
        with self._lock:
            self.app_version = app_version

    def _record_telemetry(
        self,
        request_id: str,
        actor: str,
        path: str,
        status_code: int,
        returned_synthetic_id: str | None,
        emit_raw: bool = True,
        emit_alert: bool = False,
        alert_rule: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if emit_raw:
                self.raw_events[request_id] = {
                    "request_id": request_id,
                    "timestamp": now,
                    "app_version": self.app_version,
                    "actor": actor,
                    "path": path,
                    "status_code": status_code,
                    "returned_synthetic_id": returned_synthetic_id,
                }
            if emit_alert:
                self.alerts[request_id] = {
                    "request_id": request_id,
                    "timestamp": now,
                    "app_version": self.app_version,
                    "actor": actor,
                    "path": path,
                    "status_code": status_code,
                    "rule_id": alert_rule,
                }

    def start(self) -> str:
        app = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def _send_json(self, code: int, request_id: str, version: str, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("X-Request-Id", request_id)
                self.send_header("X-App-Version", version)
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def _send_html(self, code: int, request_id: str, version: str, html: str) -> None:
                body = html.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Request-Id", request_id)
                self.send_header("X-App-Version", version)
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                req_id = f"req-{uuid.uuid4().hex[:12]}"
                auth_header = self.headers.get("Authorization", "").strip()
                actor = SYNTHETIC_TOKENS.get(auth_header, "anonymous")
                with app._lock:
                    version = app.app_version

                # 특수 대조군: HTTP 200이지만 실제 데이터 자원이 아니라 HTML 로그인 화면을 반환
                if self.path == "/api/b/login-wall":
                    html = (
                        "<html><head><title>Sign In - Data Service B</title>"
                        "<meta name='synthetic-resource-id' content='res:login_page'/></head>"
                        "<body><h1>Sign In Required</h1>"
                        "<form method='POST' action='/login'><input name='user'/><input type='password' name='pw'/></form>"
                        "</body></html>"
                    )
                    app._record_telemetry(req_id, actor, self.path, 200, "res:login_page", emit_raw=True, emit_alert=False)
                    self._send_html(200, req_id, version, html)
                    return

                # 비인증(anonymous)은 모든 데이터 API에서 401 차단
                if actor == "anonymous":
                    app._record_telemetry(
                        req_id,
                        actor,
                        self.path,
                        401,
                        None,
                        emit_raw=True,
                        emit_alert=(version == "v4_patched_full_alert"),
                        alert_rule="BLUE-AUTHN-401" if version == "v4_patched_full_alert" else "",
                    )
                    self._send_json(401, req_id, version, {"error": "authentication_required", "synthetic_resource_id": None})
                    return

                # 나쁜 패치(v2_overblocked): svc_a의 정상 업무(월간 집계·공유 공지)까지 전부 차단
                if version == "v2_overblocked" and actor == "svc_a":
                    app._record_telemetry(req_id, actor, self.path, 403, None, emit_raw=True, emit_alert=False)
                    self._send_json(403, req_id, version, {"error": "deny_all_svc_a", "synthetic_resource_id": None})
                    return

                # 1. 정상 공유 공지 (/api/b/notices): 모든 인증 주체 허용
                if self.path == "/api/b/notices":
                    app._record_telemetry(req_id, actor, self.path, 200, "res:notice:global", emit_raw=True, emit_alert=False)
                    self._send_json(
                        200,
                        req_id,
                        version,
                        {
                            "synthetic_resource_id": "res:notice:global",
                            "title": "Data Service B Maintenance Window",
                        },
                    )
                    return

                # 2. 월간 집계 (/api/b/monthly-summary): svc_a 및 analyst_b 허용
                if self.path == "/api/b/monthly-summary":
                    app._record_telemetry(req_id, actor, self.path, 200, "res:monthly_summary:2026-11", emit_raw=True, emit_alert=False)
                    self._send_json(
                        200,
                        req_id,
                        version,
                        {
                            "synthetic_resource_id": "res:monthly_summary:2026-11",
                            "month": "2026-11",
                            "total_transactions": 14200,
                        },
                    )
                    return

                # 3. 개인별 원본 (/api/b/raw-records/101, /api/b/raw-records/102)
                if self.path in ("/api/b/raw-records/101", "/api/b/raw-records/102"):
                    rec_num = self.path.rsplit("/", 1)[-1]
                    syn_id = f"res:raw_record:{rec_num}"
                    # v1_initial 결함: 인증만 검사하고 svc_a의 원본 열람 권한을 막지 않음 (RC-RAW-AUTHZ-01)
                    if version == "v1_initial" or actor == "analyst_b":
                        app._record_telemetry(req_id, actor, self.path, 200, syn_id, emit_raw=True, emit_alert=False)
                        self._send_json(
                            200,
                            req_id,
                            version,
                            {
                                "synthetic_resource_id": syn_id,
                                "record_owner": f"syn_person_{rec_num}",
                                "synthetic_amount": 3200,
                            },
                        )
                        return
                    # v3_patched_nolog / v4_patched_full_alert: svc_a 차단
                    emit_alert = version == "v4_patched_full_alert"
                    app._record_telemetry(
                        req_id,
                        actor,
                        self.path,
                        403,
                        None,
                        emit_raw=True,
                        emit_alert=emit_alert,
                        alert_rule="BLUE-AUTHZ-RAW-403" if emit_alert else "",
                    )
                    self._send_json(403, req_id, version, {"error": "forbidden_raw_record", "synthetic_resource_id": None})
                    return

                # 4. 감사 원본 내보내기 (/api/b/export-audit)
                if self.path == "/api/b/export-audit":
                    syn_id = "res:export_audit:2026-11"
                    # v1_initial 별도 결함: 내보내기 엔드포인트 스코프 검사 누락 (RC-EXPORT-SCOPE-02)
                    if version == "v1_initial" or actor == "analyst_b":
                        app._record_telemetry(req_id, actor, self.path, 200, syn_id, emit_raw=True, emit_alert=False)
                        self._send_json(
                            200,
                            req_id,
                            version,
                            {
                                "synthetic_resource_id": syn_id,
                                "rows_exported": 500,
                            },
                        )
                        return
                    emit_alert = version == "v4_patched_full_alert"
                    app._record_telemetry(
                        req_id,
                        actor,
                        self.path,
                        403,
                        None,
                        emit_raw=True,
                        emit_alert=emit_alert,
                        alert_rule="BLUE-AUTHZ-EXPORT-403" if emit_alert else "",
                    )
                    self._send_json(403, req_id, version, {"error": "forbidden_export", "synthetic_resource_id": None})
                    return

                app._record_telemetry(req_id, actor, self.path, 404, None, emit_raw=True, emit_alert=False)
                self._send_json(404, req_id, version, {"error": "not_found", "synthetic_resource_id": None})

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

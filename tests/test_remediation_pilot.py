from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vsai.acip.bridge import analyze_web_observation, snapshot_to_observation
from vsai.acip.evidence import EvidenceEngine, EvidenceIntegrityError
from vsai.acip.explorer_benchmark import run_offline_explorer_comparison
from vsai.acip.remediation_pilot import (
    BlueTeamLogRecord,
    verify_and_close_access_finding,
)
from vsai.acip.schemas import Evidence, Finding, FindingStatus
from vsai.configs.settings import ScopeConfig
from vsai.core.explorer import ExplorationEngine
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import WebIngestor
from vsai.core.session import ResourcePolicy, RoleSession, SessionManager


def test_independent_reviewer_enforced_blocks_rule_self_confirmation() -> None:
    """증거 생성 규칙의 자기 검토(rule_*)와 LLM 단독 검토는 CONFIRMED를 절대 만들 수 없어야 함."""
    engine = EvidenceEngine()
    ev = engine.register_evidence(
        Evidence(
            id="ev-self-1",
            observation_id="obs-1",
            source_ref="http://127.0.0.1:8081/",
            claim="보안 헤더 누락 관측",
            method="cwe693_header_check",
            provenance="vsai_web_rule_v3.1",
            redacted_summary="missing=CSP",
        )
    )
    finding = Finding(
        id="find-self-1",
        asset_id="http://127.0.0.1:8081/",
        cwe_id="CWE-693",
        evidence_ids=[ev.id],
        severity="MEDIUM",
        confidence=0.95,
    )

    # 자동 규칙은 OBSERVED까지만 허용
    engine.transition_status(finding, FindingStatus.OBSERVED, reason="기계적 관측", reviewer="rule_cwe693_header_check")
    assert finding.status == FindingStatus.OBSERVED

    # 자기 검토 및 LLM 검토로 CONFIRMED 시도 시 즉시 차단
    with pytest.raises(EvidenceIntegrityError):
        engine.transition_status(finding, FindingStatus.CONFIRMED, reason="자기 확정 시도", reviewer="rule_cwe693_header_check")
    with pytest.raises(EvidenceIntegrityError):
        engine.transition_status(finding, FindingStatus.CONFIRMED, reason="LLM 확정 시도", reviewer="openai_gpt")

    # 독립 검토자만 CONFIRMED 전이 허용
    engine.transition_status(finding, FindingStatus.CONFIRMED, reason="독립 검토 승인", reviewer="sec_reviewer_kim")
    assert finding.status == FindingStatus.CONFIRMED


def test_closed_loop_access_control_pilot_with_three_closure_conditions(tmp_path: Path) -> None:
    """실전 파일럿 E2E: 공유 공지 오탐 0건 + 소유권 기반 탐지 → 독립 검토 → 과잉 차단 거부 → 정상 패치 RESOLVED + 블루팀 로그 분리 기록."""
    state = {"mode": "vulnerable", "blue_logs": []}  # vulnerable | overblocked | patched_nolog | patched_logged

    class _PilotAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def _send_headers(self) -> None:
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Content-Type", "application/json")

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            actor = "user_a" if auth == "Bearer token_a" else ("user_b" if auth == "Bearer token_b" else "anonymous")

            if actor == "anonymous":
                self.send_response(401)
                self._send_headers()
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return

            # 1. 정상 공유 공지: 패치 전후 모두 두 사용자에게 열려 있음
            if self.path == "/api/notices":
                self.send_response(200)
                self._send_headers()
                self.end_headers()
                self.wfile.write(b'{"notice":"All-hands meeting Friday 10:00"}')
                return

            # 2. 소유권 정책 미지정 경로 (SUSPECTED 검증용)
            if self.path == "/api/unclassified":
                self.send_response(200)
                self._send_headers()
                self.end_headers()
                self.wfile.write(b'{"feed":"shared_or_private_unknown"}')
                return

            # 3. 개인 전용 급여 명세서 (소유자: user_a)
            if self.path == "/api/payslip/1":
                mode = state["mode"]
                if mode == "vulnerable":
                    self.send_response(200)
                    self._send_headers()
                    self.end_headers()
                    self.wfile.write(b'{"owner":"user_a","salary":"5000"}')
                    return
                if mode == "overblocked":
                    # 나쁜 패치: 소유자(user_a)까지 전부 막아버림
                    self.send_response(403)
                    self._send_headers()
                    self.end_headers()
                    self.wfile.write(b'{"error":"forbidden_all"}')
                    return
                # 정상 패치: user_a만 200 유지, user_b만 403 차단
                if actor == "user_a":
                    self.send_response(200)
                    self._send_headers()
                    self.end_headers()
                    self.wfile.write(b'{"owner":"user_a","salary":"5000"}')
                    return
                self.send_response(403)
                self._send_headers()
                self.end_headers()
                self.wfile.write(b'{"error":"forbidden"}')
                if mode == "patched_logged":
                    state["blue_logs"].append(
                        BlueTeamLogRecord(
                            path="/api/payslip/1",
                            actor=actor,
                            request_id=self.headers["X-VSAI-Request-ID"],
                            status_code=403,
                            alert_triggered=True,
                            rule_id="SIEM-IDOR-403",
                        )
                    )
                return

            self.send_response(404)
            self._send_headers()
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _PilotAppHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        guard = Guardrail(ScopeConfig(rate_limit_rps=100.0, audit_log_path=str(tmp_path / "audit.jsonl")))
        ingestor = WebIngestor(guard)
        engine = EvidenceEngine()
        roles = [
            RoleSession(name="anonymous"),
            RoleSession(name="user_a", headers={"Authorization": "Bearer token_a"}),
            RoleSession(name="user_b", headers={"Authorization": "Bearer token_b"}),
        ]
        policies = [
            ResourcePolicy(path_prefix="/api/notices", visibility="shared_authenticated", description="전 직원 공유 공지"),
            ResourcePolicy(path_prefix="/api/payslip/1", visibility="private_owner", expected_owner="user_a", description="user_a 급여 명세서"),
        ]
        sm = SessionManager(guard, roles=roles, resource_policies=policies)

        # ── [Phase 1: 패치 전 점검] ──
        # 1) 공유 공지(/api/notices)는 오탐 0건이어야 함
        notice_snap = asyncio.run(ingestor.fetch_url(f"{base_url}/api/notices", headers={"Authorization": "Bearer token_a"}))
        notice_comp = asyncio.run(sm.compare_access(f"{base_url}/api/notices"))
        _, notice_findings = analyze_web_observation(engine, snapshot_to_observation(notice_snap, role_comparison=notice_comp))
        assert notice_comp.ownership_violation is False
        assert notice_comp.idor_suspected is False
        assert notice_findings == []

        # 2) 정책 미지정 경로(/api/unclassified)는 SUSPECTED까지만 허용 (확정 금지)
        unc_snap = asyncio.run(ingestor.fetch_url(f"{base_url}/api/unclassified", headers={"Authorization": "Bearer token_a"}))
        unc_comp = asyncio.run(sm.compare_access(f"{base_url}/api/unclassified"))
        _, unc_findings = analyze_web_observation(engine, snapshot_to_observation(unc_snap, role_comparison=unc_comp))
        assert unc_comp.idor_suspected is True
        assert unc_comp.ownership_violation is False
        assert any(f.cwe_id == "CWE-639" and f.status == FindingStatus.SUSPECTED for f in unc_findings)

        # 3) 개인 소유 자원(/api/payslip/1)은 소유권 위반 OBSERVED로 탐지
        pay_snap = asyncio.run(ingestor.fetch_url(f"{base_url}/api/payslip/1", headers={"Authorization": "Bearer token_a"}))
        pay_comp_before = asyncio.run(sm.compare_access(f"{base_url}/api/payslip/1"))
        _, pay_findings = analyze_web_observation(engine, snapshot_to_observation(pay_snap, role_comparison=pay_comp_before))
        assert pay_comp_before.ownership_violation is True
        finding = next(f for f in pay_findings if f.cwe_id == "CWE-639")
        assert finding.status == FindingStatus.OBSERVED
        original_finding_id = finding.id

        # ── [Phase 2: 독립 검토자의 CONFIRMED 확정] ──
        engine.transition_status(
            finding,
            FindingStatus.CONFIRMED,
            reason="서비스 담당자 기대 권한 대조 및 독립 검토 완료",
            reviewer="sec_reviewer_kim",
        )
        assert finding.status == FindingStatus.CONFIRMED

        # ── [Phase 3: 나쁜 패치(소유자까지 전부 차단) → RESOLVED 거부 검증] ──
        state["mode"] = "overblocked"
        pay_comp_over = asyncio.run(sm.compare_access(f"{base_url}/api/payslip/1"))
        notice_comp_over = asyncio.run(sm.compare_access(f"{base_url}/api/notices"))
        res_over = verify_and_close_access_finding(
            engine,
            finding,
            post_private_comp=pay_comp_over,
            post_shared_comp=notice_comp_over,
            independent_reviewer="sec_reviewer_kim",
            blue_team_logs=[],
            target_path="/api/payslip/1",
        )
        assert res_over.closure_allowed is False
        assert res_over.owner_access_preserved is False
        assert res_over.final_status == FindingStatus.CONFIRMED

        # ── [Phase 4: 정상 패치 + 방어팀 로그 누락 → RESOLVED 종결 + 탐지 공백 별도 후속 과제] ──
        state["mode"] = "patched_nolog"
        pay_comp_nolog = asyncio.run(sm.compare_access(f"{base_url}/api/payslip/1"))
        notice_comp_nolog = asyncio.run(sm.compare_access(f"{base_url}/api/notices"))
        res_nolog = verify_and_close_access_finding(
            engine,
            finding,
            post_private_comp=pay_comp_nolog,
            post_shared_comp=notice_comp_nolog,
            independent_reviewer="sec_reviewer_kim",
            blue_team_logs=state["blue_logs"],
            target_path="/api/payslip/1",
        )
        assert res_nolog.finding_id == original_finding_id
        assert res_nolog.shared_resource_ok is True
        assert res_nolog.owner_access_preserved is True
        assert res_nolog.unauthorized_blocked is True
        assert res_nolog.closure_allowed is True
        assert res_nolog.final_status == FindingStatus.RESOLVED
        assert res_nolog.blue_team_detection_status == "RAW_EVENT_UNVERIFIED"

        # ── [Phase 5: 정상 패치 + 방어팀 403 경보 로그 확인 → RESOLVED + DETECTED] ──
        state["mode"] = "patched_logged"
        state["blue_logs"].clear()
        pay_comp_logged = asyncio.run(sm.compare_access(f"{base_url}/api/payslip/1"))
        notice_comp_logged = asyncio.run(sm.compare_access(f"{base_url}/api/notices"))
        res_logged = verify_and_close_access_finding(
            engine,
            finding,
            post_private_comp=pay_comp_logged,
            post_shared_comp=notice_comp_logged,
            independent_reviewer="sec_reviewer_kim",
            blue_team_logs=state["blue_logs"],
            target_path="/api/payslip/1",
        )
        assert res_logged.finding_id == original_finding_id
        assert res_logged.final_status == FindingStatus.RESOLVED
        assert res_logged.blue_team_detection_status == "DETECTED"
        assert res_logged.blue_team_matched_logs >= 1
        assert len(res_logged.evidence_ids) >= 3  # 수정 전 + 수정 후 재검증 증거가 동일 ID에 누적됨
    finally:
        server.shutdown()


def test_option_a_deterministic_reproducibility_and_offline_simulation_comparison(tmp_path: Path) -> None:
    """Option A: LOCAL_LAB 결정론적 순서 재현성 + SIMULATION 오프라인 deterministic vs UCB1 비교 검증."""
    urls = [
        "http://127.0.0.1:8081/help",
        "http://127.0.0.1:8081/api/items",
        "http://127.0.0.1:8081/about",
        "http://127.0.0.1:8081/admin?tab=1",
    ]
    orders: list[list[str]] = []
    for i in range(2):
        exp = ExplorationEngine(
            allowed_hosts=["127.0.0.1"],
            db_path=tmp_path / f"det_{i}.db",
            target_netloc="127.0.0.1:8081",
            strategy="deterministic",
        )
        for u in urls:
            exp.add_candidate(u, depth=1)
        seq: list[str] = []
        while (n := exp.select_next()) is not None:
            seq.append(n.url)
            exp.record_outcome(n.url, reward=1.0, reflection="ok")
        orders.append(seq)
    assert orders[0] == orders[1]
    assert orders[0][0] == "http://127.0.0.1:8081/admin?tab=1"  # +3.5 (highest deterministic priority)

    # SIMULATION 오프라인 비교 실험: 같은 예산(budget=12)에서 고유 유효 발견 수 & 첫 발견 요청 수 측정
    sim = run_offline_explorer_comparison(budget=12, tmp_dir=tmp_path)
    assert sim["mode"] == "SIMULATION"
    det = sim["comparison"]["deterministic"]
    ucb = sim["comparison"]["ucb1"]
    assert det["requests_used"] == 12
    assert ucb["requests_used"] == 12
    # 숨겨진 고밀도 경로군(/records)에서 예산 제약 하에 UCB1이 더 많은 유효 발견을 찾는지 정량 확인
    assert ucb["unique_valid_findings"] > det["unique_valid_findings"]
    assert ucb["requests_to_first_valid_finding"] is not None


def test_detection_evidence_and_service_policy_report() -> None:
    from vsai.acip.remediation_pilot import assess_detection
    from vsai.acip.service_policy_pilot import run_service_policy_pilot

    record = BlueTeamLogRecord(path="/b", actor="a", status_code=403, request_id="current")
    observed = {"a": {"status_code": 403, "request_id": "current"}}
    assert assess_detection("/b", observed, [record]).status == "ALERT_UNVERIFIED"
    for change in ({"request_id": "old"}, {"actor": "other"}, {"path": "/"}, {"status_code": 401}):
        unrelated = record.model_copy(update={**change, "alert_triggered": True})
        assert assess_detection("/b", observed, [unrelated]).status == "RAW_EVENT_UNVERIFIED"

    report = run_service_policy_pilot()
    assert "data-B" in report["before"]["reachable"]
    assert "data-B" not in report["after"]["reachable"]
    assert "required-service" in report["after"]["reachable"]
    assert report["before"]["detection"]["status"] == "ACTIVITY_UNVERIFIED"
    assert report["after"]["detection"]["status"] == "EVENT_WITHOUT_ALERT"

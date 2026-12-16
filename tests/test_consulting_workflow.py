from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import Evidence, Finding, FindingStatus
from vsai.consulting.case_pipeline import (
    evaluate_consulting_reverification,
    run_representative_consulting_case,
)
from vsai.consulting.coverage_mapper import map_app_coverage
from vsai.consulting.schemas import (
    ChainEvidenceOrigin,
    DiscoveryOrigin,
    EngagementCharter,
    redact_sensitive_text,
)
from vsai.research.schemas import (
    BlueDetectionJudgment,
    DetectionEvidenceState,
    ReverifyOutcome,
    ReviewKind,
)


def test_redaction_and_strict_reverify_rejects_error_or_missing_raw_log() -> None:
    """민감정보 비식별화 및 오류·검증불가·원본로그 미확인 시 RESOLVED 절대 금지 검증."""
    raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig; Cookie: PHPSESSID=abc999; user@example.com"
    red = redact_sensitive_text(raw)
    assert "eyJhbGci" not in red
    assert "abc999" not in red
    assert "user@example.com" not in red
    assert "***REDACTED***" in red

    engine = EvidenceEngine()
    ev = engine.register_evidence(
        Evidence(
            id="ev-init",
            observation_id="obs-1",
            source_ref="/api/b/raw-records/101",
            claim="initial leak",
            method="consulting_get",
            provenance="test",
            redacted_summary="leak",
        )
    )
    f = Finding(id="find-strict-1", asset_id="/api/b/raw-records/101", cwe_id="CWE-863", evidence_ids=[ev.id])
    engine.transition_status(f, FindingStatus.OBSERVED, reason="obs", reviewer="rule_test")
    engine.transition_status(f, FindingStatus.CONFIRMED, reason="conf", reviewer="sec_reviewer_kim")

    # 1. 검증 불가(500/타임아웃 등) -> 종결 거부
    chk_unver = evaluate_consulting_reverification(
        engine,
        f,
        app_version="v_err",
        reverify_outcome=ReverifyOutcome.UNVERIFIABLE,
        normal_business_blocked_count=0,
        detection=BlueDetectionJudgment(
            request_id="req-1",
            state=DetectionEvidenceState.ALERT_CONFIRMED,
            raw_event_matched=True,
            alert_store_queried=True,
            alert_matched=True,
        ),
        reviewer="sec_reviewer_kim",
        source_ref="/api/b/raw-records/101",
    )
    assert chk_unver.closure_approved is False
    assert chk_unver.final_status == FindingStatus.CONFIRMED

    # 2. 기대 차단 + 정상 업무 유지이나 원본 이벤트 로그 미확인 -> 종결 거부!
    chk_noraw = evaluate_consulting_reverification(
        engine,
        f,
        app_version="v_noraw",
        reverify_outcome=ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED,
        normal_business_blocked_count=0,
        detection=BlueDetectionJudgment(
            request_id="req-2",
            state=DetectionEvidenceState.EXECUTION_CONFIRMED_RAW_UNCONFIRMED,
            raw_event_matched=False,
        ),
        reviewer="sec_reviewer_kim",
        source_ref="/api/b/raw-records/101",
    )
    assert chk_noraw.closure_approved is False
    assert chk_noraw.raw_event_confirmed is False
    assert chk_noraw.final_status == FindingStatus.CONFIRMED


def test_coverage_mapper_separates_auto_tester_and_uninspected(tmp_path: Path) -> None:
    """기능 지도화가 자동 발견 / 테스터 보완 / 접근불가·미점검(RoE 제외·403)을 정확히 분리하는지 검증."""

    class _DemoAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/":
                html = (
                    b"<html><head><title>Demo</title></head><body>"
                    b"<a href='/dashboard'>Dash</a>"
                    b"<a href='/logout'>Logout</a>"
                    b"<a href='/admin-only'>Admin</a></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
            elif self.path == "/dashboard":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><title>Dashboard</title></html>")
            elif self.path == "/admin-only":
                self.send_response(403)
                self.end_headers()
            elif self.path == "/api/hidden-tester-flow":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        charter = EngagementCharter(
            engagement_id="ENG-TEST-COV",
            target_app_name="DemoApp",
            target_version="v1",
            base_url=f"http://127.0.0.1:{port}",
            authorized_by="lead",
            authorized_roles=["anonymous"],
            allowed_netlocs=[f"127.0.0.1:{port}"],
            request_budget=20,
        )
        summary = asyncio.run(
            map_app_coverage(
                charter,
                architecture_type="SSR",
                tester_usage_paths=["/api/hidden-tester-flow"],
                use_browser=False,
                db_path=tmp_path / "cov.db",
                audit_log_path=tmp_path / "cov_audit.jsonl",
            )
        )
        by_path = {f.path: f for f in summary.features}
        assert by_path["/dashboard"].origin == DiscoveryOrigin.AUTO_DISCOVERED
        assert by_path["/api/hidden-tester-flow"].origin == DiscoveryOrigin.TESTER_SUPPLEMENTED
        assert by_path["/logout"].origin == DiscoveryOrigin.UNINSPECTED
        assert by_path["/admin-only"].origin == DiscoveryOrigin.UNINSPECTED
    finally:
        server.shutdown()


def test_representative_consulting_case_end_to_end(tmp_path: Path) -> None:
    """대표 사례 End-to-End: 4항목 워크북 + RAG + 3계층 증거 출처 + 동일 Finding ID 재점검 검증."""
    rep_path = tmp_path / "case.md"
    rep = run_representative_consulting_case(
        output_path=rep_path,
        audit_log_path=tmp_path / "case_audit.jsonl",
        independent_reviewer_name="lead_consultant_choi",
    )
    assert rep.workbook.review_kind == ReviewKind.INDEPENDENT_HUMAN_REVIEW
    assert len(rep.workbook.rag_references) >= 1
    assert rep.workbook.observed_fact and rep.workbook.benign_alternative_explanation

    origins = {s.evidence_origin for s in rep.impact_chain}
    assert origins == {
        ChainEvidenceOrigin.OBSERVED_ON_TARGET,
        ChainEvidenceOrigin.REPRODUCED_IN_ISOLATED_APP,
        ChainEvidenceOrigin.MODEL_ESTIMATED,
    }

    checks = {c.app_version: c for c in rep.reverify_checks}
    assert checks["v2_overblocked"].closure_approved is False
    assert checks["v3_patched_nolog"].closure_approved is True
    assert checks["v3_patched_nolog"].final_status == FindingStatus.RESOLVED
    assert checks["v3_patched_nolog"].detection_judgment.state == DetectionEvidenceState.RAW_CONFIRMED_NO_ALERT
    assert checks["v4_patched_full_alert"].closure_approved is True
    assert checks["v4_patched_full_alert"].detection_judgment.state == DetectionEvidenceState.ALERT_CONFIRMED

    md = rep_path.read_text(encoding="utf-8")
    assert "대상 앱 관측" in md and "격리 앱 재현" in md and "모델 추정" in md
    assert "1순위 우선 조치 통제" in md

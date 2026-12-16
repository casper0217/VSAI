from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from vsai.acip.correlator import correlate_dast_with_sast
from vsai.acip.evidence import EvidenceEngine
from vsai.acip.purple_team import HITLReviewStore, RoEManifest, build_purple_team_brief
from vsai.acip.sast_analyzer import analyze_python_source
from vsai.acip.schemas import Evidence, Finding, FindingStatus
from vsai.dashboard.server import create_dashboard_server


def test_ast_taint_tracking_cwe89_cwe78_cwe502() -> None:
    """함수 내 2홉 오염 추적(SQLi) + CWE-78(shell=True) + CWE-502(pickle/yaml) 정탐 및 안전 코드 0 오탐."""
    vuln_src = """
import os, pickle, subprocess, yaml

def query_user(cursor, uid):
    raw = f"SELECT * FROM users WHERE id = {uid}"
    sql = raw
    cursor.execute(sql)

def ping_host(ip):
    cmd = "ping -c 1 " + ip
    subprocess.run(cmd, shell=True)

def load_blob(data):
    return pickle.loads(data)

def load_cfg(raw):
    return yaml.load(raw)
"""
    safe_src = """
import subprocess, yaml

def safe_query(cursor, uid):
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))

def safe_ping(ip):
    subprocess.run(["ping", "-c", "1", ip], shell=False)

def safe_cfg(raw):
    return yaml.load(raw, Loader=yaml.SafeLoader)
"""
    engine = EvidenceEngine()

    vuln_obs = analyze_python_source(vuln_src, source_id="vuln.py")
    vuln_findings = [engine.analyze_observation(o)[1] for o in vuln_obs]
    observed_cwes = {f.cwe_id for f in vuln_findings if f.status == FindingStatus.OBSERVED}
    assert {"CWE-89", "CWE-78", "CWE-502"}.issubset(observed_cwes)

    safe_obs = analyze_python_source(safe_src, source_id="safe.py")
    safe_findings = [engine.analyze_observation(o)[1] for o in safe_obs]
    assert all(f.status == FindingStatus.FALSE_POSITIVE for f in safe_findings)


def test_dast_sast_correlation_promotes_suspected_to_confirmed() -> None:
    """비파괴 ASPM 교차 검증: DAST SUSPECTED + SAST CONFIRMED 일치 시에만 CONFIRMED 승격."""
    app_src = """
@app.get("/api/users/{user_id}")
def get_user(cursor, user_id):
    q = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(q)
"""
    engine = EvidenceEngine()
    ev = engine.register_evidence(
        Evidence(
            id="ev-dast-1",
            observation_id="web-1",
            source_ref="http://127.0.0.1:8000/api/users/42",
            claim="객체 ID 파라미터 식별",
            method="blackbox_param_surface_map",
            provenance="vsai_web_rule_v3.1",
            redacted_summary="id param",
        )
    )
    matched_finding = Finding(
        id="find-dast-1",
        asset_id="http://127.0.0.1:8000/api/users/42",
        cwe_id="CWE-639",
        evidence_ids=[ev.id],
        severity="MEDIUM",
        confidence=0.55,
    )
    engine.transition_status(matched_finding, FindingStatus.SUSPECTED, reason="블랙박스 표면", reviewer="rule")

    unmatched_finding = Finding(
        id="find-dast-2",
        asset_id="http://127.0.0.1:8000/api/orders/99",
        cwe_id="CWE-639",
        evidence_ids=[ev.id],
        severity="MEDIUM",
        confidence=0.55,
    )
    engine.transition_status(unmatched_finding, FindingStatus.SUSPECTED, reason="블랙박스 표면", reviewer="rule")

    sast_obs = analyze_python_source(app_src, source_id="routes/users.py")
    matches = correlate_dast_with_sast(engine, [matched_finding, unmatched_finding], sast_obs)

    assert len(matches) == 1
    assert matches[0].promoted_to_confirmed is True
    assert matched_finding.status == FindingStatus.CONFIRMED
    assert matched_finding.cwe_id == "CWE-89"
    assert len(matched_finding.status_history) >= 2
    # 일치하는 코드 증거가 없는 엔드포인트는 절대 CONFIRMED로 승격되지 않아야 함
    assert unmatched_finding.status == FindingStatus.SUSPECTED


def test_roe_manifest_fail_closed_controls(tmp_path: Path) -> None:
    """RoE 매니페스트: 허용 범위·제외 경로·시간창·요청 예산·Kill-Switch 차단 검증."""
    now = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
    ks_file = tmp_path / "STOP_NOW"
    roe = RoEManifest(
        engagement_id="ENG-2026-01",
        authorized_by="security_lead",
        allowed_netlocs=["127.0.0.1:8081"],
        excluded_paths=["/logout", "/reset_db"],
        start_utc=now - timedelta(hours=1),
        end_utc=now + timedelta(hours=1),
        max_requests=50,
        kill_switch_file=str(ks_file),
    )
    ok, _ = roe.check_request("http://127.0.0.1:8081/vulnerabilities/sqli/", now_utc=now, request_count=10)
    assert ok is True

    assert roe.check_request("http://127.0.0.1:80/dvwa/login.php", now_utc=now)[0] is False
    assert roe.check_request("http://127.0.0.1:8081/logout.php", now_utc=now)[0] is False
    assert roe.check_request("http://127.0.0.1:8081/", now_utc=now + timedelta(hours=2))[0] is False
    assert roe.check_request("http://127.0.0.1:8081/", now_utc=now, request_count=50)[0] is False

    ks_file.write_text("halt", encoding="utf-8")
    assert roe.check_request("http://127.0.0.1:8081/", now_utc=now, request_count=1)[0] is False


def test_purple_team_brief_and_dashboard_hitl_workflow(tmp_path: Path) -> None:
    """실제 스캔 JSON → ATT&CK/Digital Twin 방어 우선순위 변환 및 대시보드 HITL 판정 영속화 검증."""
    reports = tmp_path / "reports"
    reports.mkdir()
    sample_scan = {
        "target": "http://127.0.0.1:8081",
        "snapshots": [{"url": "http://127.0.0.1:8081/phpinfo.php", "status_code": 200, "headers": {}}],
        "findings": [
            {
                "id": "find-1",
                "cwe_id": "CWE-200",
                "status": "CONFIRMED",
                "severity": "HIGH",
                "asset_id": "http://127.0.0.1:8081/phpinfo.php",
                "claim": "phpinfo() 노출",
                "remediation": "제거",
            },
            {
                "id": "find-2",
                "cwe_id": "CWE-78",
                "status": "SUSPECTED",
                "severity": "MEDIUM",
                "asset_id": "http://127.0.0.1:8081/vulnerabilities/exec/",
                "claim": "ip 파라미터 식별",
                "remediation": "shell=False",
            },
        ],
        "role_comparisons": [],
    }
    (reports / "latest_scan.json").write_text(json.dumps(sample_scan), encoding="utf-8")

    # 1. 엔진 단위 검증
    brief = build_purple_team_brief(sample_scan)
    assert brief["active_findings"] == 2
    assert brief["baseline_blast_radius"]["synthetic_impact_score"] > 0
    assert len(brief["defense_roadmap"]) == 2
    assert brief["defense_roadmap"][0]["cwe_id"] == "CWE-200"  # CONFIRMED HIGH 우선

    # 2. 대시보드 API + HITL 판정 영속화 검증
    server = create_dashboard_server(tmp_path, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        p1 = httpx.get(f"{base}/api/purple-team").json()
        assert p1["confirmed_findings"] == 1

        # 레드팀 분석가가 find-2를 수동 검증 후 CONFIRMED로 전환
        r_ok = httpx.post(
            f"{base}/api/hitl-review",
            json={
                "finding_id": "find-2",
                "status": "CONFIRMED",
                "reviewer": "lead_red_teamer",
                "note": "승인 랩 코드/로그 확인 완료",
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["review"]["current_status"] == "CONFIRMED"

        p2 = httpx.get(f"{base}/api/purple-team").json()
        assert p2["confirmed_findings"] == 2

        # 잘못된 상태값은 400 차단
        r_bad = httpx.post(
            f"{base}/api/hitl-review",
            json={"finding_id": "find-2", "status": "EXPLOITED"},
        )
        assert r_bad.status_code == 400
    finally:
        server.shutdown()

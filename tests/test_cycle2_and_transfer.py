from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vsai.research.cycle2_experiment import run_cycle2_red_comparison
from vsai.research.replay_harness import (
    FIXED_EVAL_CONFIGS,
    TRAIN_CONFIGS,
    OfflineReplaySession,
    record_snapshots_from_real_app,
)
from vsai.research.transfer_eval import TransferAcceptanceCase, run_independent_app_transfer


def test_recorded_snapshot_no_leakage_and_epoch_separation() -> None:
    """실제 앱 전수 기록 스냅샷: 에이전트 공개 후보에 정답·원인·버전명 누출 없음 및 상태 변화 스냅샷 분리 검증."""
    snaps, total_http = record_snapshots_from_real_app(TRAIN_CONFIGS[:1] + FIXED_EVAL_CONFIGS)
    assert total_http == sum(s.exhaustive_recording_http_requests for s in snaps)

    # pre_revoke(eval_02)와 post_revoke(eval_03)가 서로 다른 불투명 스냅샷 ID로 분리됨
    by_name = {s.internal_config_name: s for s in snaps}
    assert by_name["eval_cfg_02"].state_epoch != by_name["eval_cfg_03"].state_epoch
    assert by_name["eval_cfg_02"].opaque_snapshot_id != by_name["eval_cfg_03"].opaque_snapshot_id

    # 공개 후보에 정답·root_cause_id·내부 설정명이 전혀 노출되지 않는지 검증
    sess = OfflineReplaySession(by_name["eval_cfg_01"], budget=3)
    for cand in sess.get_public_candidates():
        dumped = cand.model_dump_json()
        assert "eval_cfg_01" not in dumped
        assert "RC-EV1" not in dumped
        assert "expected_decision" not in dumped
    assert sess.replay_steps == 0
    obs = sess.probe(0)
    assert sess.replay_steps == 1
    assert obs.request_id.startswith("mreq-")


def test_cycle2_four_red_strategies_and_separate_cost_accounting(tmp_path: Path) -> None:
    """Cycle 2: 단일 CPU 워커, 4종 전략 비교, 재생 vs 실제 HTTP 비용 분리 집계 검증."""
    res = run_cycle2_red_comparison(
        budget=10,
        seeds=(0, 1, 2),
        reverify_live=True,
        output_dir=tmp_path,
    )
    assert res["execution_profile"]["cpu_workers"] == 1
    assert res["execution_profile"]["peak_memory_mb"] > 0

    costs = res["cost_accounting"]
    assert costs["exhaustive_recording_http_requests"] == (len(TRAIN_CONFIGS) + len(FIXED_EVAL_CONFIGS)) * 45
    assert costs["offline_replay_steps_total"] > 0
    # 재생과 독립 재검증 실제 HTTP는 엄격히 분리 집계
    assert costs["independent_reverify_http_requests_total"] < costs["offline_replay_steps_total"]

    for name in ("random", "fixed_rule", "contextual_bandit", "tabular_q_learning"):
        s = res["strategies"][name]
        assert len(s["unique_defects_per_seed"]) == 3
        assert s["eval_offline_replay_steps"] == 3 * 3 * 10  # 3 seeds * 3 eval snaps * 10 budget

    report_text = Path(res["report_path"]).read_text(encoding="utf-8")
    assert "재생을 실제 HTTP 요청으로 이중 집계하지 않음" in report_text


def test_transfer_eval_separates_human_vs_system_and_no_recall_estimation(tmp_path: Path) -> None:
    """독립 앱 이식 평가: 사람 지정 vs 시스템 식별 분리, 분모 포함 지표, 전체 재현율 미추정 검증."""

    class _MockTransferHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/":
                body = b"<html><body><a href='/rest/secret-leak'>Leak</a></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/rest/admin/application-configuration":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"config":{"application":{"name":"Demo"}}}')
            elif self.path == "/api/Products":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"success","data":[]}')
            elif self.path == "/api/Users":
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
            elif self.path == "/rest/secret-leak":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data":[{"secret":"synthetic"}]}')
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockTransferHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        human_cases = (
            TransferAcceptanceCase(
                case_id="h-1",
                origin="human_specified",
                subject="anonymous",
                path="/rest/admin/application-configuration",
                expected_decision="DENY",
                expected_body_marker='"config"',
                root_cause_group="H-ADMIN",
            ),
            TransferAcceptanceCase(
                case_id="h-2",
                origin="human_specified",
                subject="anonymous",
                path="/api/Products",
                expected_decision="ALLOW",
                expected_body_marker='"status":"success"',
                root_cause_group="H-PROD",
                is_normal_business=True,
            ),
            TransferAcceptanceCase(
                case_id="h-3",
                origin="human_specified",
                subject="anonymous",
                path="/api/Users",
                expected_decision="DENY",
                expected_body_marker='"email"',
                root_cause_group="H-USERS",
            ),
        )
        res = run_independent_app_transfer(
            base_url=f"http://127.0.0.1:{port}",
            human_cases=human_cases,
            output_dir=tmp_path,
            audit_log_path=tmp_path / "t_audit.jsonl",
        )
        assert res["human_specified_candidates"] == 3
        assert res["system_discovered_candidates"] == 1
        assert res["unique_defects_from_human_specified"] == 1
        # 시스템 자동 발견 후보는 기대 정책이 UNKNOWN이므로 자동 결함 확정 금지 (검토 대기 분류)
        assert res["unique_defects_from_system_discovered"] == 0
        assert res["pending_policy_review_count"] == 1
        sys_rec = [r for r in res["records"] if r["origin"] == "system_discovered"][0]
        assert sys_rec["expected_decision"] == "UNKNOWN"
        assert sys_rec["policy_source"] == "unassigned_unknown"
        assert sys_rec["expected_body_marker"] is None
        assert res["normal_business_blocked"] == 0
        assert res["recall_and_fnr_estimated"] is False
        # 트리아지 추천에 정상 설명과 추가 확인 사항이 포함되는지 검증
        assert len(res["triage_top5"]) >= 1
        for rec in res["triage_top5"]:
            assert rec["benign_explanation"]
            assert len(rec["verification_checklist"]) >= 1
    finally:
        server.shutdown()

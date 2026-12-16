from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vsai.research.replay_contract import OfflineReplayEnvContract, verify_contract_equivalence
from vsai.research.replay_harness import (
    FIXED_EVAL_CONFIGS,
    TRAIN_CONFIGS,
    record_snapshots_from_real_app,
)
from vsai.research.transfer_eval import TransferAcceptanceCase, run_independent_app_transfer
from vsai.research.triage_benchmark import (
    CollectedPoolItem,
    ReferenceReviewTarget,
    evaluate_fixed_pool_strategies,
    normalize_eval_path,
)
from vsai.research.triage_schemas import (
    EvidenceTriageScorer,
    ExpectedPolicy,
    ObservedFact,
    extract_common_features_from_observed_fact,
    extract_common_features_from_simulation,
)


def test_public_api_auto_discovered_is_not_hardcoded_deny(tmp_path: Path) -> None:
    """자동 발견된 정상 공개 API(/rest/languages)가 DENY/결함으로 오분류되지 않고 UNKNOWN으로 분리되는지 검증."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/":
                body = b"<html><body><a href='/rest/languages'>Lang</a><a href='/rest/admin/cfg'>Cfg</a></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/rest/languages":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data":[{"key":"en","lang":"English"}]}')
            elif self.path == "/rest/admin/cfg":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"config":{"adminEmail":"sec@local","token":"synthetic"}}')
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = run_independent_app_transfer(
            base_url=f"http://127.0.0.1:{port}",
            human_cases=(),
            output_dir=tmp_path,
            audit_log_path=tmp_path / "audit.jsonl",
        )
        assert res["system_discovered_candidates"] == 2
        assert res["unique_defects_from_system_discovered"] == 0
        assert res["pending_policy_review_count"] == 2

        by_path = {r["path"]: r for r in res["records"]}
        assert by_path["/rest/languages"]["expected_decision"] == "UNKNOWN"
        assert by_path["/rest/languages"]["status"] == "기대 정책 미정(검토 대기)"
        assert by_path["/rest/admin/cfg"]["expected_decision"] == "UNKNOWN"

        # UNKNOWN이지만 민감 JSON 키(config, token)가 관측된 /rest/admin/cfg가 /rest/languages보다 상위 추천
        top_paths = [t["path"] for t in res["triage_top5"]]
        assert top_paths[0] == "/rest/admin/cfg"
        assert res["triage_top5"][0]["expected_policy_decision"] == "UNKNOWN"
        assert res["triage_top5"][0]["benign_explanation"]
        assert len(res["triage_top5"][0]["verification_checklist"]) >= 1
    finally:
        server.shutdown()


def test_common_features_preserve_missingness_and_vector_mask() -> None:
    """역할·응답이 없으면 결측(None)을 유지하고 벡터 마스크 0으로 구분하는지 검증."""
    unobserved_fact = ObservedFact(
        fact_id="f-unobs",
        target_app="demo",
        path="/api/orders/123",
        url="http://127.0.0.1:3000/api/orders/123",
        subject=None,
        http_status=None,
        feature_acquisition_http_requests=0,
    )
    feat = extract_common_features_from_observed_fact(unobserved_fact)
    assert feat.has_object_id_segment is True
    assert feat.is_api_or_data_path is True
    assert feat.subject_auth_tier is None
    assert feat.observed_http_status is None
    assert feat.multi_role_status_diff is None
    assert "observed_http_status" in feat.missing_field_names
    assert "multi_role_status_diff" in feat.missing_field_names

    vec, mask = feat.to_vector_with_mask()
    assert len(vec) == len(mask)
    # 앞 5개 구조 피처만 관측됨(1), 나머지 결측 피처는 모두 0
    assert mask[:5] == [1, 1, 1, 1, 1]
    assert all(m == 0 for m in mask[5:])

    # UNKNOWN + 미관측 후보도 정상 설명·추가 확인 사항·결측 안내를 생성
    rec = EvidenceTriageScorer().score_and_explain(
        unobserved_fact, feat, ExpectedPolicy(decision="UNKNOWN")
    )
    assert rec.expected_policy_decision == "UNKNOWN"
    assert rec.benign_explanation
    assert len(rec.verification_checklist) >= 1
    assert any("결측" in n for n in rec.missing_context_notes)


def test_fixed_pool_top5_benchmark_beats_legacy_on_malformed_and_reports_misses() -> None:
    """고정 후보 목록 비교: 구문 잡음 배제, UNKNOWN 고위험 상위 배치, 수집기 미탐 별도 보고 검증."""
    pool = [
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-1",
                target_app="DemoApp",
                path='/rest/admin/"https:/example.org"',
                url='http://127.0.0.1:3000/rest/admin/"https:/example.org"',
                http_status=500,
                content_type="text/html",
            ),
            depth=1,
            norm_path=normalize_eval_path('/rest/admin/"https:/example.org"'),
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-2",
                target_app="DemoApp",
                path='/rest/admin/"',
                url='http://127.0.0.1:3000/rest/admin/"',
                http_status=500,
                content_type="text/html",
            ),
            depth=1,
            norm_path=normalize_eval_path('/rest/admin/"'),
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-3",
                target_app="DemoApp",
                path="/about.php",
                url="http://127.0.0.1:3000/about.php",
                http_status=200,
                content_type="text/html",
                forms_count=0,
            ),
            depth=1,
            norm_path="/about.php",
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-3b",
                target_app="DemoApp",
                path="/instructions.php",
                url="http://127.0.0.1:3000/instructions.php",
                http_status=200,
                content_type="text/html",
                forms_count=0,
            ),
            depth=1,
            norm_path="/instructions.php",
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-4",
                target_app="DemoApp",
                path="/phpinfo.php",
                url="http://127.0.0.1:3000/phpinfo.php",
                http_status=200,
                content_type="text/html",
                observed_sensitive_markers=["phpinfo_diag"],
                forms_count=0,
            ),
            depth=2,
            norm_path="/phpinfo.php",
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-5",
                target_app="DemoApp",
                path="/vulnerabilities/upload",
                url="http://127.0.0.1:3000/vulnerabilities/upload",
                http_status=200,
                content_type="text/html",
                observed_sensitive_markers=["file_upload_input", "csrf_missing_token_form"],
                forms_count=1,
                form_input_names=["uploaded"],
            ),
            depth=2,
            norm_path="/vulnerabilities/upload",
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="c-6",
                target_app="DemoApp",
                path="/rest/admin/application-configuration",
                url="http://127.0.0.1:3000/rest/admin/application-configuration",
                http_status=200,
                content_type="application/json",
                observed_json_keys=["config", "application"],
                anon_status=200,
                auth_status=200,
                anon_matches_auth_body=True,
                feature_acquisition_http_requests=1,
            ),
            depth=2,
            norm_path="/rest/admin/application-configuration",
        ),
    ]
    refs = (
        ReferenceReviewTarget("/phpinfo.php", "info_disclosure", "G-PHPINFO", "phpinfo"),
        ReferenceReviewTarget("/vulnerabilities/upload", "file_upload", "G-UPLOAD", "upload"),
        ReferenceReviewTarget("/rest/admin/application-configuration", "info_disclosure", "G-CFG", "cfg"),
        ReferenceReviewTarget("/vulnerabilities/sqli", "injection_surface", "G-SQLI", "sqli missed"),
    )

    res = evaluate_fixed_pool_strategies(
        app_name="DemoApp",
        base_url="http://127.0.0.1:3000",
        pool=pool,
        queued_unvisited={"/vulnerabilities/sqli"},
        reference_targets=refs,
        crawl_budget=10,
        feature_http_budget=5,
        collection_http_requests=10,
        feature_acquisition_http_requests=1,
        collection_runtime_seconds=0.5,
    )

    # 자동 수집기가 놓친 /vulnerabilities/sqli가 별도 보고됨
    assert len(res.missed_by_collector) == 1
    assert res.missed_by_collector[0].path == "/vulnerabilities/sqli"
    assert "예산" in res.missed_by_collector[0].miss_reason

    # 새 방식은 구문 잡음 0건 + 유효 대상 3건 모두 상위 3위 안에 배치
    new_s = res.strategies["evidence_triage_with_roles"]
    leg_s = res.strategies["legacy_rule"]
    assert new_s.top5_malformed_mean == 0.0
    assert new_s.candidates_to_target_hits_mean == 3.0
    assert leg_s.top5_malformed_mean >= 1.0
    assert new_s.candidates_to_target_hits_mean < (leg_s.candidates_to_target_hits_mean or 99)


def test_offline_replay_contract_masks_no_leakage_and_equivalence() -> None:
    """오프라인 재생 reset/step/action_masks 계약: 정답 비노출, 결측 유지, 기존 Cycle 2와 100% 결과 일치."""
    snaps, _ = record_snapshots_from_real_app(TRAIN_CONFIGS[:2] + FIXED_EVAL_CONFIGS[:1])
    train_snaps = [s for s in snaps if s.split == "train"]
    eval_snap = [s for s in snaps if s.split == "eval"][0]

    env = OfflineReplayEnvContract(eval_snap, budget=5)
    obs, info = env.reset(seed=0)
    assert info["replay_only"] is True
    assert info["policy_engine_separate"] is True

    # 정답·원인·내부 설정명 비노출 검증
    dumped = obs.model_dump_json()
    assert "eval_cfg_01" not in dumped
    assert "RC-EV1" not in dumped
    assert "expected_decision" not in dumped
    assert "is_violation" not in dumped

    # 초기 상태: 모든 후보 선택 가능, 모든 응답 피처 결측(None)
    masks = env.action_masks()
    assert len(masks) == len(obs.candidates)
    assert all(masks)
    assert all(f.observed_http_status is None for f in obs.common_features)

    # 선택 후: 해당 액션만 False로 마스킹, 응답 피처는 선택된 후보만 채워짐
    obs2, reward, term, trunc, step_info = env.step(0)
    assert step_info["real_http_requests"] == 0
    assert env.action_masks()[0] is False
    assert env.action_masks()[1] is True
    assert obs2.common_features[0].observed_http_status is not None
    assert obs2.common_features[1].observed_http_status is None

    # 이미 선택된(마스킹된) 액션 재선택 시 명시적 예외 발생
    with pytest.raises(ValueError, match="마스크"):
        env.step(0)

    # 예산 소진 시 모든 마스크가 False로 전환
    for act in range(1, 5):
        obs_k, _, term_k, trunc_k, _ = env.step(act)
    assert trunc_k is True
    assert not any(env.action_masks())

    # 기존 Cycle 2 전략 3종과 100% 결과 일치 검증
    eq = verify_contract_equivalence(eval_snap, train_snaps, budget=10, seed=0)
    assert eq["random_equivalent"] is True
    assert eq["fixed_rule_equivalent"] is True
    assert eq["contextual_bandit_equivalent"] is True

    # SIMULATION 공통 피처 추출기가 정답 없이 동작하는지 추가 확인
    sim_feat = extract_common_features_from_simulation(obs.candidates[0], obs=None)
    assert sim_feat.observed_http_status is None
    assert sim_feat.observed_form_count is None

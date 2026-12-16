from __future__ import annotations

import json
from pathlib import Path

from vsai.research.blind_review import aggregate_blind_review_scores
from vsai.research.crapi_auth_experiment import classify_server_response_label


def test_server_response_labels_do_not_infer_unobserved_methods_or_spa_behavior() -> None:
    """GET 405는 '해당 메서드로 확인 불가', SPA 경로 GET 404는 '직접 GET 결과'로만 표기 검증."""
    assert (
        classify_server_response_label("/identity/api/v2/user/videos", "GET", 405)
        == "해당 메서드로 확인 불가 (GET 405)"
    )
    assert (
        classify_server_response_label("/login", "GET", 404)
        == "직접 GET 결과 (HTTP 404)"
    )
    assert (
        classify_server_response_label("/signup", "GET", 404)
        == "직접 GET 결과 (HTTP 404)"
    )
    assert classify_server_response_label("/identity/api/v2/user/dashboard", "GET", 200) == "GET 200"


def test_blind_score_aggregation_reports_auto_vs_supplemented_origins_without_modifying_pack() -> None:
    """동결 crAPI 블라인드 팩의 자동/보완 출처 분해와 분모 집계를 정확히 보고하는지 검증."""
    pack = Path("reports/crapi_blind_review.json")
    key = Path("reports/crapi_blind_review_key.json")
    assert pack.exists() and key.exists()

    agg = aggregate_blind_review_scores(pack, key, stage=1)
    assert agg["pool_context_label"] == "자동+보완 후보 12건에서의 Top-5"
    assert agg["pack_origin_counts"] == {"auto_discovered": 6, "tester_supplemented": 6}
    assert agg["legacy_rule"]["origin_breakdown"] == {
        "auto_discovered": 0,
        "tester_supplemented": 5,
    }
    assert agg["new_triage"]["origin_breakdown"] == {
        "auto_discovered": 1,
        "tester_supplemented": 4,
    }
    assert agg["total_items"] == 12
    assert agg["legacy_rule"]["confirmed_vulnerabilities_not_inferred"] is True
    assert agg["new_triage"]["confirmed_vulnerabilities_not_inferred"] is True


def test_followup_experiment_preserves_run1_and_leaks_no_secrets() -> None:
    """후속 실험이 별도 디렉터리에 격리되고 토큰·비밀번호가 저장되지 않았는지 검증."""
    run_dir = Path("reports/runs/crapi_auth_cause_exp_01")
    manifest = run_dir / "manifest.json"
    result_json = run_dir / "auth_condition_ab_result.json"
    report_md = run_dir / "auth_condition_ab_report.md"

    assert manifest.exists() and result_json.exists() and report_md.exists()

    # 첫 실행 매니페스트 및 블라인드 팩 보존 확인
    run1_manifest = json.loads(Path("reports/crapi_eval_manifest.json").read_text(encoding="utf-8"))
    assert run1_manifest["frozen_collector_version"] == "step2_query_dedup"
    assert "crapi_auth_cause_exp_01" not in Path("reports/crapi_blind_review.json").read_text(encoding="utf-8")

    # 후속 실험 출력물에 비밀번호·Bearer JWT 원문이 전혀 없는지 검증
    for p in (manifest, result_json, report_md):
        txt = p.read_text(encoding="utf-8")
        assert "SynPass!A123" not in txt
        assert "Bearer eyJ" not in txt

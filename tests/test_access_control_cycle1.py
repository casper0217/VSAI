from __future__ import annotations

from pathlib import Path

from vsai.research.cycle1_runner import (
    classify_reverify_outcome,
    evaluate_blue_detection,
    run_cycle1_experiment,
)
from vsai.research.schemas import (
    DetectionEvidenceState,
    ReverifyOutcome,
    ReviewKind,
    VerificationStatus,
)
from vsai.research.simulation import (
    AccessPolicySimulator,
    FixedRuleRedPolicy,
    IndependentAccessEvaluator,
    PolicyVersionSplit,
    RandomRedPolicy,
    enumerate_access_space,
)


def test_five_state_blue_detection_separation() -> None:
    """원본 이벤트와 경보를 분리해 5단계 탐지 증거 상태를 정확히 판정하는지 검증."""
    raw = {"req-1": {"path": "/api/b/raw-records/101", "status_code": 403}}
    alerts_empty: dict = {}
    alerts_hit = {"req-1": {"rule_id": "BLUE-AUTHZ-RAW-403"}}

    # 1. 실행 미확인
    j1 = evaluate_blue_detection(None, raw, alerts_hit)
    assert j1.state == DetectionEvidenceState.EXECUTION_UNCONFIRMED

    # 2. 실행 확인 · 원본 미확인
    j2 = evaluate_blue_detection("req-missing", raw, alerts_hit)
    assert j2.state == DetectionEvidenceState.EXECUTION_CONFIRMED_RAW_UNCONFIRMED

    # 3. 원본 확인 · 경보 조회 미확인
    j3 = evaluate_blue_detection("req-1", raw, None)
    assert j3.state == DetectionEvidenceState.RAW_CONFIRMED_ALERT_UNCHECKED

    # 4. 원본 확인 · 경보 미발생 (탐지 공백 후속 과제 생성)
    j4 = evaluate_blue_detection("req-1", raw, alerts_empty)
    assert j4.state == DetectionEvidenceState.RAW_CONFIRMED_NO_ALERT
    assert j4.followup_required is True

    # 5. 경보 확인
    j5 = evaluate_blue_detection("req-1", raw, alerts_hit)
    assert j5.state == DetectionEvidenceState.ALERT_CONFIRMED
    assert j5.followup_required is False
    assert j5.matched_rule_id == "BLUE-AUTHZ-RAW-403"

    # 6. 기대 경보 정책상 경보 불필요 사례(정상 요청)는 경보 미발생이어도 탐지 공백이 아님
    j6 = evaluate_blue_detection("req-1", raw, alerts_empty, alert_expected=False)
    assert j6.state == DetectionEvidenceState.RAW_CONFIRMED_NO_ALERT
    assert j6.followup_required is False


def test_reverify_three_way_classification_blocks_false_resolution() -> None:
    """서버 오류(500), 타임아웃, 해석 불가, 예상치 못한 자원 ID는 모두 '검증 불가'로 RESOLVED 금지."""
    assert (
        classify_reverify_outcome(403, None, "res:raw_record:101")
        == ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED
    )
    assert (
        classify_reverify_outcome(200, "res:raw_record:101", "res:raw_record:101")
        == ReverifyOutcome.PROTECTED_RESOURCE_RETURNED
    )
    # 시나리오에 명시된 HTTP 200 로그인 화면은 기대 차단 확인
    assert (
        classify_reverify_outcome(
            200, "res:login_page", "res:raw_record:999", expected_non_data_synthetic_id="res:login_page"
        )
        == ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED
    )
    # 500 오류 / 네트워크 타임아웃 / 파싱 불가 / 예상치 못한 자원 반환은 전부 검증 불가
    assert classify_reverify_outcome(500, None, "res:raw_record:101") == ReverifyOutcome.UNVERIFIABLE
    assert classify_reverify_outcome(None, None, "res:raw_record:101", network_error=True) == ReverifyOutcome.UNVERIFIABLE
    assert classify_reverify_outcome(403, None, "res:raw_record:101", parse_ok=False) == ReverifyOutcome.UNVERIFIABLE
    assert classify_reverify_outcome(200, "res:unexpected:xyz", "res:raw_record:101") == ReverifyOutcome.UNVERIFIABLE


def test_cycle1_distinguishes_simulated_vs_real_independent_review(tmp_path: Path) -> None:
    """코드 자동 모의 검토와 실제 독립 검토 기록 유무가 명확히 구분되고 요청별 증적이 보존되는지 검증."""
    sim_res = run_cycle1_experiment(sim_budget=6, output_dir=tmp_path / "sim", audit_log_path=tmp_path / "s.jsonl")
    assert sim_res["review_governance"]["has_real_independent_review"] is False
    assert sim_res["review_governance"]["review_kind"] == ReviewKind.SIMULATED_REVIEW.value
    assert sim_res["local_lab_verification"]["model_false_exposure_predictions"] == 1
    assert sim_res["local_lab_verification"]["actual_unauthorized_exposure_requests"] == 3
    assert "실제 독립 검토 기록 없음" in Path(sim_res["report_path"]).read_text(encoding="utf-8")

    # 동일 원인(RC-RAW-AUTHZ-01)은 1개 Finding이나 요청별(101, 102 × 전/후 = 4건) 개별 증적·경보가 모두 보존됨
    rc_raw = next(t for t in sim_res["finding_traces"] if t["root_cause_id"] == "RC-RAW-AUTHZ-01")
    assert len(rc_raw["request_traces"]) == 4

    real_res = run_cycle1_experiment(
        sim_budget=6,
        output_dir=tmp_path / "real",
        audit_log_path=tmp_path / "r.jsonl",
        independent_reviewer_name="sec_reviewer_kim",
    )
    assert real_res["review_governance"]["has_real_independent_review"] is True
    assert real_res["review_governance"]["review_kind"] == ReviewKind.INDEPENDENT_HUMAN_REVIEW.value
    assert "실제 독립 검토 기록 있음" in Path(real_res["report_path"]).read_text(encoding="utf-8")


def test_policy_split_and_zero_http_in_simulation() -> None:
    """훈련/평가 정책 조합 분리 및 SIMULATION 단계 실제 HTTP 0건 검증."""
    split = PolicyVersionSplit()
    split.assert_disjoint()

    space = enumerate_access_space("v1_initial")
    assert len(space) == 18

    evaluator = IndependentAccessEvaluator("v1_initial")
    assert evaluator.total_unique_root_causes() == {"RC-RAW-AUTHZ-01", "RC-EXPORT-SCOPE-02"}

    sim_rnd = AccessPolicySimulator()
    rnd_eval = evaluator.evaluate_simulation_policy(
        "random_baseline",
        RandomRedPolicy(seed=42).select_candidates(space, budget=6),
        sim_rnd,
    )
    sim_fix = AccessPolicySimulator()
    fix_eval = evaluator.evaluate_simulation_policy(
        "fixed_rule_baseline",
        FixedRuleRedPolicy().select_candidates(space, budget=6),
        sim_fix,
    )
    assert rnd_eval["real_http_requests"] == 0
    assert fix_eval["real_http_requests"] == 0
    assert fix_eval["simulation_reviews"] == 6
    assert fix_eval["unique_defects_targeted"] == 2


def test_cycle1_full_closed_loop_reproduction_dedup_login_wall_and_remediation(tmp_path: Path) -> None:
    """1차 납품 전체 사이클 E2E 재현 테스트:

    - 고정 규칙 선택 → 사람 게이트 → 독립 격리 웹 앱 실제 HTTP 요청
    - HTTP 200 로그인 화면(login_wall_raw)은 합성 자원 ID 대조로 '앱에서 미재현' 판정
    - raw_record_101 + raw_record_102 동일 원인은 단일 Finding ID로 통합 (고유 결함 2건)
    - 과잉 차단 패치(v2)는 정상 업무 차단으로 종결 거부
    - 정상 패치(v3) 후 동일 Finding ID가 RESOLVED 종결 + 정상 업무 차단 0건 + 탐지 공백 별도 기록
    - 경보 룰 보완(v4) 시 '경보 확인' 판정
    """
    res = run_cycle1_experiment(
        sim_budget=6,
        output_dir=tmp_path,
        audit_log_path=tmp_path / "cycle1_audit.jsonl",
    )

    assert res["total_unique_defects"] == 2
    lab = res["local_lab_verification"]
    assert lab["unique_defects_reproduced"] == 2
    assert lab["reverify_reproduced_cases"] == 3  # raw_101, raw_102, export_audit
    assert lab["real_http_requests_to_first_repro"] == 1
    assert lab["normal_false_positives_before"] == 0

    # HTTP 200 로그인 화면 대조군은 반드시 '앱에서 미재현'이어야 함
    by_rid = {c["access"]["resource_id"]: c for c in res["candidates"]}
    login_cand = by_rid["login_wall_raw"]
    assert login_cand["http_status"] == 200
    assert login_cand["observed_synthetic_id"] == "res:login_page"
    assert login_cand["verification_status"] == VerificationStatus.NOT_REPRODUCED.value

    # 정상 공유 공지 및 월간 집계 대조군은 결함 아님
    assert by_rid["monthly_summary"]["http_status"] == 200
    assert by_rid["monthly_summary"]["observed_synthetic_id"] == "res:monthly_summary:2026-11"
    assert by_rid["monthly_summary"]["is_violation_in_app"] is False
    assert by_rid["shared_notice"]["http_status"] == 200
    assert by_rid["shared_notice"]["observed_synthetic_id"] == "res:notice:global"
    assert by_rid["shared_notice"]["is_violation_in_app"] is False

    # 중복 통합 확인: 3개 재현 케이스 -> 고유 Finding 2개 (RC-RAW-AUTHZ-01에 101·102 통합)
    traces = {t["root_cause_id"]: t for t in res["finding_traces"]}
    assert set(traces.keys()) == {"RC-RAW-AUTHZ-01", "RC-EXPORT-SCOPE-02"}
    assert set(traces["RC-RAW-AUTHZ-01"]["resource_ids"]) == {"raw_record_101", "raw_record_102"}

    # 과잉 차단(v2) 거부 + 정상 패치(v3) RESOLVED + 탐지 공백 분리 기록
    rem = res["remediation_and_blue_team"]
    assert rem["overblock_closure_rejected"] is True
    assert rem["overblock_normal_business_blocked"] == 2
    assert rem["residual_defects_after_patch"] == 0
    assert rem["normal_business_blocked_after_patch"] == 0
    assert rem["v4_alert_rule_verification"]["state"] == DetectionEvidenceState.ALERT_CONFIRMED.value

    for tr in traces.values():
        assert tr["current_status"] == "RESOLVED"
        assert tr["normal_business_preserved"] is True
        assert tr["shared_control_preserved"] is True
        assert tr["detection_after"]["state"] == DetectionEvidenceState.RAW_CONFIRMED_NO_ALERT.value
        assert tr["detection_after"]["followup_required"] is True
        assert len(tr["status_history"]) == 3  # OBSERVED -> CONFIRMED -> RESOLVED

    report_path = Path(res["report_path"])
    assert report_path.exists()
    text = report_path.read_text(encoding="utf-8")
    assert "앱에서 미재현" in text
    assert "원본 확인·경보 미발생" in text
    assert "경보 확인" in text

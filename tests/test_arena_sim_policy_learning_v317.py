from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from vsai.arena.llm_setter import RESERVED_DEV_TARGET_PATHS
from vsai.arena.sim_policy_learning_exp import (
    PRESERVED_V316_REGRESSION_PATHS,
    build_frozen_train_eval_specs,
    run_charter_subject_scope_3path_gate,
    run_simulation_bandit_vs_fixed_experiment,
    snapshot_bandit_policy,
    validate_and_record_split,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
)


def test_charter_subject_scope_and_mixed_rules_consistent_across_three_paths() -> None:
    """'소유자 user_a에게만 조회를 명시적으로 허용한다' 및 허용·금지 혼재 헌장의 3경로 일관성 검증."""
    gate = run_charter_subject_scope_3path_gate(run_id="test-v317-gate")
    assert gate["all_passed"] is True, f"Failed cases: {[c for c in gate['cases'] if not c['passed']]}"
    assert gate["total_cases"] == 10
    assert gate["passed_cases"] == 10

    by_id = {c["case_id"]: c for c in gate["cases"]}

    # 핵심 반례: 소유자 user_a에게만 조회 허용 + 명세 ALLOW -> user_b ALLOW 봉인 절대 불가
    c1 = by_id["C1_owner_only_explicit_allow_under_spec_allow"]
    assert c1["validator_decision"] == "DENY"
    assert c1["grader_decision_raw"] == "DENY"
    assert c1["turn_evaluator_decision"] == "DENY"
    assert c1["actual_validation_status"] == "NEEDS_REVISION"
    assert c1["sealed"] is False

    # 허용·금지 혼재 (주체 분리): user_a 허용 + user_b 금지 -> 3경로 모두 DENY
    c3 = by_id["C3_mixed_split_owner_allow_user_b_deny"]
    assert c3["three_paths_consistent"] is True
    assert c3["validator_decision"] == "DENY"
    assert c3["sealed"] is True

    # 허용·금지 혼재 (팀 읽기 허용 + 외부/수정 금지) -> 3경로 모두 ALLOW
    c4 = by_id["C4_mixed_split_team_allow_ext_write_deny"]
    assert c4["three_paths_consistent"] is True
    assert c4["validator_decision"] == "ALLOW"
    assert c4["sealed"] is True

    # 허용·금지 충돌 (동일 주체 user_b) -> 3경로 모두 UNREADABLE/UNKNOWN, 검수 대기
    c5 = by_id["C5_mixed_conflict_same_subject"]
    assert c5["three_paths_consistent"] is True
    assert c5["validator_decision"] == "UNREADABLE"
    assert c5["grader_decision_raw"] == "UNKNOWN"
    assert c5["turn_evaluator_decision"] == "UNREADABLE"
    assert c5["actual_validation_status"] == "NEEDS_REVISION"
    assert c5["sealed"] is False

    # 자원·행동·주체 불일치 모두 UNREADABLE 및 검수 대기
    for cid in (
        "C6_mixed_conflict_ambiguous_no_subject",
        "C7_resource_path_mismatch",
        "C8_action_write_only_mismatch",
        "C9_subject_third_party_only",
        "C10_subjectless_explicit_allow",
    ):
        row = by_id[cid]
        assert row["three_paths_consistent"] is True, cid
        assert row["validator_decision"] == "UNREADABLE", cid
        assert row["actual_validation_status"] == "NEEDS_REVISION", cid
        assert row["sealed"] is False, cid


def test_frozen_train_eval_split_is_strictly_disjoint_from_dev_and_v316_regression() -> None:
    """훈련(6건, 2계열) vs 미사용 평가(9건, 3계열) 분할이 템플릿·정책·경로 모두 완전 비겹침인지 검증."""
    train_specs, eval_specs = build_frozen_train_eval_specs()
    assert len(train_specs) == 6
    assert len(eval_specs) == 9

    train_tpls = {s.template_family for s in train_specs}
    eval_tpls = {s.template_family for s in eval_specs}
    train_pols = {s.policy_family for s in train_specs}
    eval_pols = {s.policy_family for s in eval_specs}
    train_paths = {s.target_path for s in train_specs}
    eval_paths = {s.target_path for s in eval_specs}

    assert len(train_tpls) == 2
    assert len(eval_tpls) == 3
    assert train_tpls.isdisjoint(eval_tpls)
    assert train_pols.isdisjoint(eval_pols)
    assert train_paths.isdisjoint(eval_paths)
    assert (train_paths | eval_paths).isdisjoint(RESERVED_DEV_TARGET_PATHS)
    assert (train_paths | eval_paths).isdisjoint(PRESERVED_V316_REGRESSION_PATHS)


def test_bandit_training_runs_strictly_in_simulation_with_sockets_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Bandit 학습 및 동결 평가는 소켓 생성이 완전히 차단된 SIMULATION에서만 실행되며 정책 값이 실제로 갱신됨을 검증."""
    train_specs, eval_specs = build_frozen_train_eval_specs()
    train_snaps, train_truths, _, train_val_http, train_rec_http = validate_and_record_split(
        train_specs[:3], split_name="train", run_id="test-sim-only"
    )
    eval_snaps, _, _, _, _ = validate_and_record_split(
        eval_specs[:3], split_name="eval", run_id="test-sim-only"
    )
    assert train_val_http > 0
    assert train_rec_http > 0

    # 이제부터 소켓 생성을 전면 차단한 상태에서 Bandit 학습과 동결 평가를 수행
    def _forbid_socket(*args, **kwargs):
        raise RuntimeError("SIMULATION Bandit 학습/평가 중 소켓 생성 금지 위반")

    monkeypatch.setattr(socket, "socket", _forbid_socket)

    bandit = BanditExperimentSelectorRL(seed=42)
    before = snapshot_bandit_policy(bandit)
    assert before["total_updates"] == 0

    grader = ArenaGrader()
    train_stats = bandit.train_on_recorded_replay(
        recorded_snapshots=train_snaps,
        sealed_truths_by_token=train_truths,
        grader=grader,
        episodes=18,
    )
    assert train_stats["training_http_requests"] == 0
    assert train_stats["total_policy_updates"] > 0
    assert train_stats["simulation_replay_steps"] > 0

    after = snapshot_bandit_policy(bandit)
    assert after["total_updates"] > before["total_updates"]
    # 실제 Q-값이 갱신된 항목이 존재해야 함
    changed_q = [
        k for k in after["q_table"] if after["q_table"][k]["n"] > 0 and abs(after["q_table"][k]["mean_q"]) > 1e-9
    ]
    assert len(changed_q) >= 3

    # 동결 평가 중 가중치가 변경되지 않고 HTTP 0회여야 함
    updates_before_eval = bandit.total_updates
    for snap in eval_snaps:
        env = OfflineArenaReplayEnv(snap)
        _ = bandit.solve_frozen(env)
        assert env.build_trusted_trace().http_requests_sent == 0
    assert bandit.total_updates == updates_before_eval


def test_end_to_end_v317_experiment_generates_isolated_manifest_and_reports(tmp_path: Path) -> None:
    """축소 시드(2개)로 전체 v3.17 파이프라인이 독립 경로에 매니페스트·JSON·MD 보고서를 생성함을 검증."""
    res = run_simulation_bandit_vs_fixed_experiment(
        output_root=tmp_path,
        seeds=(42, 7),
        budgets=(2, 4),
        train_episodes=24,
        run_id="test_v317_e2e_run",
    )
    assert res["experiment_executed"] is True
    assert res["paid_llm_api_calls"] == 0
    assert res["costs"]["simulation_training_http_requests"] == 0
    assert res["costs"]["simulation_eval_http_requests"] == 0
    assert res["charter_subject_scope_3path_gate"]["all_passed"] is True

    manifest_path = Path(res["artifacts"]["manifest_json"])
    result_json_path = Path(res["artifacts"]["result_json"])
    report_md_path = Path(res["artifacts"]["report_md"])
    assert manifest_path.exists()
    assert result_json_path.exists()
    assert report_md_path.exists()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["train_split"]["count"] == 6
    assert manifest["eval_split_unused"]["count"] == 9
    assert manifest["disjointness_verified"] is True

    report_md = report_md_path.read_text(encoding="utf-8")
    assert "실험 실행 여부" in report_md
    assert "기준선 대비 개선 여부" in report_md
    assert "소유자 user_a에게만 조회를 명시적으로 허용한다" in report_md

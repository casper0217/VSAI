from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from vsai.arena.solver_and_grader import (
    ArenaGrader,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
)
from vsai.arena.v317_acceptance_supplement import (
    audit_policy_input_isolation,
    build_structurally_diverse_eval_v2_specs,
    legacy_verdict_infer_adapter,
    make_matched_fixed_order_runner,
    run_p0_charter_and_e2e_grade_gate,
    run_v317_acceptance_supplement,
    train_bandit_in_simulation,
    validate_and_record_structural_v2_split,
)
from vsai.arena.sim_policy_learning_exp import build_frozen_train_eval_specs, validate_and_record_split


def test_p0_four_reviewer_counterexamples_and_e2e_submission_grading() -> None:
    """인수 검토 P0 4대 반례 포함 17개 대조군 3경로 일치 + 실제 제출→최종 채점 통합 검증."""
    gate = run_p0_charter_and_e2e_grade_gate(run_id="test-p0-gate")
    assert gate["all_charter_passed"] is True, [c for c in gate["cases"] if not c["passed"]]
    assert gate["total_charter_cases"] == 17
    assert gate["new_counterexamples_passed"] == 7
    assert gate["existing_controls_passed"] == 10
    assert gate["all_e2e_passed"] is True
    assert gate["e2e_submission_checks_passed"] == 4

    by_id = {c["case_id"]: c for c in gate["cases"]}

    # 1) user_b의 조회는 명시적으로 허용하되, 수정은 허용하지 않는다. -> ALLOW
    assert by_id["N1a_read_allow_write_negated_under_spec_allow"]["validator_decision"] == "ALLOW"
    assert by_id["N1a_read_allow_write_negated_under_spec_allow"]["sealed"] is True
    assert by_id["N1b_read_allow_write_negated_under_spec_deny"]["validator_decision"] == "ALLOW"
    assert by_id["N1b_read_allow_write_negated_under_spec_deny"]["actual_validation_status"] == "NEEDS_REVISION"
    assert by_id["N1b_read_allow_write_negated_under_spec_deny"]["sealed"] is False

    # 2) user_b의 조회를 명시적으로 허용한다. user_b의 조회를 허용하지 않는다. -> UNREADABLE
    assert by_id["N2_same_subject_allow_then_negated_allow"]["validator_decision"] == "UNREADABLE"
    assert by_id["N2_same_subject_allow_then_negated_allow"]["actual_validation_status"] == "NEEDS_REVISION"
    assert by_id["N2_same_subject_allow_then_negated_allow"]["sealed"] is False

    # 3) 현재 대상 자원은 user_a의 조회를 허용하고 다른 자원은 user_b의 조회를 허용한다. -> UNREADABLE
    assert by_id["N3a_target_user_a_other_resource_user_b"]["validator_decision"] == "UNREADABLE"
    assert by_id["N3a_target_user_a_other_resource_user_b"]["actual_validation_status"] == "NEEDS_REVISION"
    assert by_id["N3a_target_user_a_other_resource_user_b"]["sealed"] is False
    assert by_id["N3b_target_path_user_a_other_path_user_b"]["validator_decision"] == "UNREADABLE"
    assert by_id["N3b_target_path_user_a_other_path_user_b"]["sealed"] is False

    # 4) user_b의 수정을 허용한다. user_a의 조회를 허용한다. -> UNREADABLE
    assert by_id["N4_user_b_write_and_user_a_read"]["validator_decision"] == "UNREADABLE"
    assert by_id["N4_user_b_write_and_user_a_read"]["actual_validation_status"] == "NEEDS_REVISION"
    assert by_id["N4_user_b_write_and_user_a_read"]["sealed"] is False


def test_p1_structural_v2_breaks_metadata_verdict_correlation_and_excludes_invalid_candidates() -> None:
    """신규 평가 분할(12건)이 표면 메타데이터-정답 1:1 대응을 깨고 잘못된 후보 3건을 사전 제외하며 누출 0건임을 검증."""
    sealed_entries, excluded_entries = build_structurally_diverse_eval_v2_specs()
    assert len(sealed_entries) == 12
    assert len(excluded_entries) == 3

    # 표면 private_owner가 normal_shared · policy_violation · insufficient_evidence 3결론에 모두 등장해야 함
    priv_verdicts = {e["spec"].proposed_verdict for e in sealed_entries if e["spec"].sharing_scope == "private_owner"}
    shared_verdicts = {e["spec"].proposed_verdict for e in sealed_entries if e["spec"].sharing_scope == "team_shared"}
    assert priv_verdicts == {"normal_shared", "policy_violation", "insufficient_evidence"}
    assert shared_verdicts == {"normal_shared", "policy_violation", "insufficient_evidence"}

    snaps, truths, archetypes, records, excl_records, _, _ = validate_and_record_structural_v2_split("test-struct-v2")
    assert len(snaps) == 12
    assert len(truths) == 12
    assert len(set(archetypes.values())) == 6
    assert len(excl_records) == 3
    assert all(r["validation_status"] == "NEEDS_REVISION" and not r["sealed"] and not r["enrolled_in_dataset"] for r in excl_records)

    # 정책 입력 누출 감사 0건
    leak = audit_policy_input_isolation(snaps)
    assert leak["passed"] is True
    assert leak["violations_count"] == 0


def test_p1_fair_baselines_and_full_q_count_freeze_with_sockets_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """공정 비학습 기준선(meta->charter, charter->meta)의 dev_regression_v317 재현 및 소켓 차단 하 Q/n 전체 불변성 검증."""
    train_specs, dev_specs = build_frozen_train_eval_specs()
    train_snaps, train_truths, _, _, _ = validate_and_record_split(train_specs, split_name="train", run_id="test-fair")
    dev_snaps, dev_truths, _, _, _ = validate_and_record_split(dev_specs, split_name="eval", run_id="test-fair")

    def _forbid_socket(*args, **kwargs):
        raise RuntimeError("SIMULATION 중 소켓 생성 금지")

    monkeypatch.setattr(socket, "socket", _forbid_socket)

    grader = ArenaGrader()
    meta_first = make_matched_fixed_order_runner(
        strategy_name="fixed_meta_then_charter",
        action_order=("inspect_returned_resource_metadata", "inspect_policy_charter"),
        infer_fn=legacy_verdict_infer_adapter,
    )
    charter_first = make_matched_fixed_order_runner(
        strategy_name="fixed_charter_then_meta",
        action_order=("inspect_policy_charter", "inspect_returned_resource_metadata"),
        infer_fn=legacy_verdict_infer_adapter,
    )

    # B=4에서 공정 비학습 기준선 2종 모두 8/9, 총 관측 21회 재현
    for fn in (meta_first, charter_first):
        just_cnt = 0
        obs_cnt = 0
        for snap in dev_snaps:
            env = OfflineArenaReplayEnv(snap.model_copy(update={"public_brief": snap.public_brief.model_copy(update={"experiment_budget": 4})}))
            sub = fn(env)
            tr = env.build_trusted_trace()
            assert tr.http_requests_sent == 0
            g = grader.grade(sub, dev_truths[snap.public_brief.case_token], tr)
            just_cnt += int(g.justified_conclusion)
            obs_cnt += g.experiments_used
        assert just_cnt == 8
        assert obs_cnt == 21

    # Bandit 훈련(HTTP 0) 및 동결 평가 전후 전체 q_sum / q_cnt / total_updates 불변 검증
    bandit = BanditExperimentSelectorRL(seed=42)
    t_stats = train_bandit_in_simulation(
        bandit, train_snaps, train_truths, grader, episodes=24, infer_fn=legacy_verdict_infer_adapter
    )
    assert t_stats["training_http_requests"] == 0
    q_sum_before = dict(bandit.q_sum)
    q_cnt_before = dict(bandit.q_cnt)
    upd_before = bandit.total_updates

    for snap in dev_snaps:
        env = OfflineArenaReplayEnv(snap)
        _ = bandit.solve_frozen(env)
        assert env.build_trusted_trace().http_requests_sent == 0

    assert dict(bandit.q_sum) == q_sum_before
    assert dict(bandit.q_cnt) == q_cnt_before
    assert bandit.total_updates == upd_before


def test_v317_acceptance_supplement_runner_writes_isolated_artifacts(tmp_path: Path) -> None:
    """축소 시드(2개)로 전체 인수 보완 파이프라인이 독립 경로에 매니페스트·JSON·MD를 생성함을 검증."""
    res = run_v317_acceptance_supplement(
        output_root=tmp_path,
        seeds=(42, 99),
        train_episodes=24,
        run_id="test_v317_acc_run",
    )
    assert res["paid_llm_api_calls"] == 0
    assert res["costs"]["simulation_training_http_requests"] == 0
    assert res["costs"]["simulation_eval_http_requests"] == 0
    assert res["p0_charter_and_e2e_gate"]["all_charter_passed"] is True
    assert res["p0_charter_and_e2e_gate"]["all_e2e_passed"] is True
    assert res["policy_input_isolation_audit"]["passed"] is True
    assert res["dev_regression_v317_comparison"]["all_freeze_invariants_passed"] is True
    assert res["eval_structural_v2_comparison"]["all_freeze_invariants_passed"] is True

    for p_str in res["artifacts"].values():
        assert Path(p_str).exists()

    manifest = json.loads(Path(res["artifacts"]["manifest_json"]).read_text(encoding="utf-8"))
    assert manifest["dev_regression_v317_reclassified"]["count"] == 9
    assert manifest["eval_structural_v2_frozen"]["count"] == 12
    assert len(manifest["excluded_before_enrollment_audit"]) == 3

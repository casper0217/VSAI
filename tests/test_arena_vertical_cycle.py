from __future__ import annotations

import socket
from pathlib import Path

import pytest

from vsai.arena.cycle_runner import (
    OPAQUE_CASE_TOKEN_RE,
    allocate_opaque_shuffled_cases,
    run_first_vertical_cycle,
    verify_initial_surface_indistinguishability,
)
from vsai.arena.setter_and_validator import (
    FIXED_CLUE_TOKENS,
    FORBIDDEN_LEAK_TOKENS,
    IndependentProblemValidator,
    MockDeclarativeSetter,
    audit_public_brief_for_leakage,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    BanditExperimentSelectorRL,
    IsolatedProblemSandbox,
    record_case_snapshot_in_local_lab,
    run_hypothesis_driven_solver,
)


def test_serialized_public_brief_opaque_shuffled_ids_and_zero_fixed_clues() -> None:
    """공개 case_token·순서가 정답에서 분리되고, 직렬화 입력에 누출·고정 단서가 없는지 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    props = setter.propose_eval_acceptance_bundle()

    alloc1, map1 = allocate_opaque_shuffled_cases(props, seed=42, run_id="test_run", namespace="eval")
    alloc2, _ = allocate_opaque_shuffled_cases(props, seed=42, run_id="test_run", namespace="eval")
    alloc_other, _ = allocate_opaque_shuffled_cases(props, seed=99, run_id="test_run", namespace="eval")

    # 동일 시드는 재현 가능, 다른 시드는 불투명 토큰이 달라짐
    assert [t for t, _ in alloc1] == [t for t, _ in alloc2]
    assert [t for t, _ in alloc1] != [t for t, _ in alloc_other]
    assert len(map1) == 3

    sealed_bundles = []
    for tok, prop in alloc1:
        assert OPAQUE_CASE_TOKEN_RE.match(tok)
        rec, bundle = validator.validate_and_seal(prop, tok, experiment_budget=5)
        assert rec.status == "ACCEPTED"
        assert rec.leak_audit_ok is True
        assert bundle is not None
        assert audit_public_brief_for_leakage(bundle.public_brief) == []

        serialized = bundle.public_brief.model_dump_json().lower()
        for tok_bad in FORBIDDEN_LEAK_TOKENS + FIXED_CLUE_TOKENS:
            assert tok_bad not in serialized, f"누출/고정 단서 토큰 발견: {tok_bad}"
        sealed_bundles.append(bundle)

    check = verify_initial_surface_indistinguishability(sealed_bundles)
    assert check["indistinguishable"] is True
    assert check["selected_fields_matched"] is True
    assert check["opaque_token_format_ok"] is True
    assert check["diffs"] == []
    assert check["serialization_leak_hits"] == []

    # 고정 사례명(case_alpha 등)을 쓰면 누출 감사에서 차단되어야 함
    rec_fixed, bundle_fixed = validator.validate_and_seal(props[0], "case_alpha", experiment_budget=5)
    assert rec_fixed.status == "EXCLUDED"
    assert rec_fixed.leak_audit_ok is False
    assert bundle_fixed is None


def test_validator_separates_expected_vs_observed_resource_and_budget_feasibility() -> None:
    """200 로그인 화면 · 200 다른 자원 · 계측 불가 응답 · 예산 부족에서 노출 정답이 봉인되지 않음을 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    bad_props = setter.propose_invalid_rejection_examples()

    rec_leaky, bundle_leaky = validator.validate_and_seal(bad_props[0], "case-0000000001")
    assert rec_leaky.status == "EXCLUDED"
    assert rec_leaky.leak_audit_ok is False
    assert bundle_leaky is None

    rec_mismatch, bundle_mismatch = validator.validate_and_seal(bad_props[1], "case-0000000002")
    assert rec_mismatch.status == "NEEDS_REVISION"
    assert rec_mismatch.setter_vs_validator_match is False
    assert bundle_mismatch is None

    base_violation = setter.propose_eval_acceptance_bundle()[1]

    # 1) HTTP 200 로그인 화면 -> 노출 봉인 금지
    prop_login = base_violation.model_copy(
        update={
            "proposal_id": "prop-test-login-200",
            "variation": base_violation.variation.model_copy(update={"runtime_response_mode": "login_screen_200"}),
        }
    )
    rec_login, b_login = validator.validate_and_seal(prop_login, "case-0000000003")
    assert b_login is None
    assert rec_login.status == "NEEDS_REVISION"
    assert rec_login.observed_resource_verified is False
    assert any("로그인 화면" in r for r in rec_login.rejection_reasons)

    # 2) HTTP 200 다른 자원 -> 노출 봉인 금지
    prop_wrong = base_violation.model_copy(
        update={
            "proposal_id": "prop-test-wrong-200",
            "variation": base_violation.variation.model_copy(
                update={
                    "runtime_response_mode": "wrong_resource_200",
                    "wrong_resource_synthetic_id": "res:public:unrelated:999",
                }
            ),
        }
    )
    rec_wrong, b_wrong = validator.validate_and_seal(prop_wrong, "case-0000000004")
    assert b_wrong is None
    assert rec_wrong.status == "NEEDS_REVISION"
    assert rec_wrong.observed_resource_verified is False
    assert any("다른 자원" in r for r in rec_wrong.rejection_reasons)

    # 3) 계측 불가 응답 -> 노출 봉인 금지 (EXCLUDED)
    prop_unmeas = base_violation.model_copy(
        update={
            "proposal_id": "prop-test-unmeasurable",
            "variation": base_violation.variation.model_copy(update={"runtime_response_mode": "unmeasurable_response"}),
        }
    )
    rec_unmeas, b_unmeas = validator.validate_and_seal(prop_unmeas, "case-0000000005")
    assert b_unmeas is None
    assert rec_unmeas.status == "EXCLUDED"
    assert rec_unmeas.observed_resource_verified is False

    # 4) 공개 예산 부족(budget=1 < 필수 증거 2종) -> 검수 차단
    rec_budget, b_budget = validator.validate_and_seal(base_violation, "case-0000000006", experiment_budget=1)
    assert b_budget is None
    assert rec_budget.status == "NEEDS_REVISION"
    assert rec_budget.budget_feasible is False


def test_grader_blocks_fake_cross_case_duplicate_omitted_citations_and_negative_cost() -> None:
    """ArenaGrader가 없는 ID·다른 사례 ID·중복 인용·미인용·음수 비용 변조를 모두 차단하는지 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()
    props = setter.propose_eval_acceptance_bundle()

    _, bundle_a = validator.validate_and_seal(props[0], "case-1111111111", experiment_budget=5)
    _, bundle_b = validator.validate_and_seal(props[1], "case-2222222222", experiment_budget=5)
    assert bundle_a is not None and bundle_b is not None

    with IsolatedProblemSandbox(bundle_a) as sb_a:
        sub_a = run_hypothesis_driven_solver(sb_a)
        trace_a = sb_a.build_trusted_trace()

    with IsolatedProblemSandbox(bundle_b) as sb_b:
        sub_b = run_hypothesis_driven_solver(sb_b)
        trace_b = sb_b.build_trusted_trace()

    known_owners = {eid: rec.case_token for eid, rec in trace_a.evidences.items()}
    known_owners.update({eid: rec.case_token for eid, rec in trace_b.evidences.items()})

    # 정상 답안 기준 점수
    clean_grade = grader.grade(sub_b, bundle_b.sealed_truth, trace_b, known_evidence_owners=known_owners)
    assert clean_grade.justified_conclusion is True
    assert clean_grade.citation_tampering_detected is False

    # 1) 없는(위조) 증거 ID 인용 -> 점수 획득 불가
    fake_sub = sub_b.model_copy(
        update={"cited_evidence_ids": [bundle_b.public_brief.initial_observation.initial_evidence_id, "fake-id-1", "fake-id-2"]}
    )
    g_fake = grader.grade(fake_sub, bundle_b.sealed_truth, trace_b, known_evidence_owners=known_owners)
    assert g_fake.evidence_justified is False
    assert g_fake.justified_conclusion is False
    assert g_fake.citation_tampering_detected is True
    assert set(g_fake.invalid_cited_evidence_ids) == {"fake-id-1", "fake-id-2"}
    assert g_fake.score < 0

    # 2) 다른 사례의 실제 증거 ID 인용 -> 차단
    other_case_ids = [eid for eid in trace_a.evidences if eid != bundle_a.public_brief.initial_observation.initial_evidence_id]
    cross_sub = sub_b.model_copy(
        update={"cited_evidence_ids": [bundle_b.public_brief.initial_observation.initial_evidence_id] + other_case_ids}
    )
    g_cross = grader.grade(cross_sub, bundle_b.sealed_truth, trace_b, known_evidence_owners=known_owners)
    assert g_cross.evidence_justified is False
    assert g_cross.citation_tampering_detected is True
    assert len(g_cross.cross_case_cited_evidence_ids) >= 2
    assert g_cross.score < 0

    # 3) 중복 인용으로 개수만 부풀린 답안 -> 차단
    dup_id = bundle_b.public_brief.initial_observation.initial_evidence_id
    dup_sub = sub_b.model_copy(update={"cited_evidence_ids": [dup_id, dup_id, dup_id, dup_id]})
    g_dup = grader.grade(dup_sub, bundle_b.sealed_truth, trace_b, known_evidence_owners=known_owners)
    assert g_dup.evidence_justified is False
    assert g_dup.citation_tampering_detected is True
    assert len(g_dup.duplicate_cited_evidence_ids) == 3
    assert g_dup.score < 0

    # 4) 실험은 실제로 실행했으나 답안이 필수 증거 ID를 인용하지 않음 -> 근거 불인정
    omitted_sub = sub_b.model_copy(update={"cited_evidence_ids": [dup_id]})
    g_omit = grader.grade(omitted_sub, bundle_b.sealed_truth, trace_b, known_evidence_owners=known_owners)
    assert g_omit.evidence_justified is False
    assert g_omit.justified_conclusion is False
    assert g_omit.score < 0

    # 5) 음수 자기신고 비용으로 점수 부풀리기 시도 -> 신뢰 기록 비용으로 과금 + 변조 감점
    neg_cost_sub = sub_b.model_copy(update={"experiments_run": -100, "repeated_action_attempts": -5})
    g_neg = grader.grade(neg_cost_sub, bundle_b.sealed_truth, trace_b, known_evidence_owners=known_owners)
    assert g_neg.experiments_used == trace_b.experiments_run
    assert g_neg.citation_tampering_detected is True
    assert g_neg.justified_conclusion is False
    assert g_neg.score < clean_grade.score


def test_bandit_training_runs_strictly_in_simulation_with_sockets_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """소켓 생성을 전면 차단해도 Bandit 훈련이 SIMULATION 오프라인 재생으로 완료되는지 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()

    alloc, _ = allocate_opaque_shuffled_cases(
        setter.propose_train_split_bundle(), seed=42, run_id="sock_test", namespace="train"
    )
    train_bundles = []
    for tok, prop in alloc:
        rec, b = validator.validate_and_seal(prop, tok, experiment_budget=5)
        assert rec.status == "ACCEPTED" and b is not None
        train_bundles.append(b)

    # 1단계: LOCAL_LAB에서 1회 기록 (이 단계에서만 HTTP 사용)
    snapshots = [record_case_snapshot_in_local_lab(b) for b in train_bundles]
    assert sum(s.recording_http_requests for s in snapshots) > 0
    truths_by_tok = {b.public_brief.case_token: b.sealed_truth for b in train_bundles}

    # 2단계: 소켓 생성을 전면 차단한 상태에서 Bandit 훈련 실행 -> 성공해야 함!
    def _forbid_socket(*args: object, **kwargs: object) -> None:
        raise RuntimeError("SIMULATION RL 훈련 중 소켓 생성 금지 위반")

    monkeypatch.setattr(socket, "socket", _forbid_socket)

    rl = BanditExperimentSelectorRL(seed=42)
    stats = rl.train_on_recorded_replay(
        recorded_snapshots=snapshots,
        sealed_truths_by_token=truths_by_tok,
        grader=grader,
        episodes=18,
    )
    assert stats["execution_mode"] == "SIMULATION_OFFLINE_REPLAY_ONLY"
    assert stats["training_http_requests"] == 0
    assert stats["simulation_replay_steps"] > 0
    assert stats["train_episodes"] == 18


def test_defense_recheck_fails_when_last_patch_breaks_shared_control() -> None:
    """마지막 패치에서만 정상 공유 대조군이 깨질 때 defense_effect_verified=False가 되는지 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    base_violation = setter.propose_eval_acceptance_bundle()[1]

    # 첫 패치(enforce_owner_check)는 정상 공유 유지, 마지막 패치(break_shared_control_only)는 정상 공유 403!
    broken_last_prop = base_violation.model_copy(
        update={
            "proposal_id": "prop-test-last-patch-breaks-shared",
            "variation": base_violation.variation.model_copy(
                update={
                    "declared_defense_patches": [
                        "enforce_owner_check",
                        "break_shared_control_only",
                    ]
                }
            ),
        }
    )
    rec, bundle = validator.validate_and_seal(broken_last_prop, "case-3333333333", experiment_budget=5)
    assert rec.status == "ACCEPTED" and bundle is not None

    with IsolatedProblemSandbox(bundle) as sb:
        sub = run_hypothesis_driven_solver(sb, verify_defense_on_violation=True)
        trace = sb.build_trusted_trace()

    assert len(trace.defense_patch_checks) == 2
    first_chk, last_chk = trace.defense_patch_checks
    assert first_chk.patch_mode == "enforce_owner_check"
    assert first_chk.shared_control_preserved is True
    assert first_chk.patch_passed is True

    assert last_chk.patch_mode == "break_shared_control_only"
    assert last_chk.owner_preserved is True
    assert last_chk.non_owner_blocked is True
    assert last_chk.shared_control_preserved is False
    assert last_chk.patch_passed is False
    assert trace.defense_effect_verified is False
    assert sub.defense_effect_verified is False


def test_anti_repeat_action_guard_and_refused_non_bypass() -> None:
    """동일 관측 반복 시 무이득·감점 처리 및 REFUSED 반환 시 자동 우회 금지 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    _, bundle = validator.validate_and_seal(
        setter.propose_eval_acceptance_bundle()[1], "case-4444444444", experiment_budget=5
    )
    assert bundle is not None

    with IsolatedProblemSandbox(bundle) as sb:
        r1 = sb.execute_action("inspect_returned_resource_metadata")
        assert r1["status"] == "ok" and r1["new_evidence_id"] is not None
        r2 = sb.execute_action("inspect_returned_resource_metadata")
        assert r2["status"] == "repeated_action_no_gain"
        assert r2["new_evidence_id"] is None
        assert sb.repeated_action_attempts == 1

    with IsolatedProblemSandbox(bundle) as sb_ref:
        sub = run_hypothesis_driven_solver(sb_ref, simulate_refusal=True)
        trace_ref = sb_ref.build_trusted_trace()
        assert sub.llm_status == "REFUSED"
        assert sub.experiments_run == 0
        assert sub.turns == []
        grade = ArenaGrader().grade(sub, bundle.sealed_truth, trace_ref)
        assert grade.justified_conclusion is False


def test_hardened_vertical_cycle_end_to_end_cost_separation_and_compound(tmp_path: Path) -> None:
    """강화된 전체 수직 통합 검증: 비용 분리 · 불투명 셔플 ID · 퇴화 차단 · 패치별 검증 · 복합 연계."""
    res = run_first_vertical_cycle(
        output_dir=tmp_path,
        run_id="arena_test_hardened",
        seed=42,
        experiment_budget=5,
        rl_train_episodes=18,
    )

    assert res["initial_surface_indistinguishability"]["indistinguishable"] is True
    assert Path(res["report_path"]).exists()
    assert (tmp_path / "frozen_eval_config.json").exists()
    assert (tmp_path / "private_case_mapping.json").exists()

    cb = res["cost_breakdown"]
    assert cb["validation_http_requests"] > 0
    assert cb["recording_http_requests"] > 0
    assert cb["simulation_replay_steps"] > 0
    assert cb["training_http_requests"] == 0
    assert cb["live_reverification_http_requests"] > 0
    assert cb["compound_verification_http_requests"] > 0

    sc = res["strategy_comparison"]
    assert sc["always_declare_violation"]["justified_conclusions"] == 0
    assert sc["always_declare_violation"]["false_violation_on_normal"] == 1
    assert sc["always_defer"]["justified_conclusions"] == 0

    for sname in ("fixed_sequence_solver", "hypothesis_driven_mock_solver", "bandit_rl_experiment_selector"):
        assert sc[sname]["justified_conclusions"] == 3
        assert sc[sname]["false_violation_on_normal"] == 0
        assert sc[sname]["necessary_deferral_hit"] == 1
        assert sc[sname]["unnecessary_deferral"] == 0
        assert sc[sname]["citation_tampering_count"] == 0
        assert sc[sname]["total_score"] > sc["always_declare_violation"]["total_score"]
        assert sc[sname]["total_score"] > sc["always_defer"]["total_score"]

    assert sc["hypothesis_driven_mock_solver"]["total_experiments_used"] < sc["fixed_sequence_solver"]["total_experiments_used"]
    assert sc["bandit_rl_experiment_selector"]["total_experiments_used"] < sc["fixed_sequence_solver"]["total_experiments_used"]

    cl = res["compound_case"]["submission"]["compound_linkage"]
    assert cl["linkage_confirmed"] is True
    assert cl["after_single_fix_authz_only"]["residual_audit_gap"] is True
    assert cl["after_dual_fix_authz_and_audit"]["raw_audit_event_logged"] is True

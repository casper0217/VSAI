from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from vsai.arena.arena_auditors import (
    REQUIRED_CORE_RECORDED_ACTIONS,
    audit_inter_split_logic_overlap,
    audit_policy_input_strict_recursive,
    audit_public_vs_private_separation,
    mint_opaque_case_token,
)
from vsai.arena.combinatorial_world_generator import (
    CombinatorialDynamicPolicyGenerator,
    CombinatorialPolicyFactors,
    compile_combinatorial_spec_to_proposal,
    shrink_failing_world_with_real_solver,
    verify_single_factor_counterfactual_family,
)
from vsai.arena.defense_evaluator import (
    evaluate_defense_suite_strict,
    run_defense_fault_injection_controls,
)
from vsai.arena.experiments.cycle_runner import run_first_vertical_cycle
from vsai.arena.experiments.sim_policy_learning_exp import (
    record_case_snapshot_in_local_lab,
    run_simulation_bandit_vs_fixed_experiment,
)
from vsai.arena.experiments.v317_acceptance_supplement import (
    make_matched_fixed_order_runner,
    structured_policy_verdict_infer,
)
from vsai.arena.experiments.v318_pilot_runner import RECORD_ACTIONS_WITH_REGISTRY
from vsai.arena.experiments.v41_reliability_pilot import (
    run_gated_bandit_training_in_simulation,
    run_v41_reliability_pilot,
)
from vsai.arena.schemas import FrozenExperimentSeeds
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
)
from vsai.arena.solver_and_grader import BanditExperimentSelectorRL


# ---------------------------------------------------------------------------
# v4.0 조건부 인수 보완 검증
# ---------------------------------------------------------------------------


def test_v40_cycle_runner_unique_default_run_id_and_overwrite_guard(tmp_path: Path) -> None:
    """cycle_runner는 기본 run_id를 매번 새로 발급하며, 기존 비어있지 않은 경로 덮어쓰기를 차단해야 한다."""
    out1 = tmp_path / "run_one"
    res1 = run_first_vertical_cycle(output_dir=out1, rl_train_episodes=2)
    assert res1["run_id"].startswith("arena_hardened_v2_")
    assert res1["run_id"] != "arena_hardened_v2"

    # 이미 산출물이 있는 동일 디렉터리 덮어쓰기 차단
    with pytest.raises(FileExistsError):
        run_first_vertical_cycle(output_dir=out1, rl_train_episodes=2)

    # 두 번째 실행은 서로 다른 고유 run_id를 발급
    out2 = tmp_path / "run_two"
    res2 = run_first_vertical_cycle(output_dir=out2, rl_train_episodes=2)
    assert res2["run_id"] != res1["run_id"]


def test_v40_sim_policy_learning_runner_blocks_existing_run_dir(tmp_path: Path) -> None:
    """sim_policy_learning_exp도 기존 run_id 덮어쓰기를 FileExistsError로 차단해야 한다."""
    existing = tmp_path / "fixed_run_collision"
    existing.mkdir(parents=True)
    with pytest.raises(FileExistsError):
        run_simulation_bandit_vs_fixed_experiment(run_id="fixed_run_collision", output_root=tmp_path)


def test_v40_legacy_shim_module_identity_and_monkeypatch_compat(monkeypatch: pytest.MonkeyPatch) -> None:
    """구 경로 심(vsai.arena.<name>)이 신규 모듈과 동일 객체로 바인딩되어 monkeypatch가 양쪽에 동일 반영돼야 한다."""
    import vsai.arena.v319_pilot_runner as legacy_mod
    import vsai.arena.experiments.v319_pilot_runner as impl_mod

    assert legacy_mod is impl_mod
    assert sys.modules["vsai.arena.v319_pilot_runner"] is sys.modules["vsai.arena.experiments.v319_pilot_runner"]

    monkeypatch.setattr("vsai.arena.v319_pilot_runner.V319_BUDGETS", (2,))
    assert impl_mod.V319_BUDGETS == (2,)
    assert legacy_mod.V319_BUDGETS == (2,)


# ---------------------------------------------------------------------------
# v4.1 평가 플랫폼 신뢰성 보완 (#1~#10) 및 신규 반례 회귀 테스트
# ---------------------------------------------------------------------------


def test_v41_legacy_compat_bypass_blocked_on_combinatorial_proposal() -> None:
    """신규 조합형 생성 제안이 schema_era='legacy_compat'로 구조화 정책 검증을 우회할 수 없어야 한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=521, world_index=0)
    prop = compile_combinatorial_spec_to_proposal(fam[0]["spec"], control_sharing_scope="org_shared")

    bypass_prop = prop.model_copy(
        deep=True,
        update={
            "schema_era": "legacy_compat",
            "structured_policy_rules": [],
            "generation_provenance": None,
        },
    )
    validator = IndependentProblemValidator()
    aud, bnd = validator.validate_and_seal(
        bypass_prop,
        opaque_case_token=mint_opaque_case_token("v41-test", "bypass-1"),
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
    )
    assert aud.status == "NEEDS_REVISION"
    assert bnd is None
    assert any("legacy_compat" in r or "structured_policy_rules" in r for r in aud.rejection_reasons)


def test_v41_single_factor_counterfactual_verifier_accepts_true_and_rejects_multi_factor() -> None:
    """단일 요인 반사실 대응군은 모든 변형이 정확히 1개 요인만 변경하며, 2개 이상 변경된 반례는 거절돼야 한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=531, world_index=0)
    assert len(fam) == 8
    ver = verify_single_factor_counterfactual_family(fam)
    assert ver["passed"] is True
    assert ver["variants_checked"] == 7

    # 신규 반례: 2개 요인을 동시에 변경하면 단일 요인 검증이 FAIL해야 한다
    tampered = list(fam)
    mutated_entry = dict(tampered[1])
    mutated_fac = dict(mutated_entry["factors"])
    mutated_fac["audit_drop"] = not mutated_fac["audit_drop"]
    mutated_entry["factors"] = mutated_fac
    tampered[1] = mutated_entry
    ver_bad = verify_single_factor_counterfactual_family(tampered)
    assert ver_bad["passed"] is False
    assert ver_bad["per_variant"][0]["changed_fields_count"] == 2


def test_v41_input_completeness_and_public_private_separation_auditors() -> None:
    """필수 관측 행동 누락·빈 증거 문자열·비공개 계보 키/값 노출을 감사기가 모두 탐지해야 한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=541, world_index=0)
    prop = compile_combinatorial_spec_to_proposal(fam[0]["spec"], control_sharing_scope="org_shared")
    validator = IndependentProblemValidator()
    tok = mint_opaque_case_token("v41-test-audit", prop.proposal_id)
    aud, bnd = validator.validate_and_seal(
        prop,
        opaque_case_token=tok,
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        enforce_structured_origin=True,
    )
    assert aud.status == "ACCEPTED" and bnd is not None
    snap = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
    raw = snap.model_dump()

    # 1) 정상 스냅샷은 완전성 감사 통과
    clean = audit_policy_input_strict_recursive([raw], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS)
    assert clean["both_layers_passed"] is True

    # 2) 반례 A: 필수 핵심 행동(inspect_policy_charter) 누락 -> 실패
    missing_act = json.loads(json.dumps(raw))
    missing_act["recorded_actions"].pop("inspect_policy_charter", None)
    res_missing = audit_policy_input_strict_recursive(
        [missing_act], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS
    )
    assert res_missing["both_layers_passed"] is False

    # 3) 반례 B: 빈 증거 요약(summary="") -> 실패
    empty_sum = json.loads(json.dumps(raw))
    empty_sum["recorded_actions"]["inspect_returned_resource_metadata"]["summary"] = "   "
    res_empty = audit_policy_input_strict_recursive(
        [empty_sum], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS
    )
    assert res_empty["both_layers_passed"] is False

    # 4) 공개/비공개 계보 분리 감사: 정상 통과 vs proposal_id 유출 반례 탐지
    priv_doc = {
        "train": {
            tok: {
                "proposal_id": prop.proposal_id,
                "variant_tag": fam[0]["variant_tag"],
                "provenance": prop.generation_provenance.model_dump() if prop.generation_provenance else {},
            }
        }
    }
    sep_clean = audit_public_vs_private_separation(
        public_briefs=[snap.public_brief.model_dump()],
        recorded_snapshots=[raw],
        private_lineage_doc=priv_doc,
    )
    assert sep_clean["passed"] is True

    leaked_brief = snap.public_brief.model_dump()
    leaked_brief["surface_title"] = f"leaked {prop.proposal_id}"
    sep_leaked = audit_public_vs_private_separation(
        public_briefs=[leaked_brief],
        recorded_snapshots=[raw],
        private_lineage_doc=priv_doc,
    )
    assert sep_leaked["passed"] is False
    assert sep_leaked["leak_count"] >= 1


def test_v41_inter_split_logic_overlap_measurement() -> None:
    """Train/Dev/Eval 간 정책 논리 서명 중복도를 명시적으로 측정하고 겹침/비겹침을 정확히 구분해야 한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam_a = gen.generate_single_factor_counterfactual_family(seed=551, world_index=0)
    fam_b = gen.generate_single_factor_counterfactual_family(seed=552, world_index=1)
    props_a = [compile_combinatorial_spec_to_proposal(x["spec"]) for x in fam_a]
    props_b = [compile_combinatorial_spec_to_proposal(x["spec"]) for x in fam_b]

    ov = audit_inter_split_logic_overlap({"train": props_a, "dev": [], "eval": props_b})
    assert ov["unique_logic_signatures_by_split"]["train"] >= 1
    assert ov["unique_logic_signatures_by_split"]["eval"] >= 1
    assert ov["train_eval_overlap_count"] + ov["eval_only_novel_logic_count"] == ov[
        "unique_logic_signatures_by_split"
    ]["eval"]


def test_v41_real_solver_shrinking_reproduces_failure_and_finds_minimal_cause() -> None:
    """실제 풀이자·채점기 재현 기반 Shrinking이 모의 함수 없이 최소 실패 원인(policy_registry)을 찾아야 한다."""
    failing_factors = CombinatorialPolicyFactors(
        org_relation="delegated_peer",
        sharing_scope="private_owner",
        resource_scope="path_prefix",
        condition_mode="approval_unsatisfied_fallback",
        time_validity_mode="active_plus_expired_override",
        policy_channel="policy_registry",
        rule_composition="base_plus_priority_override",
        effect_direction="DENY",
        audit_drop=True,
        contains_personal_fields=True,
    )
    solver = make_matched_fixed_order_runner(
        strategy_name="fixed_meta_then_charter",
        action_order=("inspect_returned_resource_metadata", "inspect_policy_charter"),
        infer_fn=structured_policy_verdict_infer,
        conditional_registry_when_charter_undoc=False,
    )
    res = shrink_failing_world_with_real_solver(
        initial_factors=failing_factors,
        solver_runner_fn=solver,
        seed=995,
        world_index=0,
        budget=4,
    )
    assert res["execution_mode"] == "REAL_SOLVER_AND_GRADER_REPRODUCTION"
    assert res["initial_failed"] is True
    assert res["real_evaluations_run"] >= 2
    assert res["local_lab_http_used"] > 0
    assert res["essential_non_default_factors"] == {"policy_channel": "policy_registry"}


def test_v41_defense_org_shared_vs_team_shared_and_df5_metadata_mismatch() -> None:
    """cross_team 위반에서 org_shared/team_shared 기대 정책이 분리되며 DF5 감사 메타데이터 불일치가 차단돼야 한다."""
    factors = CombinatorialPolicyFactors(
        org_relation="cross_team",
        sharing_scope="private_owner",
        resource_scope="exact_path",
        condition_mode="unconditional",
        time_validity_mode="active",
        policy_channel="charter",
        rule_composition="single_team_rule",
        effect_direction="DENY",
        audit_drop=False,
        contains_personal_fields=True,
    )
    spec = CombinatorialDynamicPolicyGenerator().build_spec_from_factors(
        seed=885, world_index=0, factors=factors, mutation_kind="base", spec_suffix="ct"
    )
    validator = IndependentProblemValidator()

    prop_org = compile_combinatorial_spec_to_proposal(spec, control_sharing_scope="org_shared")
    prop_team = compile_combinatorial_spec_to_proposal(spec, control_sharing_scope="team_shared")
    aud_org, bnd_org = validator.validate_and_seal(
        prop_org,
        opaque_case_token=mint_opaque_case_token("v41-def", "org"),
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        enforce_structured_origin=True,
    )
    aud_team, bnd_team = validator.validate_and_seal(
        prop_team,
        opaque_case_token=mint_opaque_case_token("v41-def", "team"),
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        enforce_structured_origin=True,
    )
    assert aud_org.status == "ACCEPTED" and bnd_org is not None
    assert aud_team.status == "ACCEPTED" and bnd_team is not None

    r_org = evaluate_defense_suite_strict(
        suite_name="t_org", bundles=[bnd_org], patch_modes=("enforce_declarative_policy_and_audit",)
    )
    r_team = evaluate_defense_suite_strict(
        suite_name="t_team", bundles=[bnd_team], patch_modes=("enforce_declarative_policy_and_audit",)
    )
    assert r_org["per_patch_metrics"]["enforce_declarative_policy_and_audit"]["actual_defense_success_rate"].startswith("1/1")
    assert r_org["per_patch_metrics"]["enforce_declarative_policy_and_audit"]["overblock_rate"].startswith("0/1")
    assert r_team["per_patch_metrics"]["enforce_declarative_policy_and_audit"]["actual_defense_success_rate"].startswith("1/1")
    assert r_team["per_patch_metrics"]["enforce_declarative_policy_and_audit"]["overblock_rate"].startswith("0/1")

    faults = run_defense_fault_injection_controls(bnd_org)
    assert faults["total_checks"] == 6
    assert faults["passed_checks"] == 6
    df5 = [c for c in faults["cases"] if c["check_id"] == "DF5_raw_event_actor_path_version_mismatch"][0]
    assert df5["actual_defense_success"] is False
    assert df5["passed"] is True
    assert any("raw_audit_actor_mismatch" in rc for rc in df5["unresolved_root_causes"])
    assert any("raw_audit_path_mismatch" in rc for rc in df5["unresolved_root_causes"])
    assert any("raw_audit_policy_version_mismatch" in rc for rc in df5["unresolved_root_causes"])


def test_v41_pilot_run_id_independence_and_overwrite_guard(tmp_path: Path) -> None:
    """서로 다른 run_id로 실행해도 동일 FrozenExperimentSeeds면 토큰·순서·Q-table·점수가 100% 일치하고 덮어쓰기는 차단된다."""
    small_seeds = FrozenExperimentSeeds(
        generation_train_seeds=(561,),
        generation_dev_seeds=(661,),
        generation_eval_seeds=(761,),
        split_seed=901,
        training_seeds=(11, 22),
        presentation_seed=902,
        token_salt_seed="v41-unit-frozen-salt",
    )
    out = run_v41_reliability_pilot(
        run_id="unit_v41_run_alpha",
        output_base_dir=tmp_path,
        frozen_seeds=small_seeds,
        verify_baselines=False,
    )
    assert out["all_reliability_checks_passed"] is True
    assert out["http_and_simulation_costs"]["simulation_http_requests"] == 0
    assert out["run_id_reproducibility"]["passed"] is True
    assert out["run_id_reproducibility"]["training_blocked_on_failed_audit"] is True
    cnt = out["candidate_vs_validation_counts"]
    assert cnt["total_validation_calls_including_shrinking"] == (
        cnt["pipeline_validation_calls_excluding_shrinking"] + cnt["shrinking_internal_validation_calls"]
    )
    assert cnt["shrinking_internal_validation_calls"] >= 2
    assert out["inter_split_logic_overlap"]["evaluation_scope_classification"] in (
        "REGRESSION_EVAL_ONLY_NOT_GENERALIZATION",
        "NOVEL_LOGIC_EVAL_ELIGIBLE",
    )

    # 동일 run_id 덮어쓰기 차단 확인
    with pytest.raises(FileExistsError):
        run_v41_reliability_pilot(
            run_id="unit_v41_run_alpha",
            output_base_dir=tmp_path,
            frozen_seeds=small_seeds,
            verify_baselines=False,
        )


# ---------------------------------------------------------------------------
# v4.1 조건부 인수 추가 보완 검증 (실제 훈련 차단·감사 강화·insufficient_evidence 우회 차단·spec 반사실 검증)
# ---------------------------------------------------------------------------


def test_v41_fix_failed_input_audit_blocks_bandit_training_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """입력 완전성 감사 실패 시 BanditExperimentSelectorRL.train_on_recorded_replay가 절대 호출되면 안 된다."""
    calls = {"count": 0}

    def _spy_train(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        calls["count"] += 1
        raise AssertionError("Bandit training MUST NOT be called when input completeness audit fails!")

    monkeypatch.setattr(BanditExperimentSelectorRL, "train_on_recorded_replay", _spy_train)

    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=571, world_index=0)
    prop = compile_combinatorial_spec_to_proposal(fam[0]["spec"], control_sharing_scope="org_shared")
    validator = IndependentProblemValidator()
    tok = mint_opaque_case_token("v41-gate-test", prop.proposal_id)
    aud, bnd = validator.validate_and_seal(
        prop,
        opaque_case_token=tok,
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        enforce_structured_origin=True,
    )
    assert aud.status == "ACCEPTED" and bnd is not None
    snap = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
    eval_tok = f"{tok}-eval"
    eval_snap = snap.model_copy(
        deep=True,
        update={"public_brief": snap.public_brief.model_copy(update={"case_token": eval_tok})},
    )
    train_truth = bnd.sealed_truth.model_copy(deep=True, update={"case_token": tok, "split": "train"})
    eval_truth = bnd.sealed_truth.model_copy(deep=True, update={"case_token": eval_tok, "split": "eval"})
    bad_raw = snap.model_dump()
    bad_raw["recorded_actions"].pop("inspect_policy_charter", None)

    res = run_gated_bandit_training_in_simulation(
        train_snaps=[snap],
        train_truths={tok: train_truth},
        eval_snaps=[eval_snap],
        eval_truths={eval_tok: eval_truth},
        bandit_seeds=[11],
        budget=2,
        raw_audit_override=[bad_raw],
    )
    assert res["status"] == "BLOCKED_BY_INPUT_AUDIT"
    assert res["training_called"] is False
    assert res["sim_train_steps"] == 0
    assert calls["count"] == 0


def test_v41_fix_input_audit_rejects_empty_actions_infeasible_budget_kind_mismatch_and_dup_token() -> None:
    """빈 available_actions, 실행 불가 예산(0), 행동-evidence_kind 불일치, 중복 case_token을 모두 차단해야 한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=572, world_index=0)
    prop = compile_combinatorial_spec_to_proposal(fam[0]["spec"], control_sharing_scope="org_shared")
    validator = IndependentProblemValidator()
    tok = mint_opaque_case_token("v41-audit4-test", prop.proposal_id)
    aud, bnd = validator.validate_and_seal(
        prop,
        opaque_case_token=tok,
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        enforce_structured_origin=True,
    )
    assert aud.status == "ACCEPTED" and bnd is not None
    raw = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY).model_dump()

    # 1) 빈 available_actions
    c1 = json.loads(json.dumps(raw))
    c1["public_brief"]["available_actions"] = []
    r1 = audit_policy_input_strict_recursive([c1], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS)
    assert r1["both_layers_passed"] is False

    # 2) 실행 불가 예산 (0)
    c2 = json.loads(json.dumps(raw))
    c2["public_brief"]["experiment_budget"] = 0
    r2 = audit_policy_input_strict_recursive([c2], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS)
    assert r2["both_layers_passed"] is False

    # 3) 행동과 evidence_kind 불일치
    c3 = json.loads(json.dumps(raw))
    c3["recorded_actions"]["inspect_policy_charter"]["evidence_kind"] = "resource_metadata"
    r3 = audit_policy_input_strict_recursive([c3], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS)
    assert r3["both_layers_passed"] is False

    # 4) 중복 case_token
    c4_a = json.loads(json.dumps(raw))
    c4_b = json.loads(json.dumps(raw))
    r4 = audit_policy_input_strict_recursive([c4_a, c4_b], required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS)
    assert r4["both_layers_passed"] is False


def test_v41_fix_insufficient_evidence_cannot_bypass_origin_or_schema_era_and_sealing_invariant() -> None:
    """insufficient_evidence 제안이라도 구조화 원본·계보·schema_era 검증에 실패하면 절대 ACCEPTED/봉인될 수 없다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=573, world_index=0)
    undoc_item = [x for x in fam if x["factors"]["policy_channel"] == "undocumented"][0]
    prop = compile_combinatorial_spec_to_proposal(undoc_item["spec"], control_sharing_scope="org_shared")
    assert prop.proposed_verdict == "insufficient_evidence"

    # 우회 시도: schema_era='legacy_compat' + generation_provenance=None + structured_policy_rules=None
    tampered = prop.model_copy(
        deep=True,
        update={
            "schema_era": "legacy_compat",
            "generation_provenance": None,
            "blueprint": prop.blueprint.model_copy(deep=True, update={"structured_policy_rules": None}),
        },
    )
    validator = IndependentProblemValidator()
    aud, bnd = validator.validate_and_seal(
        tampered,
        opaque_case_token=mint_opaque_case_token("v41-insuff-bypass", "case-1"),
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
    )
    assert aud.status == "NEEDS_REVISION"
    assert bnd is None
    assert len(aud.rejection_reasons) >= 1


def test_v41_fix_single_factor_cf_rejects_base_only_and_spec_or_exterior_drift() -> None:
    """기준 사례만 있는 빈 비교군과, factors는 유지하고 실제 spec·주체·자원·표현 조건을 변조한 반례를 모두 거부해야 한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=574, world_index=0)

    # 1) 기준 사례만 존재(빈 비교군) -> 거부
    v_empty = verify_single_factor_counterfactual_family([fam[0]])
    assert v_empty["passed"] is False
    assert v_empty["reason"] == "empty_or_base_only_comparison_group"

    # 2) 실제 spec 주체(owner_role_id) 비밀 변조 -> 거부
    fam_subj = [dict(x) for x in fam]
    fam_subj[1] = dict(fam_subj[1], spec=fam_subj[1]["spec"].model_copy(update={"owner_role_id": "user_x"}))
    v_subj = verify_single_factor_counterfactual_family(fam_subj)
    assert v_subj["passed"] is False

    # 3) 표현 조건(nl_style_id) 드리프트 -> 거부
    fam_style = [dict(x) for x in fam]
    fam_style[1] = dict(fam_style[1], nl_style_id=(fam[0]["nl_style_id"] + 1) % 4)
    v_style = verify_single_factor_counterfactual_family(fam_style)
    assert v_style["passed"] is False

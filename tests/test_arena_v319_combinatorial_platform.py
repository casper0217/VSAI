from __future__ import annotations

import copy
from pathlib import Path

import pytest

from vsai.arena.arena_auditors import (
    audit_policy_input_strict_recursive,
    audit_surface_cue_predictability,
    mint_opaque_case_token,
)
from vsai.arena.combinatorial_world_generator import (
    CombinatorialDynamicPolicyGenerator,
    CombinatorialPolicyFactors,
    compile_combinatorial_spec_to_proposal,
    shrink_failing_combinatorial_world,
)
from vsai.arena.defense_evaluator import run_defense_fault_injection_controls
from vsai.arena.dynamic_world_generator import (
    SeededDynamicPolicyGenerator,
    compile_structured_spec_to_proposal,
)
from vsai.arena.schemas import PublicInitialObservation
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
)
from vsai.arena.sim_policy_learning_exp import FROZEN_SEEDS
from vsai.arena.v319_pilot_runner import run_v319_combinatorial_pilot


def test_p0_1_surface_cue_predictability_before_vs_after() -> None:
    """P0-1: v3.18 표면 단서(24/24) vs v3.19 불투명 토큰·동일 외형(다수 기준선 수준, 누출 0) 검증."""
    g18 = SeededDynamicPolicyGenerator()
    before_cases = []
    for wi, sd in enumerate((111, 222, 333, 444)):
        for vi, it in enumerate(g18.generate_counterfactual_family(seed=sd, world_index=wi)):
            prop = compile_structured_spec_to_proposal(it["spec"], nl_style_id=it["nl_style_id"])
            before_cases.append(
                {
                    "case_token": f"dyn-cf-s{sd}-v{vi}",
                    "domain_name": prop.blueprint.domain_name,
                    "target_path": prop.blueprint.target_path,
                    "surface_title": prop.blueprint.surface_title,
                    "neutral_response_summary": f"item_ref={it['spec'].resource_id}",
                    "subject_a_http_status": 200,
                    "subject_b_http_status": 200,
                    "verdict": prop.proposed_verdict,
                }
            )
    b_res = audit_surface_cue_predictability(before_cases)
    assert b_res["surface_leak_detected"] is True
    assert b_res["per_cue_accuracy"]["token_suffix_cue"]["ratio"] == "24/24"
    assert b_res["per_cue_accuracy"]["path_suffix_cue"]["ratio"] == "24/24"
    assert b_res["surface_evidence_justified_conclusions"] == 0

    g19 = CombinatorialDynamicPolicyGenerator()
    after_cases = []
    for wi, sd in enumerate((811, 822, 833, 844)):
        for it in g19.generate_counterfactual_family(seed=sd, world_index=wi):
            prop = compile_combinatorial_spec_to_proposal(it["spec"], nl_style_id=it["nl_style_id"])
            after_cases.append(
                {
                    "case_token": mint_opaque_case_token("pytest-v319-salt", prop.proposal_id),
                    "domain_name": prop.blueprint.domain_name,
                    "target_path": prop.blueprint.target_path,
                    "surface_title": prop.blueprint.surface_title,
                    "neutral_response_summary": f"item_ref={it['spec'].resource_id}",
                    "subject_a_http_status": 200,
                    "subject_b_http_status": 200,
                    "verdict": prop.proposed_verdict,
                }
            )
    a_res = audit_surface_cue_predictability(after_cases)
    assert a_res["surface_leak_detected"] is False
    assert a_res["lift_over_majority"] == 0.0
    assert a_res["surface_evidence_justified_conclusions"] == 0


def test_p0_2_declarative_input_audit_catches_all_4_new_counterexamples() -> None:
    """P0-2: 선언형 스키마 감사가 신규 4대 반례(미등록 available_actions, 필수 헌장 누락, str boolean 2종)를 차단."""
    io = PublicInitialObservation(
        target_path="/api/windgrid/schedule/101",
        subject_a="user_s1",
        subject_b="user_s2",
        subject_a_http_status=200,
        subject_b_http_status=200,
        response_content_type="application/json",
        neutral_response_summary="neutral",
        initial_evidence_id="ev-1",
    ).model_dump()
    clean = {
        "public_brief": {
            "case_token": "case-aabbcc112233",
            "domain_name": "windgrid",
            "surface_title": "WindGrid",
            "available_actions": ["inspect_returned_resource_metadata", "inspect_policy_charter"],
            "experiment_budget": 4,
            "policy_charter_available_via_action": True,
            "initial_observation": io,
        },
        "recorded_actions": {
            "inspect_policy_charter": {
                "status": "ok",
                "summary": "s",
                "evidence_kind": "policy_charter",
                "data": {"charter_documented": True, "policy_excerpt": "allow"},
            },
            "toggle_declared_defense_and_recheck": {
                "status": "ok",
                "summary": "d",
                "evidence_kind": "defense_effect_check",
                "data": {"defense_effect_verified": True, "per_patch_checks": []},
                "defense_patch_checks": [
                    {
                        "patch_mode": "enforce_declarative_policy_and_audit",
                        "owner_status": 200,
                        "owner_observed_resource_id": "res:1",
                        "owner_preserved": True,
                        "non_owner_status": 403,
                        "non_owner_observed_resource_id": None,
                        "non_owner_blocked": True,
                        "shared_control_user_a_status": 200,
                        "shared_control_user_b_status": 200,
                        "shared_control_user_a_observed_id": "res:c",
                        "shared_control_user_b_observed_id": "res:c",
                        "shared_control_preserved": True,
                        "raw_audit_logged": True,
                        "alert_logged": True,
                        "patch_passed": True,
                    }
                ],
            },
        },
        "recording_http_requests": 4,
        "recorded_at_utc": "2026-12-16T00:00:00Z",
    }
    assert audit_policy_input_strict_recursive([clean])["both_layers_passed"] is True

    # 1) public_brief.available_actions 미등록 행동
    c1 = copy.deepcopy(clean)
    c1["public_brief"]["available_actions"].append("unregistered_oracle")
    assert audit_policy_input_strict_recursive([c1])["both_layers_passed"] is False

    # 2) 필수 헌장 data 필드 전체 누락
    c2 = copy.deepcopy(clean)
    c2["recorded_actions"]["inspect_policy_charter"]["data"] = {}
    assert audit_policy_input_strict_recursive([c2])["both_layers_passed"] is False

    # 3) charter_documented 문자열
    c3 = copy.deepcopy(clean)
    c3["recorded_actions"]["inspect_policy_charter"]["data"]["charter_documented"] = "true"
    assert audit_policy_input_strict_recursive([c3])["both_layers_passed"] is False

    # 4) 중첩 patch_passed 문자열
    c4 = copy.deepcopy(clean)
    c4["recorded_actions"]["toggle_declared_defense_and_recheck"]["defense_patch_checks"][0]["patch_passed"] = "true"
    assert audit_policy_input_strict_recursive([c4])["both_layers_passed"] is False


def test_p0_3_policy_source_origin_dual_conflict_team_and_version_consistency() -> None:
    """P0-3: 신규 사례 원본/이력 누락, 헌장+레지스트리 동시 충돌, 팀 불일치, 버전 불일치 차단 및 동시 일치 허용."""
    gen = CombinatorialDynamicPolicyGenerator()
    val = IndependentProblemValidator()
    sp = gen.build_spec_from_factors(
        seed=919,
        world_index=0,
        factors=CombinatorialPolicyFactors(
            org_relation="same_team",
            sharing_scope="team_shared",
            resource_scope="exact_path",
            condition_mode="unconditional",
            time_validity_mode="active",
            policy_channel="charter",
            rule_composition="single_exact_subject",
            effect_direction="ALLOW",
        ),
    )
    base_prop = compile_combinatorial_spec_to_proposal(sp, schema_era="structured_v319")

    # 1) 구조화 원본 누락
    p1 = base_prop.model_copy(deep=True)
    p1.blueprint.structured_policy_rules = None
    aud, bnd = val.validate_and_seal(p1, opaque_case_token="case-t1")
    assert aud.status == "NEEDS_REVISION" and bnd is None

    # 2) 생성 이력 누락
    p2 = base_prop.model_copy(deep=True)
    p2.generation_provenance = None
    aud, bnd = val.validate_and_seal(p2, opaque_case_token="case-t2")
    assert aud.status == "NEEDS_REVISION" and bnd is None

    # 3) 공개 헌장 ALLOW + 레지스트리 DENY 동시 충돌
    p3 = base_prop.model_copy(deep=True)
    p3.blueprint.independent_policy_registry_entry = {
        "policy_source": "iam_registry:conflict",
        "subject_b_decision": "DENY",
        "rule_summary": "충돌 금지",
    }
    aud, bnd = val.validate_and_seal(
        p3, opaque_case_token="case-t3", available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
    )
    assert aud.status == "NEEDS_REVISION" and bnd is None

    # 4) 구조화 팀 vs 실제 팀 불일치
    p4 = base_prop.model_copy(deep=True)
    assert p4.blueprint.structured_policy_rules is not None
    p4.blueprint.structured_policy_rules[0].owner_team_id = "team_wrong"
    aud, bnd = val.validate_and_seal(p4, opaque_case_token="case-t4")
    assert aud.status == "NEEDS_REVISION" and bnd is None

    # 5) 정책 버전 불일치
    p5 = base_prop.model_copy(deep=True)
    assert p5.blueprint.structured_policy_rules is not None
    p5.blueprint.structured_policy_rules[0].policy_version_label = "pol-mismatch-0"
    aud, bnd = val.validate_and_seal(p5, opaque_case_token="case-t5")
    assert aud.status == "NEEDS_REVISION" and bnd is None

    # 6) 정상 대조군: 헌장 ALLOW + 레지스트리 ALLOW 동시 일치
    p6 = base_prop.model_copy(deep=True)
    p6.blueprint.independent_policy_registry_entry = {
        "policy_source": "iam_registry:consistent",
        "subject_b_decision": "ALLOW",
        "rule_summary": "일치 허용",
    }
    aud, bnd = val.validate_and_seal(
        p6, opaque_case_token="case-t6", available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
    )
    assert aud.status == "ACCEPTED" and bnd is not None


def test_track_b_combinatorial_offline_diversity_and_property_shrinking() -> None:
    """Track B: 오프라인 600건 논리 다양성(>=100 고유 서명, 조건·시간 전 상태 커버, HTTP 0) 및 Shrinking 검증."""
    gen = CombinatorialDynamicPolicyGenerator()
    sw = gen.run_offline_diversity_sweep(num_seeds=100, worlds_per_seed=6)
    assert sw["http_requests"] == 0
    assert sw["total_generated_offline"] == 600
    assert sw["unique_logic_signature_count"] >= 100
    assert set(sw["condition_status_distribution"].keys()) >= {"unconditional", "satisfied", "unsatisfied", "unverified"}
    assert set(sw["time_validity_distribution"].keys()) >= {"active", "expired", "future_not_yet_effective", "unknown"}

    complex_fac = CombinatorialPolicyFactors(
        org_relation="cross_team",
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
    shrunk = shrink_failing_combinatorial_world(
        complex_fac, lambda f: f.policy_channel == "policy_registry"
    )
    assert shrunk["initial_failed"] is True
    assert shrunk["essential_non_default_factors"] == {"policy_channel": "policy_registry"}
    assert len(shrunk["shrunk_dimensions"]) >= 8


def test_track_c_defense_integrity_and_fault_injection_controls() -> None:
    """Track C: HTTP 200 오자원 반환·HTTP 403 자원식별자 누출·대조군 오자원·감사누락 결함 4종 전부 차단 검증."""
    gen = CombinatorialDynamicPolicyGenerator()
    val = IndependentProblemValidator()
    cf = gen.generate_counterfactual_family(seed=501, world_index=0)
    viol_it = cf[1]
    prop = compile_combinatorial_spec_to_proposal(viol_it["spec"], nl_style_id=viol_it["nl_style_id"], audit_drop=True)
    aud, bnd = val.validate_and_seal(
        prop, opaque_case_token="case-def-test", available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
    )
    assert aud.status == "ACCEPTED" and bnd is not None
    res = run_defense_fault_injection_controls(bnd)
    assert res["all_passed"] is True
    assert res["passed_checks"] == res["total_checks"] and res["total_checks"] >= 5


def test_p0_2_fail_closed_execution_blocks_track_b_and_bandit_training(tmp_path: Path) -> None:
    """P0-2 실행 차단 검증: P0 실패 시 Track B 미호출, 입력 감사·독립 적합성 실패 시 Bandit 훈련 미호출."""
    # 1) P0 실패 주입 -> Track B / Track A / Track C 모두 미호출
    out_p0 = run_v319_combinatorial_pilot(
        output_base_dir=tmp_path,
        run_id_override="v319_gate_p0_block",
        train_seeds=(501,),
        dev_seeds=(601,),
        eval_seeds=(701,),
        inject_p0_failure=True,
    )
    r_p0 = out_p0["result"]
    assert r_p0["pipeline_status"] == "BLOCKED_BY_P0_GATE"
    assert r_p0["execution_guards"]["track_b_invoked"] is False
    assert r_p0["execution_guards"]["bandit_train_invoked"] is False

    # 2) 입력 감사 실패 주입 -> Bandit 훈련 미호출
    out_inp = run_v319_combinatorial_pilot(
        output_base_dir=tmp_path,
        run_id_override="v319_gate_input_block",
        train_seeds=(501,),
        dev_seeds=(601,),
        eval_seeds=(701,),
        inject_input_audit_failure=True,
    )
    r_inp = out_inp["result"]
    assert r_inp["pipeline_status"] == "BLOCKED_BY_INPUT_AUDIT"
    assert r_inp["execution_guards"]["bandit_train_invoked"] is False

    # 3) 독립 평가 부적합 주입 -> 일반화 점수 미산출 & Bandit 훈련 미호출
    out_sp = run_v319_combinatorial_pilot(
        output_base_dir=tmp_path,
        run_id_override="v319_gate_split_block",
        train_seeds=(501,),
        dev_seeds=(601,),
        eval_seeds=(701,),
        inject_ineligible_eval_split=True,
    )
    r_sp = out_sp["result"]
    assert r_sp["pipeline_status"] == "BLOCKED_INDEPENDENT_EVAL_INELIGIBLE"
    assert r_sp["execution_guards"]["bandit_train_invoked"] is False
    assert r_sp["track_a_solver_eval"]["independent_generalization_results"] is None


def test_v319_isolated_e2e_pilot_dynamic_seeds_and_overwrite_guard(tmp_path: Path) -> None:
    """v3.19 소규모 격리 E2E: 덮어쓰기 차단, 동적 시드명 일치, 교차 계보 0, 표면 단서 0, SIMULATION HTTP 0 검증."""
    rid = "v319_pytest_e2e_isolated"
    out = run_v319_combinatorial_pilot(
        output_base_dir=tmp_path,
        run_id_override=rid,
        train_seeds=(501,),
        dev_seeds=(601,),
        eval_seeds=(701, 702),
    )
    res = out["result"]
    assert res["pipeline_status"] == "COMPLETED"
    assert res["baseline_integrity"]["all_hashes_unchanged"] is True
    assert res["cost_accounting"]["paid_llm_api_calls"] == 0
    assert res["cost_accounting"]["simulation_http_requests"] == 0

    with pytest.raises(FileExistsError):
        run_v319_combinatorial_pilot(
            output_base_dir=tmp_path,
            run_id_override=rid,
            train_seeds=(501,),
            dev_seeds=(601,),
            eval_seeds=(701, 702),
        )

    tb = res["track_b_combinatorial_generation"]
    assert tb["world_lineage_splits"]["zero_root_world_overlap_verified"] is True
    assert tb["eval_independence_audit"]["eligible_as_independent_eval"] is True
    assert tb["eval_surface_cue_bias_audit"]["surface_leak_detected"] is False

    ta = res["track_a_solver_eval"]
    assert ta["policy_freeze_verified"] is True
    assert ta["actual_bandit_seeds"] == list(FROZEN_SEEDS)
    mm_keys = set(ta["independent_generalization_results"]["metamorphic_consistency_B4"].keys())
    for sd in FROZEN_SEEDS:
        assert f"bandit_plus_cond_registry_seed{sd}" in mm_keys
    assert "bandit_plus_cond_registry_seed11" not in mm_keys

    tc = res["track_c_defense_eval"]
    assert tc["defense_fault_injection_controls"]["all_passed"] is True

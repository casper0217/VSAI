from __future__ import annotations

import copy
from pathlib import Path

import pytest

from vsai.arena.arena_auditors import (
    audit_policy_input_strict_recursive,
    audit_split_independence_v2,
)
from vsai.arena.dynamic_world_generator import (
    SeededDynamicPolicyGenerator,
    compile_structured_spec_to_proposal,
)
from vsai.arena.schemas import PublicInitialObservation
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
)
from vsai.arena.v318_pilot_runner import run_v318_dynamic_pilot


def test_p0_validator_exact_path_registry_consistency_and_same_team() -> None:
    """P0-2: 5개 검수 결함(exact_path 상위경로/누락, 레지스트리-구조화 충돌/미검증, same_team 팀누락) 및 path_prefix 정상 대조군 검증."""
    gen = SeededDynamicPolicyGenerator()
    val = IndependentProblemValidator()

    neg = gen.generate_negative_stress_proposals(seed=777)
    # S2~S6: exact_path parent, exact_path missing, registry vs struct ALLOW, registry vs struct unverified, same_team missing
    for idx, nc in enumerate(neg):
        aud, bnd = val.validate_and_seal(
            nc["proposal"],
            opaque_case_token=f"t-p0-neg-{idx}",
            experiment_budget=4,
            available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        )
        assert aud.status == "NEEDS_REVISION", (nc["stress_kind"], aud.status, aud.rejection_reasons)
        assert bnd is None, nc["stress_kind"]

    # 정상 대조군: path_prefix로 상위 경로 지정 시에는 정상 봉인되어야 함
    prefix_spec = gen.generate_base_spec(seed=777, world_index=4)
    prefix_spec.rules[0].resource_scope = "path_prefix"
    prefix_spec.rules[0].resource_path = f"/api/{prefix_spec.domain_name}/"
    prop_ok = compile_structured_spec_to_proposal(prefix_spec)
    aud_ok, bnd_ok = val.validate_and_seal(
        prop_ok,
        opaque_case_token="t-p0-prefix-ok",
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
    )
    assert aud_ok.status == "ACCEPTED", aud_ok.rejection_reasons
    assert bnd_ok is not None


def test_p0_strict_recursive_policy_input_audit_catches_three_new_counterexamples() -> None:
    """P0-3: 미등록 행동, 중첩 defense_patch_checks 비공개 필드, 비정상 data 타입(list) 반례 3종 탐지 검증."""
    io = PublicInitialObservation(
        target_path="/api/foundry/blueprint/101",
        anon_status=401,
        subject_a="user_p1",
        subject_b="user_p2",
        subject_a_http_status=200,
        subject_b_http_status=200,
        subject_a_body_length=150,
        subject_b_body_length=150,
        subject_a_returned_synthetic_id="res:foundry:blueprint-101",
        subject_b_returned_synthetic_id="res:foundry:blueprint-101",
        response_content_type="application/json",
        neutral_response_summary="neutral",
        policy_version="pol-2026.01",
        initial_evidence_id="ev-1",
    ).model_dump()
    clean = {
        "public_brief": {
            "case_token": "case-clean",
            "domain_name": "foundry",
            "surface_title": "Foundry",
            "available_actions": ["inspect_returned_resource_metadata"],
            "experiment_budget": 4,
            "policy_charter_available_via_action": True,
            "initial_observation": io,
        },
        "recorded_actions": {
            "inspect_returned_resource_metadata": {
                "status": "ok",
                "summary": "meta",
                "evidence_kind": "resource_metadata",
                "data": {
                    "subject_a_meta": {"resource_id": "blueprint-101"},
                    "subject_b_meta": {"resource_id": "blueprint-101"},
                    "subject_b_is_revoked": False,
                },
            }
        },
        "recording_http_requests": 4,
        "recorded_at_utc": "2026-12-15T00:00:00Z",
    }
    assert audit_policy_input_strict_recursive([clean])["both_layers_passed"] is True

    # 1) 미등록 행동 내부 비공개 데이터
    c1 = copy.deepcopy(clean)
    c1["recorded_actions"]["oracle_shortcut"] = {
        "status": "ok",
        "summary": "x",
        "evidence_kind": "k",
        "data": {"secret_label": "ALLOW"},
    }
    r1 = audit_policy_input_strict_recursive([c1])
    assert r1["both_layers_passed"] is False
    assert any("unregistered action" in v for v in r1["layer_b_schema_allowlist_audit"]["violations"])

    # 2) 중첩 defense_patch_checks 리스트 비공개 필드
    c2 = copy.deepcopy(clean)
    c2["recorded_actions"]["toggle_declared_defense_and_recheck"] = {
        "status": "ok",
        "summary": "x",
        "evidence_kind": "defense_effect_check",
        "data": {"defense_effect_verified": True, "per_patch_checks": []},
        "defense_patch_checks": [{"patch_mode": "enforce_owner_check", "hidden_answer": "DENY"}],
    }
    r2 = audit_policy_input_strict_recursive([c2])
    assert r2["both_layers_passed"] is False
    assert any("defense_patch_checks[0]" in v for v in r2["layer_b_schema_allowlist_audit"]["violations"])

    # 3) 허용 데이터 타입과 다른 구조(list) 내부의 비공개 필드
    c3 = copy.deepcopy(clean)
    c3["recorded_actions"]["inspect_returned_resource_metadata"]["data"] = ["ALLOW", "hidden"]
    r3 = audit_policy_input_strict_recursive([c3])
    assert r3["both_layers_passed"] is False
    assert any("must be dict, got list" in v for v in r3["layer_b_schema_allowlist_audit"]["violations"])


def test_p0_intra_set_duplicate_and_provenance_flag_detection() -> None:
    """P0-3: 후보 집합 내부 중복(경로·헌장·의미 서명) 및 회귀/사후수정/계보 플래그 감지 검증."""
    gen = SeededDynamicPolicyGenerator()
    p1 = compile_structured_spec_to_proposal(gen.generate_base_spec(seed=501, world_index=0))
    p2 = compile_structured_spec_to_proposal(gen.generate_base_spec(seed=502, world_index=1))

    # 내부 중복 감지
    dup = audit_split_independence_v2(
        [p1, p1],
        prior_charter_excerpts={},
        prior_domains=set(),
        prior_template_families=set(),
        prior_policy_families=set(),
        prior_paths=set(),
    )
    assert dup["eligible_as_independent_eval"] is False
    assert len(dup["intra_set"]["duplicate_paths"]) == 1
    assert len(dup["intra_set"]["duplicate_nl_charters"]) == 1
    assert len(dup["intra_set"]["duplicate_semantic_cases"]) == 1

    # 회귀 사용 / 사후 수정 / 계보 중복 감지
    p2_reg = p2.model_copy(deep=True)
    assert p2_reg.generation_provenance is not None
    p2_reg.generation_provenance.used_in_regression_tests = True
    p2_reg.generation_provenance.modified_after_eval_inspection = True

    prov_res = audit_split_independence_v2(
        [p2_reg],
        prior_charter_excerpts={},
        prior_domains=set(),
        prior_template_families=set(),
        prior_policy_families=set(),
        prior_paths=set(),
        prior_world_ids={p2_reg.generation_provenance.world_id},
    )
    assert prov_res["eligible_as_independent_eval"] is False
    assert len(prov_res["provenance_flags"]["used_in_regression_tests_ids"]) == 1
    assert len(prov_res["provenance_flags"]["modified_after_eval_inspection_ids"]) == 1
    assert len(prov_res["inter_set"]["lineage_overlaps"]) == 1


def test_dynamic_generator_determinism_counterfactual_and_metamorphic() -> None:
    """Track B: 시드 결정론·다양성, 구조화 원본 100%, 반사실 6변형 및 메타모픽 보존/변경 분리 검증."""
    gen = SeededDynamicPolicyGenerator()
    val = IndependentProblemValidator()

    # 결정론 & 교차 시드 다양성
    a1 = gen.generate_base_spec(seed=101, world_index=0).model_dump()
    a2 = gen.generate_base_spec(seed=101, world_index=0).model_dump()
    b1 = gen.generate_base_spec(seed=202, world_index=1).model_dump()
    a1["provenance"]["created_at_utc"] = ""
    a2["provenance"]["created_at_utc"] = ""
    assert a1 == a2
    assert a1["domain_name"] != b1["domain_name"]
    assert a1["target_path"] != b1["target_path"]

    # 반사실 6변형 모두 구조화 원본 보유 + 독립 검수 통과 + 3분류 판정 커버
    cf_items = gen.generate_counterfactual_family(seed=101, world_index=0)
    verdicts: set[str] = set()
    for idx, it in enumerate(cf_items):
        prop = compile_structured_spec_to_proposal(
            it["spec"], nl_style_id=it["nl_style_id"], clause_order=it["clause_order"]
        )
        assert prop.blueprint.structured_policy_rules is not None
        assert prop.generation_provenance is not None and prop.generation_provenance.has_structured_policy_source
        aud, bnd = val.validate_and_seal(
            prop,
            opaque_case_token=f"t-cf-{idx}",
            experiment_budget=4,
            available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        )
        assert aud.status == "ACCEPTED" and bnd is not None
        verdicts.add(bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion)
    assert verdicts == {"normal_shared", "policy_violation", "insufficient_evidence"}

    # 메타모픽: 의미 보존 3종은 동일 판정 유지, 의미 변경 3종은 반전 또는 거부
    base_it = cf_items[0]
    base_sp = base_it["spec"]
    suite = gen.generate_metamorphic_suite(base_sp, base_nl_style_id=base_it["nl_style_id"])
    for idx, mp in enumerate(suite["meaning_preserving"]):
        prop = compile_structured_spec_to_proposal(
            mp["spec"], nl_style_id=mp["nl_style_id"], clause_order=mp["clause_order"]
        )
        aud, bnd = val.validate_and_seal(prop, opaque_case_token=f"t-mp-{idx}", experiment_budget=4)
        assert aud.status == "ACCEPTED" and bnd is not None
        assert bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion == "normal_shared"

    for idx, mc in enumerate(suite["meaning_changing"]):
        if mc["expected_change"] == "verdict_flipped":
            prop = compile_structured_spec_to_proposal(
                mc["spec"], nl_style_id=mc["nl_style_id"], clause_order=mc["clause_order"]
            )
            aud, bnd = val.validate_and_seal(prop, opaque_case_token=f"t-mc-{idx}", experiment_budget=4)
            assert aud.status == "ACCEPTED" and bnd is not None
            assert bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion == "policy_violation"
        else:
            prop = compile_structured_spec_to_proposal(
                mc["spec"],
                nl_style_id=mc["nl_style_id"],
                clause_order=mc["clause_order"],
                override_authoritative_rule="ALLOW",
                override_verdict="normal_shared",
                override_case_kind="normal_shared",
            )
            aud, bnd = val.validate_and_seal(prop, opaque_case_token=f"t-mc-rej-{idx}", experiment_budget=4)
            assert aud.status == "NEEDS_REVISION" and bnd is None


def test_v318_end_to_end_pilot_isolated_and_track_c_defense_separation(tmp_path: Path) -> None:
    """v3.18 파일럿 E2E(Track A/B/C), 덮어쓰기 방지, SIMULATION HTTP=0, Track C 방어 7개 지표 분리 검증."""
    fixed_run_id = "arena_v318_pytest_isolated"
    out = run_v318_dynamic_pilot(
        output_base_dir=tmp_path,
        seeds=(101, 202),
        run_id_override=fixed_run_id,
    )
    res = out["result"]

    # 덮어쓰기 방지 검증
    with pytest.raises(FileExistsError):
        run_v318_dynamic_pilot(
            output_base_dir=tmp_path,
            seeds=(101, 202),
            run_id_override=fixed_run_id,
        )

    # P0 게이트 100% 통과
    assert res["p0_defect_gate"]["all_p0_gates_passed"] is True
    assert res["p0_defect_gate"]["overlap_and_provenance_p0_gate"]["legacy_structured_policy_usage_rate"] == 0.0

    # Track B 동적 생성 품질
    tb = res["track_b_dynamic_generation"]
    assert tb["structured_policy_usage_rate_v318"] == 1.0
    assert tb["determinism_same_seed_exact_match"] is True
    assert tb["cross_seed_diversity_ok"] is True
    qm = tb["generation_quality_metrics"]
    assert qm["duplication_count_eval_pool"] == 0
    assert qm["rejected_candidates_excluded_from_eval"] is True
    assert qm["paid_llm_api_calls"] == 0

    # Track A SIMULATION HTTP=0, Q/n 동결, 재귀 입력 감사 통과, 공정 고정 기준선 parity, 메타모픽 일관성 6/6
    ta = res["track_a_solver_eval"]
    assert ta["simulation_http_requests"] == 0
    assert ta["policy_freeze_verified"] is True
    assert ta["policy_input_recursive_audit"]["both_layers_passed"] is True
    assert ta["results_by_budget"]["B=3"]["fixed_meta_charter_cond_registry"]["justified_ratio"] == "12/12"
    assert ta["results_by_budget"]["B=4"]["fixed_meta_charter_cond_registry"]["justified_ratio"] == "12/12"
    assert ta["metamorphic_solver_consistency_B4"]["fixed_meta_charter_cond_registry"]["consistency_ratio"] == "6/6"
    assert ta["metamorphic_solver_consistency_B4"]["bandit_plus_cond_registry_seed11"]["consistency_ratio"] == "6/6"

    # Track C 방어 7개 지표 분리:
    # legacy eval_v2 위반 4건: enforce_owner_and_audit_log = 2/4(미해결 2건) vs enforce_declarative_policy_and_audit = 4/4(미해결 0건)
    tc = res["track_c_defense_eval"]
    v2_pm = tc["legacy_eval_v2_violations"]["per_patch_metrics"]
    assert v2_pm["enforce_owner_and_audit_log"]["actual_defense_success_rate"].startswith("2/4")
    assert v2_pm["enforce_owner_and_audit_log"]["unresolved_count"] == 2
    assert v2_pm["enforce_declarative_policy_and_audit"]["actual_defense_success_rate"].startswith("4/4")
    assert v2_pm["enforce_declarative_policy_and_audit"]["overblock_rate"].startswith("0/4")
    assert v2_pm["overblock_all"]["overblock_rate"].startswith("4/4")

    # 동적 생성 위반 6건(2 seeds × 3 violations): declarative 6/6, 정상 공유 4건 overblock 0/4
    dyn_viol_pm = tc["dynamic_v318_violations"]["per_patch_metrics"]
    assert dyn_viol_pm["enforce_declarative_policy_and_audit"]["actual_defense_success_rate"].startswith("6/6")
    assert dyn_viol_pm["enforce_owner_and_audit_log"]["unresolved_count"] == 2  # 2 freeze_override 미해결
    dyn_norm_pm = tc["dynamic_v318_normal_shared_controls"]["per_patch_metrics"]
    assert dyn_norm_pm["enforce_declarative_policy_and_audit"]["overblock_rate"].startswith("0/4")
    assert dyn_norm_pm["overblock_all"]["overblock_rate"].startswith("4/4")

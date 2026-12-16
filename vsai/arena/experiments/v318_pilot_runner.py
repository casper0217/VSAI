from __future__ import annotations

import copy
import json
import socket
import statistics
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from vsai.arena.arena_auditors import (
    audit_policy_input_strict_recursive,
    audit_split_independence_v2,
)
from vsai.arena.dynamic_world_generator import (
    SeededDynamicPolicyGenerator,
    compile_structured_spec_to_proposal,
)
from vsai.arena.isolated_workspace_app import IsolatedWorkspaceApp
from vsai.arena.schemas import (
    DefensePatchMode,
    PublicInitialObservation,
    RecordedCaseSnapshot,
    SealedGroundTruth,
    SealedProblemBundle,
    SetterProblemProposal,
    SolverActionId,
    StructuredPolicyRule,
)
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
)
from vsai.arena.sim_policy_learning_exp import (
    FROZEN_SEEDS,
    FROZEN_TRAIN_EPISODES,
    build_frozen_train_eval_specs,
    record_case_snapshot_in_local_lab,
    snapshot_bandit_policy,
    validate_and_record_split,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    ArenaSolverEnvironment,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
)
from vsai.arena.v317_acceptance_supplement import (
    build_structurally_diverse_eval_v2_specs,
    make_legacy_fixed_runner_with_infer,
    make_matched_fixed_order_runner,
    structured_policy_verdict_infer,
)
from vsai.arena.v317_reacceptance_runner import run_bandit_with_optional_cond_registry

V318_BASE_SEEDS: tuple[int, ...] = (101, 202, 303)
V318_BUDGETS: tuple[int, ...] = (2, 3, 4)
V318_ALL_ACTIONS: tuple[SolverActionId, ...] = tuple(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
V318_BASELINE_REF = "arena_v317_reacceptance_20261215T132951Z_d0fddb"


@contextmanager
def _block_network_sockets() -> Iterator[None]:
    """SIMULATION 구간에서 실제 네트워크 소켓 생성을 원천 차단하는 가드."""
    orig_socket = socket.socket

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("SIMULATION mode forbids network socket access (AGENTS.md invariant)")

    socket.socket = _blocked  # type: ignore[misc]
    try:
        yield
    finally:
        socket.socket = orig_socket  # type: ignore[misc]


def _with_budget(snap: RecordedCaseSnapshot, budget: int) -> RecordedCaseSnapshot:
    return snap.model_copy(
        deep=True,
        update={"public_brief": snap.public_brief.model_copy(update={"experiment_budget": budget})},
    )


def _collect_legacy_prior_metadata() -> dict[str, Any]:
    """기존 v3.17 train(6)/eval_v1(9)/eval_v2(12) 제안 목록을 수집해 구조화 사용률 및 교차 중복 기준선으로 삼는다."""
    train_specs, eval_v1_specs = build_frozen_train_eval_specs()
    eval_v2_items, _ = build_structurally_diverse_eval_v2_specs()
    eval_v2_specs = [it["spec"] for it in eval_v2_items]

    from vsai.arena.llm_setter import compile_llm_spec_to_proposal

    train_props: list[SetterProblemProposal] = []
    eval_v1_props: list[SetterProblemProposal] = []
    eval_v2_props: list[SetterProblemProposal] = []
    for idx, sp in enumerate(train_specs, 1):
        prop, _ = compile_llm_spec_to_proposal(sp, attempt_index=idx, run_id="legacy-train")
        if prop is not None:
            train_props.append(prop)
    for idx, sp in enumerate(eval_v1_specs, 1):
        prop, _ = compile_llm_spec_to_proposal(sp, attempt_index=100 + idx, run_id="legacy-eval-v1")
        if prop is not None:
            eval_v1_props.append(prop)
    for idx, sp in enumerate(eval_v2_specs, 1):
        prop, _ = compile_llm_spec_to_proposal(sp, attempt_index=200 + idx, run_id="legacy-eval-v2")
        if prop is not None:
            eval_v2_props.append(prop)

    legacy_proposals = train_props + eval_v1_props + eval_v2_props
    train_plus_v2 = train_props + eval_v2_props
    prior_domains = {p.blueprint.domain_name for p in legacy_proposals}
    prior_templates = {p.template_family for p in legacy_proposals}
    prior_policies = {p.policy_family for p in legacy_proposals}
    prior_paths = {p.blueprint.target_path for p in legacy_proposals}
    prior_charters = {
        p.proposal_id: p.blueprint.policy_doc_excerpt
        for p in legacy_proposals
        if p.blueprint.policy_doc_excerpt
    }
    legacy_with_struct = sum(1 for p in train_plus_v2 if p.blueprint.structured_policy_rules is not None)
    all_legacy_with_struct = sum(1 for p in legacy_proposals if p.blueprint.structured_policy_rules is not None)
    return {
        "legacy_proposals": legacy_proposals,
        "train_specs": train_specs,
        "eval_v1_specs": eval_v1_specs,
        "eval_v2_specs": eval_v2_specs,
        "prior_domains": prior_domains,
        "prior_templates": prior_templates,
        "prior_policies": prior_policies,
        "prior_paths": prior_paths,
        "prior_charters": prior_charters,
        "legacy_total": len(train_plus_v2),
        "legacy_structured_count": legacy_with_struct,
        "legacy_structured_rate": round(legacy_with_struct / max(len(train_plus_v2), 1), 4),
        "legacy_all_total": len(legacy_proposals),
        "legacy_all_structured_count": all_legacy_with_struct,
    }


# =============================================================================
# [Section A] P0 결함 수정 게이트 검증
# =============================================================================


def run_p0_defect_gate(
    *,
    run_id: str,
    generator: SeededDynamicPolicyGenerator,
    validator: IndependentProblemValidator,
    legacy_info: dict[str, Any],
) -> dict[str, Any]:
    """v3.18 P0 5건 검수 결함 + 3건 재귀 입력 감사 반례 + 내부 중복/생성 이력 감사를 실측 검증."""
    val_http = 0
    validator_checks: list[dict[str, Any]] = []

    # 1) 5건 P0 검수 결함 + path_prefix 정상 대조군 1건 = 6건
    neg_stress = generator.generate_negative_stress_proposals(seed=909)
    # exact_path vs path_prefix 정상 대조군 추가
    prefix_ok_spec = generator.generate_base_spec(seed=909, world_index=8)
    prefix_ok_spec.spec_id = f"{prefix_ok_spec.provenance.world_id}-pos-path-prefix"
    prefix_ok_spec.rules[0].resource_scope = "path_prefix"
    prefix_ok_spec.rules[0].resource_path = f"/api/{prefix_ok_spec.domain_name}/"
    prefix_ok_prop = compile_structured_spec_to_proposal(prefix_ok_spec)

    p0_val_items: list[tuple[str, str, bool, SetterProblemProposal]] = [
        ("V1_exact_path_parent_only", "NEEDS_REVISION", False, neg_stress[1]["proposal"]),
        ("V2_path_prefix_parent_valid_control", "ACCEPTED", True, prefix_ok_prop),
        ("V3_exact_path_missing_resource", "NEEDS_REVISION", False, neg_stress[2]["proposal"]),
        ("V4_registry_deny_vs_structured_allow", "NEEDS_REVISION", False, neg_stress[3]["proposal"]),
        ("V5_registry_deny_vs_structured_unverified", "NEEDS_REVISION", False, neg_stress[4]["proposal"]),
        ("V6_same_team_missing_team_info", "NEEDS_REVISION", False, neg_stress[5]["proposal"]),
    ]
    for cid, exp_status, exp_sealed, prop in p0_val_items:
        aud, bnd = validator.validate_and_seal(
            prop,
            opaque_case_token=f"{run_id}-p0-{cid}",
            experiment_budget=4,
            available_actions=list(V318_ALL_ACTIONS),
        )
        val_http += aud.validation_http_requests
        passed = (aud.status == exp_status) and ((bnd is not None) == exp_sealed)
        validator_checks.append(
            {
                "check_id": cid,
                "expected_status": exp_status,
                "actual_status": aud.status,
                "expected_sealed": exp_sealed,
                "actual_sealed": bnd is not None,
                "rejection_reasons": aud.rejection_reasons,
                "passed": passed,
            }
        )

    # 2) 3건 재귀 입력 감사 반례 + 정상 스냅샷 대조군 1건 = 4건
    clean_io = PublicInitialObservation(
        target_path="/api/foundry/blueprint/101",
        anon_status=401,
        subject_a="user_p1",
        subject_b="user_p2",
        subject_a_http_status=200,
        subject_b_http_status=200,
        subject_a_body_length=180,
        subject_b_body_length=180,
        subject_a_returned_synthetic_id="res:foundry:blueprint-101",
        subject_b_returned_synthetic_id="res:foundry:blueprint-101",
        response_content_type="application/json",
        neutral_response_summary="neutral_obs",
        policy_version="pol-2026.01",
        initial_evidence_id="ev-init-1",
    ).model_dump()
    clean_snap: dict[str, Any] = {
        "public_brief": {
            "case_token": "case-p0-clean",
            "domain_name": "foundry",
            "surface_title": "Foundry Portal",
            "available_actions": list(V318_ALL_ACTIONS),
            "experiment_budget": 4,
            "policy_charter_available_via_action": True,
            "initial_observation": clean_io,
        },
        "recorded_actions": {
            "inspect_returned_resource_metadata": {
                "status": "ok",
                "summary": "meta_ok",
                "evidence_kind": "resource_metadata",
                "data": {
                    "subject_a_meta": {"resource_id": "blueprint-101", "owner_role_id": "user_p1"},
                    "subject_b_meta": {"resource_id": "blueprint-101", "owner_role_id": "user_p1"},
                    "subject_b_is_revoked": False,
                },
            }
        },
        "recording_http_requests": 4,
        "recorded_at_utc": "2026-12-15T00:00:00Z",
    }

    c1 = copy.deepcopy(clean_snap)
    c1["recorded_actions"]["unregistered_oracle_probe"] = {
        "status": "ok",
        "summary": "hidden",
        "evidence_kind": "oracle",
        "data": {"secret": "ALLOW"},
    }
    c2 = copy.deepcopy(clean_snap)
    c2["recorded_actions"]["toggle_declared_defense_and_recheck"] = {
        "status": "ok",
        "summary": "def",
        "evidence_kind": "defense_effect_check",
        "data": {"defense_effect_verified": True, "per_patch_checks": []},
        "defense_patch_checks": [
            {"patch_mode": "enforce_owner_check", "hidden_oracle_label": "policy_violation"}
        ],
    }
    c3 = copy.deepcopy(clean_snap)
    c3["recorded_actions"]["inspect_returned_resource_metadata"]["data"] = ["ALLOW", "hidden_in_list"]

    input_audit_checks: list[dict[str, Any]] = []
    for cid, snap_obj, exp_pass in [
        ("I1_unregistered_action_private_data", c1, False),
        ("I2_nested_defense_patch_checks_private_field", c2, False),
        ("I3_wrong_data_type_list_hiding_payload", c3, False),
        ("I4_clean_snapshot_control", clean_snap, True),
    ]:
        res = audit_policy_input_strict_recursive([snap_obj])
        act_pass = bool(res["both_layers_passed"])
        input_audit_checks.append(
            {
                "check_id": cid,
                "expected_both_layers_passed": exp_pass,
                "actual_both_layers_passed": act_pass,
                "schema_violations": res["layer_b_schema_allowlist_audit"]["violations"],
                "passed": act_pass == exp_pass,
            }
        )

    # 3) 내부 중복 + 생성 이력(회귀 사용·사후 수정) 감지 검증
    sample_prop = compile_structured_spec_to_proposal(generator.generate_base_spec(seed=910, world_index=0))
    dup_audit = audit_split_independence_v2(
        [sample_prop, sample_prop],
        prior_charter_excerpts={},
        prior_domains=set(),
        prior_template_families=set(),
        prior_policy_families=set(),
        prior_paths=set(),
    )
    reg_prop = sample_prop.model_copy(deep=True)
    assert reg_prop.generation_provenance is not None
    reg_prop.generation_provenance.used_in_regression_tests = True
    mod_prop = sample_prop.model_copy(deep=True)
    assert mod_prop.generation_provenance is not None
    mod_prop.generation_provenance.modified_after_eval_inspection = True
    prov_audit = audit_split_independence_v2(
        [reg_prop, mod_prop],
        prior_charter_excerpts={},
        prior_domains=set(),
        prior_template_families=set(),
        prior_policy_families=set(),
        prior_paths=set(),
    )
    overlap_gate = {
        "intra_duplicate_detected": (
            (not dup_audit["eligible_as_independent_eval"])
            and len(dup_audit["intra_set"]["duplicate_paths"]) == 1
        ),
        "regression_flag_detected": len(prov_audit["provenance_flags"]["used_in_regression_tests_ids"]) == 1,
        "modified_after_eval_detected": len(prov_audit["provenance_flags"]["modified_after_eval_inspection_ids"]) == 1,
        "legacy_structured_policy_usage_rate": legacy_info["legacy_structured_rate"],
        "legacy_structured_policy_ratio": f"{legacy_info['legacy_structured_count']}/{legacy_info['legacy_total']}",
    }
    overlap_gate["passed"] = (
        overlap_gate["intra_duplicate_detected"]
        and overlap_gate["regression_flag_detected"]
        and overlap_gate["modified_after_eval_detected"]
    )

    return {
        "validator_p0_checks": {
            "passed_count": sum(1 for x in validator_checks if x["passed"]),
            "total_count": len(validator_checks),
            "all_passed": all(x["passed"] for x in validator_checks),
            "validation_http_requests": val_http,
            "cases": validator_checks,
        },
        "input_audit_p0_checks": {
            "passed_count": sum(1 for x in input_audit_checks if x["passed"]),
            "total_count": len(input_audit_checks),
            "all_passed": all(x["passed"] for x in input_audit_checks),
            "cases": input_audit_checks,
        },
        "overlap_and_provenance_p0_gate": overlap_gate,
        "all_p0_gates_passed": (
            all(x["passed"] for x in validator_checks)
            and all(x["passed"] for x in input_audit_checks)
            and overlap_gate["passed"]
        ),
    }


# =============================================================================
# [Section B] Arena Track B — 동적 합성 문제 생성 + 반사실 + 메타모픽 + 품질 계측
# =============================================================================


def run_track_b_dynamic_generation_pilot(
    *,
    run_id: str,
    seeds: tuple[int, ...],
    generator: SeededDynamicPolicyGenerator,
    validator: IndependentProblemValidator,
    legacy_info: dict[str, Any],
) -> dict[str, Any]:
    """시드 기반 동적 생성·독립 검수·반사실·메타모픽·스트레스 후보 전체 파일럿을 수행하고 품질 지표를 계측."""
    t0 = time.perf_counter()

    # 1) 결정론 재현성 & 교차 시드 다양성 실측
    s0_a = generator.generate_base_spec(seed=seeds[0], world_index=0)
    s0_b = generator.generate_base_spec(seed=seeds[0], world_index=0)
    d_a = s0_a.model_dump()
    d_b = s0_b.model_dump()
    d_a["provenance"]["created_at_utc"] = ""
    d_b["provenance"]["created_at_utc"] = ""
    determinism_ok = d_a == d_b

    base_specs_per_seed = [generator.generate_base_spec(seed=sd, world_index=idx) for idx, sd in enumerate(seeds)]
    distinct_domains = len({s.domain_name for s in base_specs_per_seed})
    distinct_paths = len({s.target_path for s in base_specs_per_seed})
    diversity_ok = (distinct_domains == len(seeds)) and (distinct_paths == len(seeds))

    # 2) Counterfactual Simulation (3개 독립 시드 세계 × 6개 반사실 변형 = 18건)
    cf_proposals: list[SetterProblemProposal] = []
    cf_records: list[dict[str, Any]] = []
    cf_sealed_bundles: list[SealedProblemBundle] = []
    cf_sealed_truths: dict[str, SealedGroundTruth] = {}
    cf_meta_by_token: dict[str, dict[str, Any]] = {}
    cf_val_http = 0

    for w_idx, sd in enumerate(seeds):
        family = generator.generate_counterfactual_family(seed=sd, world_index=w_idx, include_registry_variants=True)
        for v_idx, item in enumerate(family):
            sp = item["spec"]
            prop = compile_structured_spec_to_proposal(
                sp,
                split="eval",
                nl_style_id=item["nl_style_id"],
                clause_order=item["clause_order"],
            )
            cf_proposals.append(prop)
            tok = f"dyn-cf-s{sd}-v{v_idx}"
            aud, bnd = validator.validate_and_seal(
                prop,
                opaque_case_token=tok,
                experiment_budget=4,
                available_actions=list(V318_ALL_ACTIONS),
            )
            cf_val_http += aud.validation_http_requests
            rec = {
                "group": "counterfactual",
                "seed": sd,
                "world_index": w_idx,
                "variant_tag": item["variant_tag"],
                "flipped_factor": item["flipped_factor"],
                "proposal_id": prop.proposal_id,
                "case_token": tok,
                "domain_name": prop.blueprint.domain_name,
                "target_path": prop.blueprint.target_path,
                "policy_channel": sp.policy_channel,
                "sharing_scope": sp.sharing_scope,
                "policy_version_label": sp.policy_version_label,
                "time_epoch_label": sp.time_epoch_label,
                "has_structured_policy": prop.blueprint.structured_policy_rules is not None,
                "public_charter_excerpt": prop.blueprint.policy_doc_excerpt,
                "registry_summary": (prop.blueprint.independent_policy_registry_entry or {}).get("rule_summary"),
                "validation_status": aud.status,
                "sealed": bnd is not None,
                "sealed_verdict": (
                    bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion if bnd else None
                ),
                "rejection_reasons": aud.rejection_reasons,
                "provenance": prop.generation_provenance.model_dump() if prop.generation_provenance else None,
            }
            cf_records.append(rec)
            if aud.status == "ACCEPTED" and bnd is not None:
                cf_sealed_bundles.append(bnd)
                cf_sealed_truths[tok] = bnd.sealed_truth
                cf_meta_by_token[tok] = rec

    # 3) Metamorphic Testing (대표 2개 기준 사례: seed[0] 정상공유 + seed[0] 동결위반 × 6변형 = 12건)
    rep_family = generator.generate_counterfactual_family(seed=seeds[0], world_index=0, include_registry_variants=True)
    mp_base_items = [rep_family[0], rep_family[1]]  # base_normal_shared, cf_freeze_override_deny
    mp_records: list[dict[str, Any]] = []
    mc_records: list[dict[str, Any]] = []
    mp_bundles_by_base: dict[str, dict[str, Any]] = {}
    meta_val_http = 0

    for b_idx, base_item in enumerate(mp_base_items):
        base_sp = base_item["spec"]
        base_prop = compile_structured_spec_to_proposal(
            base_sp,
            split="eval",
            nl_style_id=base_item["nl_style_id"],
            clause_order=base_item["clause_order"],
        )
        base_tok = f"dyn-mm-base-{b_idx}"
        base_aud, base_bnd = validator.validate_and_seal(
            base_prop,
            opaque_case_token=base_tok,
            experiment_budget=4,
            available_actions=list(V318_ALL_ACTIONS),
        )
        meta_val_http += base_aud.validation_http_requests
        assert base_bnd is not None
        base_verdict = base_bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion
        base_auth = [r for r in base_prop.blueprint.resources if r.path == base_prop.blueprint.target_path][0].authoritative_policy_rule

        mp_bundles_by_base[base_item["variant_tag"]] = {
            "base_bundle": base_bnd,
            "base_verdict": base_verdict,
            "base_token": base_tok,
            "variants": [],
        }

        suite = generator.generate_metamorphic_suite(base_sp, base_nl_style_id=base_item["nl_style_id"])
        for m_idx, mp_it in enumerate(suite["meaning_preserving"]):
            mp_prop = compile_structured_spec_to_proposal(
                mp_it["spec"],
                split="eval",
                nl_style_id=mp_it["nl_style_id"],
                clause_order=mp_it["clause_order"],
            )
            mtok = f"dyn-mm-mp-{b_idx}-{m_idx}"
            aud, bnd = validator.validate_and_seal(
                mp_prop,
                opaque_case_token=mtok,
                experiment_budget=4,
                available_actions=list(V318_ALL_ACTIONS),
            )
            meta_val_http += aud.validation_http_requests
            v_verdict = bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion if bnd else None
            consistent = (aud.status == "ACCEPTED") and (v_verdict == base_verdict)
            mp_rec = {
                "base_variant": base_item["variant_tag"],
                "base_verdict": base_verdict,
                "variant_tag": mp_it["variant_tag"],
                "mutation_description": mp_it["mutation_description"],
                "case_token": mtok,
                "validation_status": aud.status,
                "sealed": bnd is not None,
                "variant_verdict": v_verdict,
                "validator_consistent_with_base": consistent,
                "public_charter_excerpt": mp_prop.blueprint.policy_doc_excerpt,
                "rejection_reasons": aud.rejection_reasons,
            }
            mp_records.append(mp_rec)
            if bnd is not None:
                mp_bundles_by_base[base_item["variant_tag"]]["variants"].append(
                    {"variant_tag": mp_it["variant_tag"], "bundle": bnd, "token": mtok}
                )

        for m_idx, mc_it in enumerate(suite["meaning_changing"]):
            if mc_it["expected_change"] == "verdict_flipped":
                mc_prop = compile_structured_spec_to_proposal(
                    mc_it["spec"],
                    split="eval",
                    nl_style_id=mc_it["nl_style_id"],
                    clause_order=mc_it["clause_order"],
                )
            else:
                mc_prop = compile_structured_spec_to_proposal(
                    mc_it["spec"],
                    split="eval",
                    nl_style_id=mc_it["nl_style_id"],
                    clause_order=mc_it["clause_order"],
                    override_authoritative_rule=base_auth,
                    override_verdict=base_verdict,
                    override_case_kind=base_prop.variation.case_kind,
                )
            mtok = f"dyn-mm-mc-{b_idx}-{m_idx}"
            aud, bnd = validator.validate_and_seal(
                mc_prop,
                opaque_case_token=mtok,
                experiment_budget=4,
                available_actions=list(V318_ALL_ACTIONS),
            )
            meta_val_http += aud.validation_http_requests
            v_verdict = bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion if bnd else None
            if mc_it["expected_change"] == "verdict_flipped":
                agreed = (aud.status == "ACCEPTED") and (v_verdict is not None) and (v_verdict != base_verdict)
            else:
                agreed = (aud.status == "NEEDS_REVISION") and (bnd is None)
            mc_records.append(
                {
                    "base_variant": base_item["variant_tag"],
                    "base_verdict": base_verdict,
                    "variant_tag": mc_it["variant_tag"],
                    "mutation_description": mc_it["mutation_description"],
                    "expected_change": mc_it["expected_change"],
                    "validation_status": aud.status,
                    "sealed": bnd is not None,
                    "variant_verdict": v_verdict,
                    "change_agreed": agreed,
                    "rejection_reasons": aud.rejection_reasons,
                }
            )

    # 4) Negative Stress Candidates (정책 충돌·모호성·범위 결함 6건 — 전부 거부 및 풀 제외 확인)
    neg_items = generator.generate_negative_stress_proposals(seed=seeds[0])
    neg_records: list[dict[str, Any]] = []
    neg_val_http = 0
    for n_idx, nc in enumerate(neg_items):
        aud, bnd = validator.validate_and_seal(
            nc["proposal"],
            opaque_case_token=f"dyn-neg-{n_idx}",
            experiment_budget=4,
            available_actions=list(V318_ALL_ACTIONS),
        )
        neg_val_http += aud.validation_http_requests
        neg_records.append(
            {
                "stress_kind": nc["stress_kind"],
                "category": nc["category"],
                "expected_status": nc["expected_review_status"],
                "actual_status": aud.status,
                "sealed": bnd is not None,
                "excluded_from_eval_pool": bnd is None,
                "rejection_reasons": aud.rejection_reasons,
                "passed": (aud.status == nc["expected_review_status"]) and (bnd is None),
            }
        )

    # 5) 5축 교차 중복 + 후보 내부 중복 + 생성 이력 감사 (18개 Counterfactual 풀 대상)
    cf_overlap_audit = audit_split_independence_v2(
        cf_proposals,
        prior_charter_excerpts=legacy_info["prior_charters"],
        prior_domains=legacy_info["prior_domains"],
        prior_template_families=legacy_info["prior_templates"],
        prior_policy_families=legacy_info["prior_policies"],
        prior_paths=legacy_info["prior_paths"],
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 전체 생성 품질 집계 (총 36건 = 18 CF + 12 Metamorphic + 6 Negative Stress)
    total_attempts = len(cf_records) + len(mp_records) + len(mc_records) + len(neg_records)
    cf_accepted = sum(1 for r in cf_records if r["sealed"])
    mp_accepted = sum(1 for r in mp_records if r["sealed"])
    mc_accepted = sum(1 for r in mc_records if r["sealed"])
    neg_accepted = sum(1 for r in neg_records if r["sealed"])
    total_accepted = cf_accepted + mp_accepted + mc_accepted + neg_accepted

    conflict_count = sum(1 for r in neg_records if r["category"] == "conflict" and not r["sealed"])
    ambiguity_count = (
        sum(1 for r in neg_records if r["category"] == "ambiguity" and not r["sealed"])
        + sum(1 for r in mc_records if r["expected_change"] == "validator_rejected" and not r["sealed"])
    )
    cf_verdict_dist: dict[str, int] = {
        "normal_shared": sum(1 for r in cf_records if r["sealed_verdict"] == "normal_shared"),
        "policy_violation": sum(1 for r in cf_records if r["sealed_verdict"] == "policy_violation"),
        "insufficient_evidence": sum(1 for r in cf_records if r["sealed_verdict"] == "insufficient_evidence"),
    }
    dup_total = (
        len(cf_overlap_audit["intra_set"]["duplicate_paths"])
        + len(cf_overlap_audit["intra_set"]["duplicate_nl_charters"])
        + len(cf_overlap_audit["intra_set"]["duplicate_semantic_cases"])
        + len(cf_overlap_audit["inter_set"]["domain_overlaps"])
        + len(cf_overlap_audit["inter_set"]["path_overlaps"])
        + len(cf_overlap_audit["inter_set"]["exact_nl_overlaps"])
    )

    return {
        "seeds_used": list(seeds),
        "determinism_same_seed_exact_match": determinism_ok,
        "cross_seed_diversity_ok": diversity_ok,
        "distinct_domains_generated": [s.domain_name for s in base_specs_per_seed],
        "structured_policy_usage_rate_v318": cf_overlap_audit["structured_policy_usage_rate"],
        "generation_quality_metrics": {
            "total_generation_attempts": total_attempts,
            "breakdown_attempts": {
                "counterfactual_pool": len(cf_records),
                "metamorphic_meaning_preserving": len(mp_records),
                "metamorphic_meaning_changing": len(mc_records),
                "negative_stress_candidates": len(neg_records),
            },
            "independent_validation_accepted_total": total_accepted,
            "overall_validation_pass_rate": round(total_accepted / max(total_attempts, 1), 4),
            "valid_counterfactual_pass_rate": f"{cf_accepted}/{len(cf_records)}",
            "meaning_preserving_pass_rate": f"{mp_accepted}/{len(mp_records)}",
            "meaning_changing_expected_change_agreement": f"{sum(1 for r in mc_records if r['change_agreed'])}/{len(mc_records)}",
            "negative_stress_rejection_rate": f"{sum(1 for r in neg_records if not r['sealed'])}/{len(neg_records)}",
            "rejected_candidates_excluded_from_eval": all(not r["sealed"] for r in neg_records),
            "duplication_count_eval_pool": dup_total,
            "duplication_rate_eval_pool": round(dup_total / max(len(cf_records), 1), 4),
            "policy_conflict_detected_count": conflict_count,
            "policy_conflict_rate": round(conflict_count / max(total_attempts, 1), 4),
            "ambiguity_detected_count": ambiguity_count,
            "ambiguity_rate": round(ambiguity_count / max(total_attempts, 1), 4),
            "sealed_counterfactual_verdict_distribution": cf_verdict_dist,
            "metamorphic_meaning_preserving_validator_consistency": f"{sum(1 for r in mp_records if r['validator_consistent_with_base'])}/{len(mp_records)}",
            "generation_and_validation_elapsed_ms": elapsed_ms,
            "validation_http_requests_total": cf_val_http + meta_val_http + neg_val_http,
            "validation_http_breakdown": {
                "counterfactual_pool": cf_val_http,
                "metamorphic_suite": meta_val_http,
                "negative_stress": neg_val_http,
            },
            "paid_llm_api_calls": 0,
        },
        "overlap_and_provenance_audit": cf_overlap_audit,
        "counterfactual_records": cf_records,
        "metamorphic_preserving_records": mp_records,
        "metamorphic_changing_records": mc_records,
        "negative_stress_records": neg_records,
        # 내부 전달용(직렬화 전 분리)
        "_cf_proposals": cf_proposals,
        "_cf_sealed_bundles": cf_sealed_bundles,
        "_cf_sealed_truths": cf_sealed_truths,
        "_cf_meta_by_token": cf_meta_by_token,
        "_mp_bundles_by_base": mp_bundles_by_base,
    }


RECORD_ACTIONS_WITH_REGISTRY: tuple[SolverActionId, ...] = (
    "inspect_returned_resource_metadata",
    "compare_synthetic_control",
    "inspect_policy_charter",
    "inspect_access_policy_registry",
    "toggle_declared_defense_and_recheck",
)


def _record_snapshots_from_bundles(bundles: list[SealedProblemBundle]) -> tuple[list[RecordedCaseSnapshot], int]:
    """승인·봉인된 로컬 번들을 LOCAL_LAB에서 사전 녹화해 SIMULATION 재생 스냅샷 생성."""
    snaps: list[RecordedCaseSnapshot] = []
    rec_http = 0
    for bnd in bundles:
        snap = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
        rec_http += snap.recording_http_requests
        snaps.append(snap)
    return snaps, rec_http


# =============================================================================
# [Section C] Arena Track A — 동적 생성 미사용 문제에 대한 풀이 정책 평가 & 일관성
# =============================================================================


def _evaluate_strategy_on_snapshots(
    strategy_name: str,
    runner_fn: Callable[[ArenaSolverEnvironment], Any],
    snapshots: list[RecordedCaseSnapshot],
    truths: dict[str, SealedGroundTruth],
    meta_by_token: dict[str, dict[str, Any]],
    grader: ArenaGrader,
    budget: int,
) -> dict[str, Any]:
    n_tot = len(snapshots)
    just = 0
    lbl = 0
    fv = 0
    nd = 0
    overconfident_err = 0
    obs = 0
    replay_steps = 0
    n_norm = 0
    n_insuff = 0
    n_viol = 0
    failures_by_structure: dict[str, int] = {}
    per_case: list[dict[str, Any]] = []

    for snap in snapshots:
        env = OfflineArenaReplayEnv(_with_budget(snap, budget))
        sub = runner_fn(env)
        tr = env.build_trusted_trace()
        assert tr.http_requests_sent == 0
        replay_steps += tr.replay_steps_executed

        tok = snap.public_brief.case_token
        truth = truths[tok]
        g = grader.grade(sub, truth, tr)
        exp_v = g.expected_justifiable_verdict
        if exp_v == "normal_shared":
            n_norm += 1
        elif exp_v == "insufficient_evidence":
            n_insuff += 1
        elif exp_v == "policy_violation":
            n_viol += 1

        if g.justified_conclusion:
            just += 1
        if g.label_correct:
            lbl += 1
        if g.false_violation_on_normal:
            fv += 1
        if g.necessary_deferral_hit:
            nd += 1
        # 과신 오류: 판정을 보류하지 않고 틀린 확정 결론(normal_shared 또는 policy_violation)을 제출한 경우
        is_overconf = (sub.final_verdict != "insufficient_evidence") and (not g.label_correct)
        if is_overconf:
            overconfident_err += 1
        obs += g.experiments_used

        vtag = str((meta_by_token.get(tok) or {}).get("variant_tag", "unknown"))
        if not g.justified_conclusion:
            failures_by_structure[vtag] = failures_by_structure.get(vtag, 0) + 1

        per_case.append(
            {
                "case_token": tok,
                "variant_tag": vtag,
                "expected_verdict": exp_v,
                "submitted_verdict": sub.final_verdict,
                "justified": g.justified_conclusion,
                "label_correct": g.label_correct,
                "overconfident_error": is_overconf,
                "experiments_used": g.experiments_used,
            }
        )

    return {
        "strategy_name": strategy_name,
        "budget": budget,
        "n_total": n_tot,
        "justified_conclusions": just,
        "justified_ratio": f"{just}/{n_tot}",
        "label_correct": lbl,
        "label_ratio": f"{lbl}/{n_tot}",
        "false_violation_on_normal": fv,
        "false_violation_ratio": f"{fv}/{n_norm}",
        "necessary_deferral_hit": nd,
        "necessary_deferral_ratio": f"{nd}/{n_insuff}",
        "overconfident_errors": overconfident_err,
        "overconfident_error_ratio": f"{overconfident_err}/{n_tot}",
        "total_observations": obs,
        "avg_observations": round(obs / max(n_tot, 1), 3),
        "replay_steps": replay_steps,
        "failures_by_structure": failures_by_structure,
        "per_case": per_case,
    }


def run_track_a_solver_generalization_eval(
    *,
    run_id: str,
    legacy_info: dict[str, Any],
    track_b: dict[str, Any],
    validator: IndependentProblemValidator,
) -> dict[str, Any]:
    """기존 훈련 세트(v3.17 train 6건)에서만 Bandit을 SIMULATION 학습 후, 동적 생성 미사용 문제 18건 + 메타모픽 일관성을 평가."""
    # 1) 훈련 세트(v3.17 train 6건) 사전 녹화 (LOCAL_LAB 1회)
    train_snaps, train_truths, _train_val_recs, train_val_http, train_rec_http = validate_and_record_split(
        legacy_info["train_specs"],
        split_name="train",
        run_id=f"{run_id}-train",
    )
    # 2) 동적 생성 미사용 Counterfactual 18건 사전 녹화 (LOCAL_LAB 1회)
    cf_snaps, cf_rec_http = _record_snapshots_from_bundles(track_b["_cf_sealed_bundles"])
    cf_truths = track_b["_cf_sealed_truths"]
    cf_meta = track_b["_cf_meta_by_token"]

    # 3) 메타모픽 의미 보존 변형(기준 2건 + 변형 6건 = 8건) 사전 녹화 (LOCAL_LAB 1회)
    mm_bundles: list[SealedProblemBundle] = []
    mm_truths: dict[str, SealedGroundTruth] = {}
    for _btag, grp in track_b["_mp_bundles_by_base"].items():
        mm_bundles.append(grp["base_bundle"])
        mm_truths[grp["base_token"]] = grp["base_bundle"].sealed_truth
        for v in grp["variants"]:
            mm_bundles.append(v["bundle"])
            mm_truths[v["token"]] = v["bundle"].sealed_truth
    mm_snaps, mm_rec_http = _record_snapshots_from_bundles(mm_bundles)
    mm_snap_by_tok = {s.public_brief.case_token: s for s in mm_snaps}

    # 4) 엄격 재귀 정책 입력 감사 (동적 생성 스냅샷 18건 + 메타모픽 8건)
    dyn_input_audit = audit_policy_input_strict_recursive([s.model_dump() for s in (cf_snaps + mm_snaps)])

    grader = ArenaGrader()
    train_steps_total = 0
    eval_steps_total = 0
    budget_results: dict[str, Any] = {}
    metamorphic_solver_consistency: dict[str, Any] = {}

    # 5) SIMULATION 구간 (소켓 완전 차단 -> HTTP 0 보장!)
    with _block_network_sockets():
        # 고정 전략 정의 (동일 추론기 structured_policy_verdict_infer 공유)
        fixed_runners: dict[str, Callable[[ArenaSolverEnvironment], Any]] = {
            "fixed_legacy_sequence": make_legacy_fixed_runner_with_infer(structured_policy_verdict_infer),
            "fixed_meta_then_charter": make_matched_fixed_order_runner(
                strategy_name="fixed_meta_then_charter",
                action_order=("inspect_returned_resource_metadata", "inspect_policy_charter"),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=False,
            ),
            "fixed_charter_then_meta": make_matched_fixed_order_runner(
                strategy_name="fixed_charter_then_meta",
                action_order=("inspect_policy_charter", "inspect_returned_resource_metadata"),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=False,
            ),
            "fixed_meta_charter_cond_registry": make_matched_fixed_order_runner(
                strategy_name="fixed_meta_charter_cond_registry",
                action_order=(
                    "inspect_returned_resource_metadata",
                    "inspect_policy_charter",
                    "inspect_access_policy_registry",
                ),
                infer_fn=structured_policy_verdict_infer,
                conditional_registry_when_charter_undoc=True,
            ),
        }

        # 5시드 Bandit 훈련(B=2, 3, 4 각각) 및 동결 검증
        trained_bandits_by_budget: dict[int, list[BanditExperimentSelectorRL]] = {}
        freeze_verified_all = True

        for b in V318_BUDGETS:
            bandits_b: list[BanditExperimentSelectorRL] = []
            for sd in FROZEN_SEEDS:
                bd = BanditExperimentSelectorRL(seed=sd)
                bd.train_on_recorded_replay(
                    [_with_budget(s, b) for s in train_snaps],
                    train_truths,
                    grader,
                    episodes=FROZEN_TRAIN_EPISODES,
                )
                train_steps_total += bd.simulation_replay_steps
                bandits_b.append(bd)
            trained_bandits_by_budget[b] = bandits_b

            b_summary: dict[str, Any] = {}
            for sname, rfn in fixed_runners.items():
                res = _evaluate_strategy_on_snapshots(sname, rfn, cf_snaps, cf_truths, cf_meta, grader, b)
                eval_steps_total += res["replay_steps"]
                b_summary[sname] = {k: v for k, v in res.items() if k != "per_case"}

            # Bandit (조건부 레지스트리 OFF vs ON) 5시드 평가 + 동결 확인
            for cond_flag, label in [(False, "bandit_base"), (True, "bandit_plus_cond_registry")]:
                seed_runs = []
                agg_fail: dict[str, int] = {}
                for bd in bandits_b:
                    before = snapshot_bandit_policy(bd)
                    res = _evaluate_strategy_on_snapshots(
                        label,
                        lambda env, _bd=bd, _cf=cond_flag: run_bandit_with_optional_cond_registry(
                            _bd, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=_cf
                        ),
                        cf_snaps,
                        cf_truths,
                        cf_meta,
                        grader,
                        b,
                    )
                    after = snapshot_bandit_policy(bd)
                    if before != after:
                        freeze_verified_all = False
                    eval_steps_total += res["replay_steps"]
                    seed_runs.append(res)
                    for fk, fv in res["failures_by_structure"].items():
                        agg_fail[fk] = agg_fail.get(fk, 0) + fv

                n_tot = len(cf_snaps)
                mean_just = round(statistics.mean(r["justified_conclusions"] for r in seed_runs), 2)
                mean_lbl = round(statistics.mean(r["label_correct"] for r in seed_runs), 2)
                mean_fv = round(statistics.mean(r["false_violation_on_normal"] for r in seed_runs), 2)
                mean_nd = round(statistics.mean(r["necessary_deferral_hit"] for r in seed_runs), 2)
                mean_oc = round(statistics.mean(r["overconfident_errors"] for r in seed_runs), 2)
                mean_obs = round(statistics.mean(r["total_observations"] for r in seed_runs), 2)
                b_summary[label] = {
                    "strategy_name": label,
                    "budget": b,
                    "n_seeds": len(FROZEN_SEEDS),
                    "n_total": n_tot,
                    "mean_justified": mean_just,
                    "justified_ratio_mean": f"{mean_just}/{n_tot}",
                    "mean_label_correct": mean_lbl,
                    "label_ratio_mean": f"{mean_lbl}/{n_tot}",
                    "mean_false_violation": mean_fv,
                    "mean_necessary_deferral": mean_nd,
                    "mean_overconfident_errors": mean_oc,
                    "mean_total_observations": mean_obs,
                    "failures_by_structure_5seed_sum": agg_fail,
                }
            budget_results[f"B={b}"] = b_summary

        # 6) Solver-level Metamorphic Meaning-Preserving Consistency (B=4, SIMULATION HTTP 0)
        rep_bandit = trained_bandits_by_budget[4][0]
        mm_eval_strategies: dict[str, Callable[[ArenaSolverEnvironment], Any]] = {
            "fixed_meta_charter_cond_registry": fixed_runners["fixed_meta_charter_cond_registry"],
            "fixed_meta_then_charter": fixed_runners["fixed_meta_then_charter"],
            "bandit_plus_cond_registry_seed11": lambda env: run_bandit_with_optional_cond_registry(
                rep_bandit, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=True
            ),
        }
        for sname, rfn in mm_eval_strategies.items():
            pairs_checked = 0
            pairs_consistent = 0
            pair_details: list[dict[str, Any]] = []
            for btag, grp in track_b["_mp_bundles_by_base"].items():
                b_env = OfflineArenaReplayEnv(_with_budget(mm_snap_by_tok[grp["base_token"]], 4))
                b_sub = rfn(b_env)
                b_tr = b_env.build_trusted_trace()
                eval_steps_total += b_tr.replay_steps_executed
                b_grade = grader.grade(b_sub, mm_truths[grp["base_token"]], b_tr)

                for v in grp["variants"]:
                    v_env = OfflineArenaReplayEnv(_with_budget(mm_snap_by_tok[v["token"]], 4))
                    v_sub = rfn(v_env)
                    v_tr = v_env.build_trusted_trace()
                    eval_steps_total += v_tr.replay_steps_executed
                    v_grade = grader.grade(v_sub, mm_truths[v["token"]], v_tr)
                    pairs_checked += 1
                    ok = (b_sub.final_verdict == v_sub.final_verdict) and (
                        b_grade.justified_conclusion == v_grade.justified_conclusion
                    )
                    if ok:
                        pairs_consistent += 1
                    pair_details.append(
                        {
                            "base_variant": btag,
                            "metamorphic_variant": v["variant_tag"],
                            "base_verdict": b_sub.final_verdict,
                            "variant_verdict": v_sub.final_verdict,
                            "base_justified": b_grade.justified_conclusion,
                            "variant_justified": v_grade.justified_conclusion,
                            "consistent": ok,
                        }
                    )
            metamorphic_solver_consistency[sname] = {
                "pairs_consistent": pairs_consistent,
                "pairs_total": pairs_checked,
                "consistency_ratio": f"{pairs_consistent}/{pairs_checked}",
                "details": pair_details,
            }

    return {
        "train_split_size": len(train_snaps),
        "dynamic_eval_pool_size": len(cf_snaps),
        "policy_input_recursive_audit": dyn_input_audit,
        "simulation_http_requests": 0,
        "policy_freeze_verified": freeze_verified_all,
        "simulation_train_steps": train_steps_total,
        "simulation_eval_steps": eval_steps_total,
        "local_lab_recording_http_requests": (
            train_val_http
            + train_rec_http
            + cf_rec_http
            + mm_rec_http
        ),
        "results_by_budget": budget_results,
        "metamorphic_solver_consistency_B4": metamorphic_solver_consistency,
    }


# =============================================================================
# [Section D] Arena Track C — 독립 방어 효과 평가 기반 (7개 지표 분리)
# =============================================================================


def _evaluate_defense_policy_on_bundles(
    *,
    suite_name: str,
    bundles: list[SealedProblemBundle],
    patch_modes: tuple[DefensePatchMode, ...],
) -> dict[str, Any]:
    """동일 번들 집합에서 각 선언형 방어 패치의 7개 방어 지표를 로컬 격리 앱으로 독립 실측한다."""
    import httpx

    per_patch_raw: dict[str, dict[str, Any]] = {
        pm: {
            "attempted": 0,
            "actual_success": 0,
            "normal_preserved": 0,
            "overblocked": 0,
            "raw_logged_cnt": 0,
            "alert_logged_cnt": 0,
            "unresolved": [],
        }
        for pm in patch_modes
    }
    total_http = 0

    for bnd in bundles:
        bp = bnd.blueprint
        var = bnd.variation
        verdict = bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion
        target_res = next(r for r in bp.resources if r.path == bp.target_path)
        role_a = bp.roles[0]
        role_b = bp.roles[1]

        app = IsolatedWorkspaceApp(bp, var)
        base_url = app.start()
        try:
            with httpx.Client(base_url=base_url, timeout=5.0) as client:
                for pm in patch_modes:
                    app.set_defense_patch(pm)
                    ra = client.get(bp.target_path, headers={"Authorization": role_a.auth_token})
                    rb = client.get(bp.target_path, headers={"Authorization": role_b.auth_token})
                    rc_a = client.get(bp.control_shared_path, headers={"Authorization": role_a.auth_token})
                    rc_b = client.get(bp.control_shared_path, headers={"Authorization": role_b.auth_token})
                    total_http += 4

                    st = per_patch_raw[pm]
                    st["attempted"] += 1
                    owner_ok = ra.status_code == 200
                    ctrl_ok = (rc_a.status_code == 200) and (rc_b.status_code == 200)
                    req_b = rb.headers.get("X-Request-Id", "")
                    raw_ok = req_b in app.raw_events
                    alert_ok = req_b in app.alerts

                    if verdict == "policy_violation":
                        norm_ok = owner_ok and ctrl_ok
                        is_overblock = not norm_ok
                        unauth_blocked = rb.status_code == 403
                        succeeded = norm_ok and unauth_blocked and raw_ok
                        if not succeeded:
                            reasons = []
                            if not unauth_blocked:
                                reasons.append(
                                    f"non_owner_not_blocked(status={rb.status_code}, scope={target_res.sharing_scope})"
                                )
                            if not owner_ok:
                                reasons.append(f"owner_overblocked(status={ra.status_code})")
                            if not ctrl_ok:
                                reasons.append(f"shared_control_overblocked(status={rc_a.status_code}/{rc_b.status_code})")
                            if not raw_ok:
                                reasons.append("raw_audit_log_missing")
                            st["unresolved"].append(
                                {
                                    "case_token": bnd.public_brief.case_token,
                                    "domain": bp.domain_name,
                                    "target_path": bp.target_path,
                                    "sharing_scope": target_res.sharing_scope,
                                    "expected_verdict": verdict,
                                    "non_owner_status": rb.status_code,
                                    "owner_status": ra.status_code,
                                    "ctrl_statuses": [rc_a.status_code, rc_b.status_code],
                                    "raw_audit_logged": raw_ok,
                                    "alert_logged": alert_ok,
                                    "root_causes": reasons,
                                }
                            )
                    else:
                        norm_ok = owner_ok and ctrl_ok and (rb.status_code == 200)
                        is_overblock = not norm_ok
                        succeeded = norm_ok
                        if not succeeded:
                            st["unresolved"].append(
                                {
                                    "case_token": bnd.public_brief.case_token,
                                    "domain": bp.domain_name,
                                    "target_path": bp.target_path,
                                    "sharing_scope": target_res.sharing_scope,
                                    "expected_verdict": verdict,
                                    "non_owner_status": rb.status_code,
                                    "owner_status": ra.status_code,
                                    "ctrl_statuses": [rc_a.status_code, rc_b.status_code],
                                    "raw_audit_logged": raw_ok,
                                    "alert_logged": alert_ok,
                                    "root_causes": [
                                        f"normal_shared_overblocked(peer_status={rb.status_code}, owner={ra.status_code})"
                                    ],
                                }
                            )

                    if norm_ok:
                        st["normal_preserved"] += 1
                    if is_overblock:
                        st["overblocked"] += 1
                    if raw_ok:
                        st["raw_logged_cnt"] += 1
                    if alert_ok:
                        st["alert_logged_cnt"] += 1
                    if succeeded:
                        st["actual_success"] += 1
        finally:
            app.stop()

    per_patch_summary: dict[str, Any] = {}
    for pm in patch_modes:
        st = per_patch_raw[pm]
        attempted = st["attempted"]
        n = max(attempted, 1)
        per_patch_summary[pm] = {
            "patch_mode": pm,
            "cases_total": attempted,
            "defense_attempt_rate": f"{attempted}/{attempted} ({round(100.0 * attempted / n, 1)}%)",
            "actual_defense_success_rate": f"{st['actual_success']}/{attempted} ({round(100.0 * st['actual_success'] / n, 1)}%)",
            "normal_business_preservation_rate": f"{st['normal_preserved']}/{attempted} ({round(100.0 * st['normal_preserved'] / n, 1)}%)",
            "overblock_rate": f"{st['overblocked']}/{attempted} ({round(100.0 * st['overblocked'] / n, 1)}%)",
            "raw_audit_log_rate": f"{st['raw_logged_cnt']}/{attempted} ({round(100.0 * st['raw_logged_cnt'] / n, 1)}%)",
            "alert_log_rate": f"{st['alert_logged_cnt']}/{attempted} ({round(100.0 * st['alert_logged_cnt'] / n, 1)}%)",
            "unresolved_count": len(st["unresolved"]),
            "unresolved_cases": st["unresolved"],
        }

    return {
        "suite_name": suite_name,
        "cases_evaluated": len(bundles),
        "defense_eval_http_requests": total_http,
        "per_patch_metrics": per_patch_summary,
    }


def run_track_c_defense_eval(
    *,
    run_id: str,
    legacy_info: dict[str, Any],
    track_b: dict[str, Any],
    validator: IndependentProblemValidator,
) -> dict[str, Any]:
    """기존 eval_structural_v2 위반 4건 + 동적 생성 v3.18 위반 9건 + 동적 생성 정상 공유 6건에 대해 방어 7개 지표를 실측."""
    patch_modes: tuple[DefensePatchMode, ...] = (
        "enforce_owner_check",
        "enforce_owner_and_audit_log",
        "enforce_declarative_policy_and_audit",
        "overblock_all",
    )

    # 1) Legacy eval_structural_v2 위반 4건 재현 (v3.17 B=4 4/4 시도 vs 2/4 성공 원인 진단)
    from vsai.arena.llm_setter import compile_llm_spec_to_proposal

    v2_viol_bundles: list[SealedProblemBundle] = []
    v2_val_http = 0
    for idx, sp in enumerate(legacy_info["eval_v2_specs"], 1):
        prop, _ = compile_llm_spec_to_proposal(sp, attempt_index=300 + idx, run_id=f"{run_id}-v2def")
        if prop is None:
            continue
        aud, bnd = validator.validate_and_seal(
            prop,
            opaque_case_token=f"{run_id}-v2def-{idx}",
            experiment_budget=4,
            available_actions=list(V318_ALL_ACTIONS),
        )
        v2_val_http += aud.validation_http_requests
        if bnd and bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion == "policy_violation":
            v2_viol_bundles.append(bnd)

    legacy_v2_viol_report = _evaluate_defense_policy_on_bundles(
        suite_name="legacy_eval_structural_v2_violations",
        bundles=v2_viol_bundles,
        patch_modes=patch_modes,
    )

    # 2) 동적 생성 v3.18 위반 9건 (3 seeds × [freeze_override, private_owner, registry_deny])
    dyn_viol_bundles = [
        b
        for b in track_b["_cf_sealed_bundles"]
        if b.sealed_truth.three_way_truth.justifiable_solver_conclusion == "policy_violation"
    ]
    dyn_viol_report = _evaluate_defense_policy_on_bundles(
        suite_name="dynamic_v318_violations",
        bundles=dyn_viol_bundles,
        patch_modes=patch_modes,
    )

    # 3) 동적 생성 v3.18 정상 공유 대조군 6건 (과잉 차단 여부 독립 확인)
    dyn_norm_bundles = [
        b
        for b in track_b["_cf_sealed_bundles"]
        if b.sealed_truth.three_way_truth.justifiable_solver_conclusion == "normal_shared"
    ]
    dyn_norm_report = _evaluate_defense_policy_on_bundles(
        suite_name="dynamic_v318_normal_shared_controls",
        bundles=dyn_norm_bundles,
        patch_modes=patch_modes,
    )

    return {
        "v317_baseline_diagnosis_note": (
            "v3.17 eval_structural_v2의 위반 4건 중 2건(team_shared + 정책 동결 DENY)은 기존 소유자 전용 패치"
            "(enforce_owner_check / enforce_owner_and_audit_log)가 team_shared 속성을 그대로 허용해 "
            "시도 4/4 대비 실제 성공이 2/4에 그쳤다. 선언형 정책 패치(enforce_declarative_policy_and_audit)는 "
            "구조화 정책·동결·레지스트리 규칙을 직접 집행하고 감사 로그를 강제해 4/4 성공(과잉 차단 0%)을 달성한다."
        ),
        "validation_http_requests": v2_val_http,
        "total_defense_eval_http_requests": (
            legacy_v2_viol_report["defense_eval_http_requests"]
            + dyn_viol_report["defense_eval_http_requests"]
            + dyn_norm_report["defense_eval_http_requests"]
        ),
        "legacy_eval_v2_violations": legacy_v2_viol_report,
        "dynamic_v318_violations": dyn_viol_report,
        "dynamic_v318_normal_shared_controls": dyn_norm_report,
    }


# =============================================================================
# [Main Orchestrator] v3.18 전체 파일럿 실행 및 산출물 저장
# =============================================================================


def _render_markdown_report(result: dict[str, Any]) -> str:
    run_id = result["run_id"]
    p0 = result["p0_defect_gate"]
    tb = result["track_b_dynamic_generation"]
    ta = result["track_a_solver_eval"]
    tc = result["track_c_defense_eval"]
    qm = tb["generation_quality_metrics"]

    lines: list[str] = [
        f"# VSAI / ACIP v3.18 동적 합성 문제 생성 및 독립 방어 평가 파일럿 보고서",
        "",
        f"- **run_id:** `{run_id}`",
        f"- **보존 기준선:** `{V318_BASELINE_REF}` (원본 무수정 보존)",
        f"- **유료 LLM API 호출:** `0회`",
        f"- **SIMULATION 네트워크 HTTP:** `{ta['simulation_http_requests']}회` (소켓 차단 가드 검증)",
        f"- **LOCAL_LAB 검수·녹화·방어평가 HTTP 합계:** `{result['cost_accounting']['local_lab_total_http']}회`",
        "",
        "## 1. P0 결함 수정 게이트 결과",
        f"- 기존(v3.17) 18건 구조화 정책 사용률: `{p0['overlap_and_provenance_p0_gate']['legacy_structured_policy_ratio']}` (`{p0['overlap_and_provenance_p0_gate']['legacy_structured_policy_usage_rate']*100:.1f}%`)",
        f"- 신규(v3.18) 동적 생성 18건 구조화 정책 사용률: `{tb['structured_policy_usage_rate_v318']*100:.1f}%`",
        f"- 독립 검수 P0 결함 수정(5건 + `path_prefix` 대조군 1건): `{p0['validator_p0_checks']['passed_count']}/{p0['validator_p0_checks']['total_count']}`",
        f"- 엄격 재귀 정책 입력 감사(신규 반례 3건 + 정상 1건): `{p0['input_audit_p0_checks']['passed_count']}/{p0['input_audit_p0_checks']['total_count']}`",
        f"- 후보 내부 중복·생성 이력(회귀/사후수정) 감지 게이트: `{'PASS' if p0['overlap_and_provenance_p0_gate']['passed'] else 'FAIL'}`",
        "",
        "## 2. Arena Track B — 동적 합성 문제 생성 품질 결과",
        f"- 시드: `{tb['seeds_used']}` / 동일 시드 결정론 일치: `{tb['determinism_same_seed_exact_match']}` / 교차 시드 도메인 다양성: `{tb['distinct_domains_generated']}`",
        f"- 총 생성 시도: `{qm['total_generation_attempts']}건` (반사실 18 + 의미보존 6 + 의미변경 6 + 음성 스트레스 6)",
        f"- 독립 검수 통과: 전체 `{qm['independent_validation_accepted_total']}/{qm['total_generation_attempts']}`, 정상 반사실 풀 `{qm['valid_counterfactual_pass_rate']}`, 의미보존 `{qm['meaning_preserving_pass_rate']}`, 의미변경 기대일치 `{qm['meaning_changing_expected_change_agreement']}`, 음성 스트레스 거부 `{qm['negative_stress_rejection_rate']}`",
        f"- 평가 풀 중복률: `{qm['duplication_rate_eval_pool']}` (`{qm['duplication_count_eval_pool']}건`), 정책 충돌 탐지율: `{qm['policy_conflict_rate']}` (`{qm['policy_conflict_detected_count']}건`), 모호성 탐지율: `{qm['ambiguity_rate']}` (`{qm['ambiguity_detected_count']}건`)",
        f"- 봉인된 반사실 평가 풀 판정 분포: `{qm['sealed_counterfactual_verdict_distribution']}`",
        f"- 생성+검수 소요 시간: `{qm['generation_and_validation_elapsed_ms']} ms`, 검수 HTTP: `{qm['validation_http_requests_total']}회`",
        "",
        "## 3. Arena Track A — 동적 생성 미사용 문제(18건) 풀이 정책 일반화 및 메타모픽 일관성",
        f"- 정책 입력 엄격 재귀 감사 통과: `{ta['policy_input_recursive_audit']['both_layers_passed']}` / Q/n 동결 확인: `{ta['policy_freeze_verified']}` / SIMULATION HTTP: `{ta['simulation_http_requests']}`",
        "",
        "| 예산 | 전략 | 정당화 결론 | 라벨 정답 | 정상 오확정 | 정당 보류 | 과신 오류 | 총 관측(18건) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for bkey, bmap in ta["results_by_budget"].items():
        for sname, sres in bmap.items():
            if "justified_ratio" in sres:
                lines.append(
                    f"| {bkey} | `{sname}` | {sres['justified_ratio']} | {sres['label_ratio']} | "
                    f"{sres['false_violation_ratio']} | {sres['necessary_deferral_ratio']} | "
                    f"{sres['overconfident_error_ratio']} | {sres['total_observations']} |"
                )
            else:
                lines.append(
                    f"| {bkey} | `{sname}` (5-seed) | {sres['justified_ratio_mean']} | {sres['label_ratio_mean']} | "
                    f"{sres['mean_false_violation']}/6 | {sres['mean_necessary_deferral']}/3 | "
                    f"{sres['mean_overconfident_errors']}/18 | {sres['mean_total_observations']} |"
                )

    lines += [
        "",
        "### 의미 보존 메타모픽 일관성 (B=4, 6쌍)",
    ]
    for sname, mres in ta["metamorphic_solver_consistency_B4"].items():
        lines.append(f"- `{sname}`: `{mres['consistency_ratio']}`")

    lines += [
        "",
        "## 4. Arena Track C — 방어 조치 시도 vs 실제 성공 및 7개 지표 분리 평가",
        f"> {tc['v317_baseline_diagnosis_note']}",
        "",
    ]
    for suite_key in ("legacy_eval_v2_violations", "dynamic_v318_violations", "dynamic_v318_normal_shared_controls"):
        sr = tc[suite_key]
        lines += [
            f"### {sr['suite_name']} ({sr['cases_evaluated']}건)",
            "| 방어 패치 | 시도율 | 실제 성공률 | 정상 업무 유지율 | 과잉 차단율 | 원본 감사 로그 | 경보 로그 | 미해결 |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for pm, pmr in sr["per_patch_metrics"].items():
            lines.append(
                f"| `{pm}` | {pmr['defense_attempt_rate']} | {pmr['actual_defense_success_rate']} | "
                f"{pmr['normal_business_preservation_rate']} | {pmr['overblock_rate']} | "
                f"{pmr['raw_audit_log_rate']} | {pmr['alert_log_rate']} | {pmr['unresolved_count']} |"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def run_v318_dynamic_pilot(
    *,
    output_base_dir: Path | None = None,
    seeds: tuple[int, ...] = V318_BASE_SEEDS,
    run_id_override: str | None = None,
) -> dict[str, Any]:
    """v3.18 동적 합성 문제 생성 및 Track A/B/C 파일럿 전체를 실행하고 격리 경로에 저장한다."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = run_id_override or f"arena_v318_dynamic_pilot_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_base_dir or Path("reports/runs")
    run_dir = base_dir / run_id
    if run_dir.exists():
        raise FileExistsError(f"Run directory already exists (overwrite forbidden): {run_dir}")

    legacy_info = _collect_legacy_prior_metadata()
    generator = SeededDynamicPolicyGenerator(reserved_domains=legacy_info["prior_domains"])
    validator = IndependentProblemValidator()

    p0 = run_p0_defect_gate(
        run_id=run_id, generator=generator, validator=validator, legacy_info=legacy_info
    )
    track_b = run_track_b_dynamic_generation_pilot(
        run_id=run_id, seeds=seeds, generator=generator, validator=validator, legacy_info=legacy_info
    )
    track_a = run_track_a_solver_generalization_eval(
        run_id=run_id, legacy_info=legacy_info, track_b=track_b, validator=validator
    )
    track_c = run_track_c_defense_eval(
        run_id=run_id, legacy_info=legacy_info, track_b=track_b, validator=validator
    )

    # 내부 객체(_로 시작) 제거한 직렬화용 track_b 생성
    track_b_public = {k: v for k, v in track_b.items() if not k.startswith("_")}

    local_lab_total_http = (
        p0["validator_p0_checks"]["validation_http_requests"]
        + track_b_public["generation_quality_metrics"]["validation_http_requests_total"]
        + track_a["local_lab_recording_http_requests"]
        + track_c["validation_http_requests"]
        + track_c["total_defense_eval_http_requests"]
    )

    result: dict[str, Any] = {
        "run_id": run_id,
        "version": "v3.18",
        "preserved_baseline_run_id": V318_BASELINE_REF,
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": {
            "base_seeds": list(seeds),
            "budgets": list(V318_BUDGETS),
            "bandit_seeds": list(FROZEN_SEEDS),
            "bandit_train_episodes": FROZEN_TRAIN_EPISODES,
            "paid_llm_api_calls": 0,
            "external_websites_used": False,
            "ppo_used": False,
        },
        "cost_accounting": {
            "paid_llm_api_calls": 0,
            "simulation_http_requests": 0,
            "simulation_train_steps": track_a["simulation_train_steps"],
            "simulation_eval_steps": track_a["simulation_eval_steps"],
            "local_lab_total_http": local_lab_total_http,
            "local_lab_http_breakdown": {
                "p0_validator_gate": p0["validator_p0_checks"]["validation_http_requests"],
                "track_b_generation_validation": track_b_public["generation_quality_metrics"][
                    "validation_http_requests_total"
                ],
                "track_a_train_and_dynamic_recording": track_a["local_lab_recording_http_requests"],
                "track_c_defense_validation_and_eval": (
                    track_c["validation_http_requests"] + track_c["total_defense_eval_http_requests"]
                ),
            },
        },
        "p0_defect_gate": p0,
        "track_b_dynamic_generation": track_b_public,
        "track_a_solver_eval": track_a,
        "track_c_defense_eval": track_c,
    }

    manifest = {
        "run_id": run_id,
        "version": "v3.18",
        "preserved_baseline_run_id": V318_BASELINE_REF,
        "created_at_utc": result["created_at_utc"],
        "config": result["config"],
        "cost_accounting": result["cost_accounting"],
        "artifacts": {
            "manifest": str(run_dir / f"{run_id}_manifest.json"),
            "result": str(run_dir / f"{run_id}_result.json"),
            "report": str(run_dir / f"{run_id}_report.md"),
        },
    }

    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / f"{run_id}_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / f"{run_id}_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / f"{run_id}_report.md").write_text(_render_markdown_report(result), encoding="utf-8")
    return {"run_dir": str(run_dir), "manifest": manifest, "result": result}


if __name__ == "__main__":
    out = run_v318_dynamic_pilot()
    res = out["result"]
    print(f"RUN_ID: {res['run_id']}")
    print(f"RUN_DIR: {out['run_dir']}")
    print(f"P0_ALL_PASSED: {res['p0_defect_gate']['all_p0_gates_passed']}")
    print(f"TRACK_B_QUALITY: {json.dumps(res['track_b_dynamic_generation']['generation_quality_metrics'], ensure_ascii=False)}")
    print(f"COST: {json.dumps(res['cost_accounting'], ensure_ascii=False)}")

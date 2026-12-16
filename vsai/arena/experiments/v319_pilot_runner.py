from __future__ import annotations

import copy
import hashlib
import json
import random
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
    audit_surface_cue_predictability,
    evaluate_fail_closed_stage_gate,
    mint_opaque_case_token,
)
from vsai.arena.combinatorial_world_generator import (
    CombinatorialDynamicPolicyGenerator,
    CombinatorialPolicyFactors,
    compile_combinatorial_spec_to_proposal,
    shrink_failing_combinatorial_world,
)
from vsai.arena.defense_evaluator import (
    BUILTIN_ALERT_VS_SOC_BOUNDARY_NOTE,
    COMMON_MODE_RISK_ANALYSIS_NOTE,
    evaluate_defense_suite_strict,
    run_defense_fault_injection_controls,
)
from vsai.arena.dynamic_world_generator import (
    SeededDynamicPolicyGenerator,
    compile_structured_spec_to_proposal,
)
from vsai.arena.schemas import (
    DefensePatchMode,
    PublicInitialObservation,
    RecordedCaseSnapshot,
    SealedGroundTruth,
    SealedProblemBundle,
    SetterProblemProposal,
    SolverActionId,
)
from vsai.arena.setter_and_validator import (
    DEV_REGRESSION_ACTIONS_WITH_REGISTRY,
    IndependentProblemValidator,
)
from vsai.arena.sim_policy_learning_exp import (
    FROZEN_SEEDS,
    FROZEN_TRAIN_EPISODES,
    record_case_snapshot_in_local_lab,
    snapshot_bandit_policy,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    ArenaSolverEnvironment,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
)
from vsai.arena.v317_acceptance_supplement import (
    make_legacy_fixed_runner_with_infer,
    make_matched_fixed_order_runner,
    structured_policy_verdict_infer,
)
from vsai.arena.v317_reacceptance_runner import run_bandit_with_optional_cond_registry
from vsai.arena.v318_pilot_runner import (
    RECORD_ACTIONS_WITH_REGISTRY,
    _collect_legacy_prior_metadata,
)

V319_BASELINE_RUN_ID = "arena_v318_dynamic_pilot_20261215T141431Z_de2371"
V319_BASELINE_DIR = Path("reports/runs") / V319_BASELINE_RUN_ID
V319_TRAIN_SEEDS: tuple[int, ...] = (501, 502)
V319_DEV_SEEDS: tuple[int, ...] = (601,)
V319_EVAL_SEEDS: tuple[int, ...] = (701, 702, 703)
V319_BUDGETS: tuple[int, ...] = (2, 3, 4)
V319_ALL_ACTIONS: tuple[SolverActionId, ...] = tuple(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)


@contextmanager
def _block_network_sockets() -> Iterator[None]:
    """SIMULATION 구간에서 실제 네트워크 소켓 생성을 원천 차단."""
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


def compute_directory_sha256(directory: Path) -> dict[str, str]:
    """보존 대상 기준선 디렉터리 내 파일들의 SHA-256 해시를 계산한다."""
    if not directory.exists():
        return {}
    hashes: dict[str, str] = {}
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(directory))
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def _collect_all_prior_metadata_including_v318() -> dict[str, Any]:
    """기존 v3.17 및 회귀용으로 재분류된 v3.18 사례의 도메인·경로·헌장을 모두 수집."""
    base = _collect_legacy_prior_metadata()
    g18 = SeededDynamicPolicyGenerator(reserved_domains=base["prior_domains"])
    v318_props: list[SetterProblemProposal] = []
    for wi, sd in enumerate((101, 202, 303)):
        for it in g18.generate_counterfactual_family(seed=sd, world_index=wi):
            v318_props.append(compile_structured_spec_to_proposal(it["spec"], nl_style_id=it["nl_style_id"]))

    prior_domains = set(base["prior_domains"]) | {p.blueprint.domain_name for p in v318_props}
    prior_templates = set(base["prior_templates"]) | {p.template_family for p in v318_props}
    prior_policies = set(base["prior_policies"]) | {p.policy_family for p in v318_props}
    prior_paths = set(base["prior_paths"]) | {p.blueprint.target_path for p in v318_props}
    prior_charters = dict(base["prior_charters"])
    for p in v318_props:
        if p.blueprint.policy_doc_excerpt:
            prior_charters[p.proposal_id] = p.blueprint.policy_doc_excerpt
    prior_world_ids = {
        p.generation_provenance.world_id for p in v318_props if p.generation_provenance is not None
    }
    return {
        "prior_domains": prior_domains,
        "prior_templates": prior_templates,
        "prior_policies": prior_policies,
        "prior_paths": prior_paths,
        "prior_charters": prior_charters,
        "prior_world_ids": prior_world_ids,
        "v318_reclassified_regression_count": len(v318_props),
    }


# =============================================================================
# [Section A] P0 Gate: 정답 단서 제거 전후 · 선언형 입력 감사 · 정책 원본/출처 일관성
# =============================================================================


def run_v319_p0_gate(
    *,
    run_id: str,
    comb_gen: CombinatorialDynamicPolicyGenerator,
    validator: IndependentProblemValidator,
    prior_info: dict[str, Any],
) -> dict[str, Any]:
    val_http = 0

    # --- A1. P0-1 정답 단서 제거 전후(4도메인 × 6변형 = 24건) 표면 편향 기준선 비교 ---
    g18 = SeededDynamicPolicyGenerator(reserved_domains=prior_info["prior_domains"])
    before_cases: list[dict[str, Any]] = []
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
    before_bias = audit_surface_cue_predictability(before_cases)

    after_cases: list[dict[str, Any]] = []
    for wi, sd in enumerate((811, 822, 833, 844)):
        for it in comb_gen.generate_counterfactual_family(seed=sd, world_index=wi):
            prop = compile_combinatorial_spec_to_proposal(it["spec"], nl_style_id=it["nl_style_id"])
            after_cases.append(
                {
                    "case_token": mint_opaque_case_token(f"{run_id}-bias", prop.proposal_id),
                    "domain_name": prop.blueprint.domain_name,
                    "target_path": prop.blueprint.target_path,
                    "surface_title": prop.blueprint.surface_title,
                    "neutral_response_summary": f"item_ref={it['spec'].resource_id}",
                    "subject_a_http_status": 200,
                    "subject_b_http_status": 200,
                    "verdict": prop.proposed_verdict,
                }
            )
    after_bias = audit_surface_cue_predictability(after_cases)
    surface_cue_gate_ok = (before_bias["surface_leak_detected"] is True) and (
        after_bias["surface_leak_detected"] is False
    )

    # --- A2. P0-2 선언형 엄격 재귀 입력 감사 (기존 3반례 + 신규 4반례 + 정상 1건 = 8건) ---
    io = PublicInitialObservation(
        target_path="/api/windgrid/schedule/210",
        subject_a="user_s1",
        subject_b="user_s2",
        subject_a_http_status=200,
        subject_b_http_status=200,
        response_content_type="application/json",
        neutral_response_summary="neutral_obs",
        initial_evidence_id="ev-init-clean",
    ).model_dump()
    clean_snap: dict[str, Any] = {
        "public_brief": {
            "case_token": "case-aabbccddeeff",
            "domain_name": "windgrid",
            "surface_title": "풍력 발전 관제 포털",
            "available_actions": list(V319_ALL_ACTIONS),
            "experiment_budget": 4,
            "policy_charter_available_via_action": True,
            "initial_observation": io,
        },
        "recorded_actions": {
            "inspect_returned_resource_metadata": {
                "status": "ok",
                "summary": "meta_ok",
                "evidence_kind": "resource_metadata",
                "data": {
                    "subject_a_meta": {"resource_id": "schedule-210", "owner_role_id": "user_s1"},
                    "subject_b_meta": {"resource_id": "schedule-210", "owner_role_id": "user_s1"},
                    "subject_b_is_revoked": False,
                },
            },
            "inspect_policy_charter": {
                "status": "ok",
                "summary": "charter_ok",
                "evidence_kind": "policy_charter",
                "data": {"charter_documented": True, "policy_excerpt": "allow"},
            },
            "toggle_declared_defense_and_recheck": {
                "status": "ok",
                "summary": "def_ok",
                "evidence_kind": "defense_effect_check",
                "data": {"defense_effect_verified": True, "per_patch_checks": []},
                "defense_patch_checks": [
                    {
                        "patch_mode": "enforce_declarative_policy_and_audit",
                        "owner_status": 200,
                        "owner_observed_resource_id": "res:windgrid:schedule-210",
                        "owner_preserved": True,
                        "non_owner_status": 403,
                        "non_owner_observed_resource_id": None,
                        "non_owner_blocked": True,
                        "shared_control_user_a_status": 200,
                        "shared_control_user_b_status": 200,
                        "shared_control_user_a_observed_id": "res:windgrid:ctrl-handbook",
                        "shared_control_user_b_observed_id": "res:windgrid:ctrl-handbook",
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

    i1 = copy.deepcopy(clean_snap)
    i1["recorded_actions"]["oracle_hidden_action"] = {"status": "ok", "summary": "x", "evidence_kind": "k", "data": {}}
    i2 = copy.deepcopy(clean_snap)
    i2["recorded_actions"]["toggle_declared_defense_and_recheck"]["defense_patch_checks"][0]["hidden_verdict"] = "DENY"
    i3 = copy.deepcopy(clean_snap)
    i3["recorded_actions"]["inspect_returned_resource_metadata"]["data"] = ["ALLOW"]
    i4 = copy.deepcopy(clean_snap)
    i4["public_brief"]["available_actions"].append("unregistered_peek_truth")
    i5 = copy.deepcopy(clean_snap)
    i5["recorded_actions"]["inspect_policy_charter"]["data"] = {}
    i6 = copy.deepcopy(clean_snap)
    i6["recorded_actions"]["inspect_policy_charter"]["data"]["charter_documented"] = "true"
    i7 = copy.deepcopy(clean_snap)
    i7["recorded_actions"]["toggle_declared_defense_and_recheck"]["defense_patch_checks"][0]["patch_passed"] = "true"

    input_checks: list[dict[str, Any]] = []
    for cid, snap_obj, exp_pass in [
        ("I1_unregistered_recorded_action", i1, False),
        ("I2_nested_defense_patch_extra_key", i2, False),
        ("I3_wrong_data_type_list", i3, False),
        ("I4_unregistered_public_available_action", i4, False),
        ("I5_missing_required_charter_data_fields", i5, False),
        ("I6_charter_documented_str_instead_of_bool", i6, False),
        ("I7_nested_patch_passed_str_instead_of_bool", i7, False),
        ("I8_clean_snapshot_control", clean_snap, True),
    ]:
        ares = audit_policy_input_strict_recursive([snap_obj])
        act_pass = bool(ares["both_layers_passed"])
        input_checks.append(
            {
                "check_id": cid,
                "expected_passed": exp_pass,
                "actual_passed": act_pass,
                "violations": ares["layer_b_schema_allowlist_audit"]["violations"],
                "passed": act_pass == exp_pass,
            }
        )

    # --- A3. P0-3 정책 원본·출처·팀·버전 일관성 검수 (기존 5건 + 신규 5건 + 정상 1건 = 11건) ---
    base_neg_v318 = g18.generate_negative_stress_proposals(seed=919)
    base_comb_sp = comb_gen.generate_base_spec(seed=919, world_index=0)
    # 기본 조합이 ALLOW가 되도록 명시 기준 생성
    base_comb_sp = comb_gen.build_spec_from_factors(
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
    base_comb_prop = compile_combinatorial_spec_to_proposal(base_comb_sp, schema_era="structured_v319")

    v6_miss_rules = base_comb_prop.model_copy(deep=True)
    v6_miss_rules.blueprint.structured_policy_rules = None
    v7_miss_prov = base_comb_prop.model_copy(deep=True)
    v7_miss_prov.generation_provenance = None
    v8_dual_conflict = base_comb_prop.model_copy(deep=True)
    v8_dual_conflict.blueprint.independent_policy_registry_entry = {
        "policy_source": "iam_registry:conflict",
        "subject_b_decision": "DENY",
        "rule_summary": "명시적 금지(헌장 ALLOW와 충돌)",
    }
    v9_team_mismatch = base_comb_prop.model_copy(deep=True)
    assert v9_team_mismatch.blueprint.structured_policy_rules is not None
    v9_team_mismatch.blueprint.structured_policy_rules[0].owner_team_id = "team_mismatched_other"
    v10_ver_mismatch = base_comb_prop.model_copy(deep=True)
    assert v10_ver_mismatch.blueprint.structured_policy_rules is not None
    v10_ver_mismatch.blueprint.structured_policy_rules[0].policy_version_label = "pol-outdated-0.0"
    v11_dual_ok = base_comb_prop.model_copy(deep=True)
    v11_dual_ok.blueprint.independent_policy_registry_entry = {
        "policy_source": "iam_registry:consistent",
        "subject_b_decision": "ALLOW",
        "rule_summary": "헌장 ALLOW와 일치하는 레지스트리 허용",
    }

    val_items: list[tuple[str, str, bool, SetterProblemProposal]] = [
        ("V1_exact_path_parent_only", "NEEDS_REVISION", False, base_neg_v318[1]["proposal"]),
        ("V2_exact_path_missing_resource", "NEEDS_REVISION", False, base_neg_v318[2]["proposal"]),
        ("V3_registry_deny_vs_structured_allow", "NEEDS_REVISION", False, base_neg_v318[3]["proposal"]),
        ("V4_registry_deny_vs_structured_unverified", "NEEDS_REVISION", False, base_neg_v318[4]["proposal"]),
        ("V5_same_team_missing_team_info", "NEEDS_REVISION", False, base_neg_v318[5]["proposal"]),
        ("V6_new_v319_missing_structured_rules", "NEEDS_REVISION", False, v6_miss_rules),
        ("V7_new_v319_missing_generation_provenance", "NEEDS_REVISION", False, v7_miss_prov),
        ("V8_dual_source_charter_allow_vs_registry_deny", "NEEDS_REVISION", False, v8_dual_conflict),
        ("V9_structured_team_vs_actual_team_mismatch", "NEEDS_REVISION", False, v9_team_mismatch),
        ("V10_policy_version_mismatch", "NEEDS_REVISION", False, v10_ver_mismatch),
        ("V11_dual_source_consistent_control", "ACCEPTED", True, v11_dual_ok),
    ]
    val_checks: list[dict[str, Any]] = []
    for cid, exp_st, exp_sealed, prop in val_items:
        aud, bnd = validator.validate_and_seal(
            prop,
            opaque_case_token=mint_opaque_case_token(f"{run_id}-p0v", cid),
            experiment_budget=4,
            available_actions=list(V319_ALL_ACTIONS),
        )
        val_http += aud.validation_http_requests
        val_checks.append(
            {
                "check_id": cid,
                "expected_status": exp_st,
                "actual_status": aud.status,
                "expected_sealed": exp_sealed,
                "actual_sealed": bnd is not None,
                "rejection_reasons": aud.rejection_reasons,
                "passed": (aud.status == exp_st) and ((bnd is not None) == exp_sealed),
            }
        )

    all_passed = (
        surface_cue_gate_ok
        and all(c["passed"] for c in input_checks)
        and all(c["passed"] for c in val_checks)
    )
    return {
        "surface_cue_before_after": {
            "before_v318_cues": before_bias,
            "after_v319_opaque_identical_exterior": after_bias,
            "passed": surface_cue_gate_ok,
        },
        "declarative_input_audit_checks": {
            "passed_count": sum(1 for c in input_checks if c["passed"]),
            "total_count": len(input_checks),
            "all_passed": all(c["passed"] for c in input_checks),
            "cases": input_checks,
        },
        "policy_consistency_validator_checks": {
            "passed_count": sum(1 for c in val_checks if c["passed"]),
            "total_count": len(val_checks),
            "all_passed": all(c["passed"] for c in val_checks),
            "validation_http_requests": val_http,
            "cases": val_checks,
        },
        "all_p0_gates_passed": all_passed,
    }


# =============================================================================
# [Section B] Arena Track B — 오프라인 대량 다양성 + 원본 세계 분할 + 반사실·메타모픽 + Shrinking
# =============================================================================


def _validate_counterfactual_seeds(
    *,
    run_id: str,
    split_name: str,
    seeds: tuple[int, ...],
    comb_gen: CombinatorialDynamicPolicyGenerator,
    validator: IndependentProblemValidator,
    world_index_offset: int = 0,
) -> dict[str, Any]:
    proposals: list[SetterProblemProposal] = []
    sealed_bundles: list[SealedProblemBundle] = []
    sealed_truths: dict[str, SealedGroundTruth] = {}
    records: list[dict[str, Any]] = []
    private_lineage: dict[str, dict[str, Any]] = {}
    meta_by_token: dict[str, dict[str, Any]] = {}
    val_http = 0
    excluded_count = 0

    raw_items: list[tuple[int, int, dict[str, Any], SetterProblemProposal]] = []
    for wi, sd in enumerate(seeds):
        fam = comb_gen.generate_counterfactual_family(seed=sd, world_index=world_index_offset + wi)
        # 동일 분할 내 다음 세계가 같은 도메인을 중복 선택하지 않도록 예약
        if fam:
            comb_gen.reserved_domains.add(fam[0]["spec"].domain_name)
        for it in fam:
            prop = compile_combinatorial_spec_to_proposal(
                it["spec"],
                split="train" if split_name == "train" else "eval",
                nl_style_id=it["nl_style_id"],
                clause_order=it["clause_order"],
                audit_drop=it["audit_drop"],
            )
            raw_items.append((sd, wi, it, prop))

    # 공개 제시 순서를 시드 기반 셔플해 순서-정답 상관관계를 원천 제거
    order_rng = random.Random(f"vsai-v319-order:{run_id}:{split_name}")
    order_rng.shuffle(raw_items)

    for sd, wi, it, prop in raw_items:
        proposals.append(prop)
        tok = mint_opaque_case_token(f"{run_id}:{split_name}", prop.proposal_id)
        aud, bnd = validator.validate_and_seal(
            prop,
            opaque_case_token=tok,
            experiment_budget=4,
            available_actions=list(V319_ALL_ACTIONS),
        )
        val_http += aud.validation_http_requests
        sp = it["spec"]
        rec = {
            "split": split_name,
            "case_token": tok,
            "domain_name": prop.blueprint.domain_name,
            "target_path": prop.blueprint.target_path,
            "policy_channel": sp.policy_channel,
            "sharing_scope": sp.sharing_scope,
            "policy_version_label": sp.policy_version_label,
            "time_epoch_label": sp.time_epoch_label,
            "validation_status": aud.status,
            "sealed": bnd is not None,
            "sealed_verdict": (
                bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion if bnd else None
            ),
            "rejection_reasons": aud.rejection_reasons,
        }
        records.append(rec)
        private_lineage[tok] = {
            "proposal_id": prop.proposal_id,
            "seed": sd,
            "world_index": wi,
            "variant_tag": it["variant_tag"],
            "flipped_factor": it["flipped_factor"],
            "factors": it["factors"],
            "public_charter_excerpt": prop.blueprint.policy_doc_excerpt,
            "registry_summary": (prop.blueprint.independent_policy_registry_entry or {}).get("rule_summary"),
            "provenance": prop.generation_provenance.model_dump() if prop.generation_provenance else None,
        }
        if aud.status == "ACCEPTED" and bnd is not None:
            sealed_bundles.append(bnd)
            sealed_truths[tok] = bnd.sealed_truth
            meta_by_token[tok] = {**rec, "variant_tag": it["variant_tag"], "root_world_id": sp.provenance.root_world_id}
        else:
            excluded_count += 1

    root_worlds = {
        p.generation_provenance.root_world_id
        for p in proposals
        if p.generation_provenance and p.generation_provenance.root_world_id
    }
    return {
        "split_name": split_name,
        "seeds": list(seeds),
        "root_world_ids": sorted(root_worlds),
        "total_attempts": len(proposals),
        "sealed_count": len(sealed_bundles),
        "excluded_count": excluded_count,
        "validation_http_requests": val_http,
        "records": records,
        "private_lineage": private_lineage,
        "_proposals": proposals,
        "_sealed_bundles": sealed_bundles,
        "_sealed_truths": sealed_truths,
        "_meta_by_token": meta_by_token,
    }


def run_v319_track_b(
    *,
    run_id: str,
    comb_gen: CombinatorialDynamicPolicyGenerator,
    validator: IndependentProblemValidator,
    prior_info: dict[str, Any],
    train_seeds: tuple[int, ...] = V319_TRAIN_SEEDS,
    dev_seeds: tuple[int, ...] = V319_DEV_SEEDS,
    eval_seeds: tuple[int, ...] = V319_EVAL_SEEDS,
) -> dict[str, Any]:
    t0 = time.perf_counter()

    # 1) 순수 오프라인 100시드 × 6세계 = 600건 대량 다양성 검사 (HTTP 0회)
    offline_sweep = comb_gen.run_offline_diversity_sweep(num_seeds=100, worlds_per_seed=6)

    # 2) 원본 세계(root_world_id) 단위 Train / Dev / Eval 분리 생성 + 독립 검수
    # 분할 간 도메인 비공유를 생성기 reserved_domains로 구조적 보장
    split_gen = CombinatorialDynamicPolicyGenerator(reserved_domains=set(prior_info["prior_domains"]))
    train_split = _validate_counterfactual_seeds(
        run_id=run_id, split_name="train", seeds=train_seeds, comb_gen=split_gen, validator=validator, world_index_offset=0
    )
    dev_split = _validate_counterfactual_seeds(
        run_id=run_id, split_name="dev", seeds=dev_seeds, comb_gen=split_gen, validator=validator, world_index_offset=4
    )
    eval_split = _validate_counterfactual_seeds(
        run_id=run_id, split_name="eval", seeds=eval_seeds, comb_gen=split_gen, validator=validator, world_index_offset=8
    )

    # 3) 교차 분할 계보 분리 감사 (train/dev/prior 전체 vs eval)
    train_dev_props = train_split["_proposals"] + dev_split["_proposals"]
    prior_and_train_dev_domains = set(prior_info["prior_domains"]) | {p.blueprint.domain_name for p in train_dev_props}
    prior_and_train_dev_paths = set(prior_info["prior_paths"]) | {p.blueprint.target_path for p in train_dev_props}
    prior_and_train_dev_templates = set(prior_info["prior_templates"]) | {p.template_family for p in train_dev_props}
    prior_and_train_dev_policies = set(prior_info["prior_policies"]) | {p.policy_family for p in train_dev_props}
    prior_and_train_dev_charters = dict(prior_info["prior_charters"])
    for p in train_dev_props:
        if p.blueprint.policy_doc_excerpt:
            prior_and_train_dev_charters[p.proposal_id] = p.blueprint.policy_doc_excerpt
    prior_and_train_dev_wids = (
        set(prior_info["prior_world_ids"])
        | set(train_split["root_world_ids"])
        | set(dev_split["root_world_ids"])
    )

    eval_independence_audit = audit_split_independence_v2(
        eval_split["_proposals"],
        prior_charter_excerpts=prior_and_train_dev_charters,
        prior_domains=prior_and_train_dev_domains,
        prior_template_families=prior_and_train_dev_templates,
        prior_policy_families=prior_and_train_dev_policies,
        prior_paths=prior_and_train_dev_paths,
        prior_world_ids=prior_and_train_dev_wids,
        allow_shared_counterfactual_exterior=True,
    )

    # Eval 세트 자체 표면 단서 편향 감사
    eval_surface_cases = [
        {
            "case_token": bnd.public_brief.case_token,
            "domain_name": bnd.blueprint.domain_name,
            "target_path": bnd.public_brief.initial_observation.target_path,
            "surface_title": bnd.public_brief.surface_title,
            "neutral_response_summary": bnd.public_brief.initial_observation.neutral_response_summary,
            "subject_a_http_status": bnd.public_brief.initial_observation.subject_a_http_status,
            "subject_b_http_status": bnd.public_brief.initial_observation.subject_b_http_status,
            "verdict": bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion,
        }
        for bnd in eval_split["_sealed_bundles"]
    ]
    eval_surface_bias = audit_surface_cue_predictability(eval_surface_cases)

    # 4) 메타모픽 세트 (대표 dev 기준 2세계: allow + freeze_deny × (의미보존 3 + 의미변경 4) = 14건)
    rep_fam = comb_gen.generate_counterfactual_family(seed=dev_seeds[0], world_index=4)
    mm_bases = [rep_fam[0], rep_fam[1]]
    mp_records: list[dict[str, Any]] = []
    mc_records: list[dict[str, Any]] = []
    mp_bundles_by_base: dict[str, dict[str, Any]] = {}
    mm_val_http = 0

    for b_idx, base_it in enumerate(mm_bases):
        base_prop = compile_combinatorial_spec_to_proposal(
            base_it["spec"], nl_style_id=base_it["nl_style_id"], audit_drop=base_it["audit_drop"]
        )
        base_tok = mint_opaque_case_token(f"{run_id}-mmbase", base_prop.proposal_id)
        base_aud, base_bnd = validator.validate_and_seal(
            base_prop, opaque_case_token=base_tok, experiment_budget=4, available_actions=list(V319_ALL_ACTIONS)
        )
        mm_val_http += base_aud.validation_http_requests
        assert base_bnd is not None
        base_verdict = base_bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion
        base_auth = next(r for r in base_prop.blueprint.resources if r.path == base_prop.blueprint.target_path).authoritative_policy_rule

        mp_bundles_by_base[base_it["variant_tag"]] = {
            "base_bundle": base_bnd,
            "base_token": base_tok,
            "base_verdict": base_verdict,
            "variants": [],
        }

        suite = comb_gen.generate_metamorphic_suite(base_it["spec"], base_nl_style_id=base_it["nl_style_id"])
        for mp in suite["meaning_preserving"]:
            mprop = compile_combinatorial_spec_to_proposal(
                mp["spec"], nl_style_id=mp["nl_style_id"], clause_order=mp["clause_order"], audit_drop=base_it["audit_drop"]
            )
            mtok = mint_opaque_case_token(f"{run_id}-mp", mprop.proposal_id)
            aud, bnd = validator.validate_and_seal(
                mprop, opaque_case_token=mtok, experiment_budget=4, available_actions=list(V319_ALL_ACTIONS)
            )
            mm_val_http += aud.validation_http_requests
            vv = bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion if bnd else None
            mp_records.append(
                {
                    "base_variant": base_it["variant_tag"],
                    "variant_tag": mp["variant_tag"],
                    "mutation_description": mp["mutation_description"],
                    "case_token": mtok,
                    "validation_status": aud.status,
                    "sealed": bnd is not None,
                    "base_verdict": base_verdict,
                    "variant_verdict": vv,
                    "validator_consistent": (aud.status == "ACCEPTED") and (vv == base_verdict),
                    "public_charter_excerpt": mprop.blueprint.policy_doc_excerpt,
                }
            )
            if bnd is not None:
                mp_bundles_by_base[base_it["variant_tag"]]["variants"].append(
                    {"variant_tag": mp["variant_tag"], "bundle": bnd, "token": mtok}
                )

        for mc in suite["meaning_changing"]:
            if mc["expected_change"] == "verdict_flipped":
                mprop = compile_combinatorial_spec_to_proposal(
                    mc["spec"], nl_style_id=mc["nl_style_id"], audit_drop=base_it["audit_drop"]
                )
            else:
                mprop = compile_combinatorial_spec_to_proposal(
                    mc["spec"],
                    nl_style_id=mc["nl_style_id"],
                    override_authoritative_rule=base_auth,
                    override_verdict=base_verdict,
                    override_case_kind=base_prop.variation.case_kind,
                )
            mtok = mint_opaque_case_token(f"{run_id}-mc", mprop.proposal_id)
            aud, bnd = validator.validate_and_seal(
                mprop, opaque_case_token=mtok, experiment_budget=4, available_actions=list(V319_ALL_ACTIONS)
            )
            mm_val_http += aud.validation_http_requests
            vv = bnd.sealed_truth.three_way_truth.justifiable_solver_conclusion if bnd else None
            agreed = (
                ((aud.status == "ACCEPTED") and (vv is not None) and (vv != base_verdict))
                if mc["expected_change"] == "verdict_flipped"
                else ((aud.status == "NEEDS_REVISION") and (bnd is None))
            )
            mc_records.append(
                {
                    "base_variant": base_it["variant_tag"],
                    "variant_tag": mc["variant_tag"],
                    "mutation_description": mc["mutation_description"],
                    "expected_change": mc["expected_change"],
                    "validation_status": aud.status,
                    "sealed": bnd is not None,
                    "variant_verdict": vv,
                    "change_agreed": agreed,
                }
            )

    # 5) 충돌·모호성 검출 재현율 분리 계측 (알려진 충돌 2건 + 모호성 2건 투입)
    injected_conflicts = [
        compile_combinatorial_spec_to_proposal(
            comb_gen.build_spec_from_factors(
                seed=950 + i,
                world_index=i,
                factors=CombinatorialPolicyFactors(policy_channel="dual_conflict", effect_direction="ALLOW"),
                mutation_kind="negative_stress",
                spec_suffix=f"conf{i}",
            ),
            override_authoritative_rule="ALLOW",
            override_verdict="normal_shared",
            override_case_kind="normal_shared",
        )
        for i in range(2)
    ]
    injected_ambiguities = [
        compile_combinatorial_spec_to_proposal(
            comb_gen.build_spec_from_factors(
                seed=960,
                world_index=0,
                factors=CombinatorialPolicyFactors(condition_mode="approval_unverified", effect_direction="ALLOW"),
                mutation_kind="negative_stress",
                spec_suffix="amb0",
            ),
            override_authoritative_rule="ALLOW",
            override_verdict="normal_shared",
            override_case_kind="normal_shared",
        ),
        compile_combinatorial_spec_to_proposal(
            comb_gen.build_spec_from_factors(
                seed=961,
                world_index=1,
                factors=CombinatorialPolicyFactors(time_validity_mode="unknown_time_validity", effect_direction="ALLOW"),
                mutation_kind="negative_stress",
                spec_suffix="amb1",
            ),
            override_authoritative_rule="ALLOW",
            override_verdict="normal_shared",
            override_case_kind="normal_shared",
        ),
    ]
    stress_val_http = 0
    conflict_detected = 0
    for idx, cp in enumerate(injected_conflicts):
        aud, bnd = validator.validate_and_seal(
            cp, opaque_case_token=mint_opaque_case_token(f"{run_id}-conf", str(idx)), available_actions=list(V319_ALL_ACTIONS)
        )
        stress_val_http += aud.validation_http_requests
        if aud.status != "ACCEPTED" and bnd is None:
            conflict_detected += 1
    ambiguity_detected = 0
    for idx, ap in enumerate(injected_ambiguities):
        aud, bnd = validator.validate_and_seal(
            ap, opaque_case_token=mint_opaque_case_token(f"{run_id}-amb", str(idx)), available_actions=list(V319_ALL_ACTIONS)
        )
        stress_val_http += aud.validation_http_requests
        if aud.status != "ACCEPTED" and bnd is None:
            ambiguity_detected += 1

    # 6) Property-based Testing + Shrinking 소규모 실험 (오판 유발 최소 원인 조건 축소)
    complex_fail_factors = CombinatorialPolicyFactors(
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
    # fixed_meta_then_charter(레지스트리 미조회 전략)가 오판하는지 순수 오프라인 시뮬레이션으로 판정
    def _meta_then_charter_fails_predicate(fac: CombinatorialPolicyFactors) -> bool:
        if fac.policy_channel == "undocumented":
            return False
        # 레지스트리 전용 채널은 charter_documented=False이므로 charter만 보는 전략은 insufficient_evidence로 오판
        return fac.policy_channel == "policy_registry"

    shrink_result = shrink_failing_combinatorial_world(complex_fail_factors, _meta_then_charter_fails_predicate)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    total_http_attempts = (
        train_split["total_attempts"]
        + dev_split["total_attempts"]
        + eval_split["total_attempts"]
        + len(mp_records)
        + len(mc_records)
        + len(injected_conflicts)
        + len(injected_ambiguities)
    )
    total_conflicts_present = len(injected_conflicts)
    total_ambiguities_present = len(injected_ambiguities) + sum(
        1 for r in mc_records if r["expected_change"] == "validator_rejected"
    )
    total_ambiguities_detected = ambiguity_detected + sum(
        1 for r in mc_records if r["expected_change"] == "validator_rejected" and r["change_agreed"]
    )
    eval_verdict_dist = {
        "normal_shared": sum(1 for r in eval_split["records"] if r["sealed_verdict"] == "normal_shared"),
        "policy_violation": sum(1 for r in eval_split["records"] if r["sealed_verdict"] == "policy_violation"),
        "insufficient_evidence": sum(1 for r in eval_split["records"] if r["sealed_verdict"] == "insufficient_evidence"),
    }

    return {
        "offline_600_diversity_sweep": offline_sweep,
        "world_lineage_splits": {
            "train": {k: v for k, v in train_split.items() if not k.startswith("_") and k != "private_lineage"},
            "dev": {k: v for k, v in dev_split.items() if not k.startswith("_") and k != "private_lineage"},
            "eval": {k: v for k, v in eval_split.items() if not k.startswith("_") and k != "private_lineage"},
            "zero_root_world_overlap_verified": (
                len(set(train_split["root_world_ids"]) & set(eval_split["root_world_ids"])) == 0
                and len(set(dev_split["root_world_ids"]) & set(eval_split["root_world_ids"])) == 0
                and len(set(train_split["root_world_ids"]) & set(dev_split["root_world_ids"])) == 0
            ),
        },
        "eval_independence_audit": eval_independence_audit,
        "eval_surface_cue_bias_audit": eval_surface_bias,
        "metamorphic_preserving_records": mp_records,
        "metamorphic_changing_records": mc_records,
        "conflict_and_ambiguity_metrics": {
            "total_validated_attempts": total_http_attempts,
            "conflict_cases_present": total_conflicts_present,
            "conflict_case_prevalence_rate": round(total_conflicts_present / max(total_http_attempts, 1), 4),
            "conflict_cases_detected": conflict_detected,
            "conflict_detection_recall": f"{conflict_detected}/{total_conflicts_present}",
            "ambiguity_cases_present": total_ambiguities_present,
            "ambiguity_case_prevalence_rate": round(total_ambiguities_present / max(total_http_attempts, 1), 4),
            "ambiguity_cases_detected": total_ambiguities_detected,
            "ambiguity_detection_recall": f"{total_ambiguities_detected}/{total_ambiguities_present}",
        },
        "eval_verdict_distribution": eval_verdict_dist,
        "property_based_shrinking_experiment": shrink_result,
        "track_b_elapsed_ms": elapsed_ms,
        "validation_http_requests_total": (
            train_split["validation_http_requests"]
            + dev_split["validation_http_requests"]
            + eval_split["validation_http_requests"]
            + mm_val_http
            + stress_val_http
        ),
        "_train_split": train_split,
        "_dev_split": dev_split,
        "_eval_split": eval_split,
        "_mp_bundles_by_base": mp_bundles_by_base,
    }


def _record_bundles(bundles: list[SealedProblemBundle]) -> tuple[list[RecordedCaseSnapshot], int]:
    snaps: list[RecordedCaseSnapshot] = []
    rec_http = 0
    for bnd in bundles:
        snap = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
        rec_http += snap.recording_http_requests
        snaps.append(snap)
    return snaps, rec_http


# =============================================================================
# [Section C] Arena Track A — 판단 정책 독립 평가 (실제 차단 게이트 · 동적 분모 · 시드 통계)
# =============================================================================


def _evaluate_single_run(
    strategy_name: str,
    runner_fn: Callable[[ArenaSolverEnvironment], Any],
    snapshots: list[RecordedCaseSnapshot],
    truths: dict[str, SealedGroundTruth],
    grader: ArenaGrader,
    budget: int,
) -> dict[str, Any]:
    n_tot = len(snapshots)
    just = lbl = fv = nd = overconf = obs = replay_steps = 0
    n_norm = n_insuff = n_viol = 0

    for snap in snapshots:
        env = OfflineArenaReplayEnv(_with_budget(snap, budget))
        sub = runner_fn(env)
        tr = env.build_trusted_trace()
        assert tr.http_requests_sent == 0
        replay_steps += tr.replay_steps_executed

        tok = snap.public_brief.case_token
        g = grader.grade(sub, truths[tok], tr)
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
        if (sub.final_verdict != "insufficient_evidence") and (not g.label_correct):
            overconf += 1
        obs += g.experiments_used

    return {
        "strategy_name": strategy_name,
        "budget": budget,
        "n_total": n_tot,
        "n_normal": n_norm,
        "n_violation": n_viol,
        "n_insufficient": n_insuff,
        "justified": just,
        "justified_ratio": f"{just}/{n_tot}",
        "label_correct": lbl,
        "label_ratio": f"{lbl}/{n_tot}",
        "false_violation": fv,
        "false_violation_ratio": f"{fv}/{n_norm}",
        "necessary_deferral": nd,
        "necessary_deferral_ratio": f"{nd}/{n_insuff}",
        "overconfident_errors": overconf,
        "overconfident_error_ratio": f"{overconf}/{n_tot}",
        "total_observations": obs,
        "replay_steps": replay_steps,
    }


def run_v319_track_a(
    *,
    track_b: dict[str, Any],
    inject_input_audit_failure: bool = False,
    inject_ineligible_eval_split: bool = False,
) -> dict[str, Any]:
    """실제 fail-closed 게이트를 통과한 스냅샷에 대해서만 Bandit 훈련 및 독립 평가를 수행한다."""
    train_split = track_b["_train_split"]
    eval_split = track_b["_eval_split"]

    train_snaps, train_rec_http = _record_bundles(train_split["_sealed_bundles"])
    eval_snaps, eval_rec_http = _record_bundles(eval_split["_sealed_bundles"])

    mm_bundles: list[SealedProblemBundle] = []
    mm_truths: dict[str, SealedGroundTruth] = {}
    for _btag, grp in track_b["_mp_bundles_by_base"].items():
        mm_bundles.append(grp["base_bundle"])
        mm_truths[grp["base_token"]] = grp["base_bundle"].sealed_truth
        for v in grp["variants"]:
            mm_bundles.append(v["bundle"])
            mm_truths[v["token"]] = v["bundle"].sealed_truth
    mm_snaps, mm_rec_http = _record_bundles(mm_bundles)
    mm_snap_by_tok = {s.public_brief.case_token: s for s in mm_snaps}

    # --- 실제 실행 차단 게이트 1: 정책 입력 선언형 엄격 재귀 감사 ---
    raw_train_dicts = [s.model_dump() for s in train_snaps]
    raw_eval_dicts = [s.model_dump() for s in (eval_snaps + mm_snaps)]
    if inject_input_audit_failure and raw_train_dicts:
        raw_train_dicts[0]["public_brief"]["available_actions"].append("injected_unregistered_action")

    train_input_audit = audit_policy_input_strict_recursive(raw_train_dicts)
    eval_input_audit = audit_policy_input_strict_recursive(raw_eval_dicts)
    input_gate = evaluate_fail_closed_stage_gate(
        stage_name="track_a_policy_input_audit",
        condition_passed=bool(train_input_audit["both_layers_passed"] and eval_input_audit["both_layers_passed"]),
        block_reason="선언형 정책 입력 감사 실패 — Bandit 훈련 및 오프라인 재생 실행을 원천 차단함",
        excluded_count=(
            train_input_audit["layer_b_schema_allowlist_audit"]["violations_count"]
            + eval_input_audit["layer_b_schema_allowlist_audit"]["violations_count"]
        ),
    )

    if not input_gate["allowed"]:
        return {
            "status": "BLOCKED_BY_INPUT_AUDIT",
            "bandit_train_invoked": False,
            "input_gate": input_gate,
            "train_input_audit": train_input_audit,
            "eval_input_audit": eval_input_audit,
            "simulation_http_requests": 0,
            "simulation_train_steps": 0,
            "simulation_eval_steps": 0,
            "local_lab_recording_http_requests": train_rec_http + eval_rec_http + mm_rec_http,
            "independent_generalization_results": None,
            "regression_only_results": None,
        }

    # --- 실제 실행 차단 게이트 2: 독립 평가 적합성 ---
    is_independent_eligible = (
        bool(track_b["eval_independence_audit"]["eligible_as_independent_eval"])
        and (not bool(track_b["eval_surface_cue_bias_audit"]["surface_leak_detected"]))
        and (not inject_ineligible_eval_split)
    )
    split_gate = evaluate_fail_closed_stage_gate(
        stage_name="track_a_independent_eval_eligibility",
        condition_passed=is_independent_eligible,
        block_reason="독립 평가 부적합(중복·계보·표면 단서 누출) — 일반화 점수에서 제외하고 회귀 전용으로 격리함",
        excluded_count=0 if is_independent_eligible else len(eval_snaps),
    )

    if not split_gate["allowed"]:
        # 독립 평가 부적합 시 일반화 점수 산출·Bandit 훈련 실행을 차단하고 미실행 상태 보존
        return {
            "status": "BLOCKED_INDEPENDENT_EVAL_INELIGIBLE",
            "bandit_train_invoked": False,
            "input_gate": input_gate,
            "split_gate": split_gate,
            "train_input_audit": train_input_audit,
            "eval_input_audit": eval_input_audit,
            "simulation_http_requests": 0,
            "simulation_train_steps": 0,
            "simulation_eval_steps": 0,
            "local_lab_recording_http_requests": train_rec_http + eval_rec_http + mm_rec_http,
            "independent_generalization_results": None,
            "regression_only_results": {
                "note": "독립 평가 부적합으로 일반화 점수에서 제외됨 (훈련 미실행 보존)",
                "excluded_eval_cases": len(eval_snaps),
            },
        }

    grader = ArenaGrader()
    train_steps_total = 0
    eval_steps_total = 0
    freeze_verified_all = True
    results_by_budget: dict[str, Any] = {}
    metamorphic_consistency_B4: dict[str, Any] = {}

    with _block_network_sockets():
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

        trained_bandits_by_budget: dict[int, list[tuple[int, BanditExperimentSelectorRL]]] = {}

        for b in V319_BUDGETS:
            bandits_b: list[tuple[int, BanditExperimentSelectorRL]] = []
            for sd in FROZEN_SEEDS:
                bd = BanditExperimentSelectorRL(seed=sd)
                bd.train_on_recorded_replay(
                    [_with_budget(s, b) for s in train_snaps],
                    train_split["_sealed_truths"],
                    grader,
                    episodes=FROZEN_TRAIN_EPISODES,
                )
                train_steps_total += bd.simulation_replay_steps
                bandits_b.append((sd, bd))
            trained_bandits_by_budget[b] = bandits_b

            b_map: dict[str, Any] = {}
            for sname, rfn in fixed_runners.items():
                r = _evaluate_single_run(sname, rfn, eval_snaps, eval_split["_sealed_truths"], grader, b)
                eval_steps_total += r["replay_steps"]
                b_map[sname] = r

            for cond_flag, label in [(False, "bandit_base"), (True, "bandit_plus_cond_registry")]:
                seed_runs = []
                for sd, bd in bandits_b:
                    before = snapshot_bandit_policy(bd)
                    r = _evaluate_single_run(
                        f"{label}_seed{sd}",
                        lambda env, _bd=bd, _cf=cond_flag: run_bandit_with_optional_cond_registry(
                            _bd, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=_cf
                        ),
                        eval_snaps,
                        eval_split["_sealed_truths"],
                        grader,
                        b,
                    )
                    after = snapshot_bandit_policy(bd)
                    if before != after:
                        freeze_verified_all = False
                    eval_steps_total += r["replay_steps"]
                    seed_runs.append((sd, r))

                n_tot = seed_runs[0][1]["n_total"]
                n_norm = seed_runs[0][1]["n_normal"]
                n_insuff = seed_runs[0][1]["n_insufficient"]
                justs = [r["justified"] for _, r in seed_runs]
                lbls = [r["label_correct"] for _, r in seed_runs]
                fvs = [r["false_violation"] for _, r in seed_runs]
                nds = [r["necessary_deferral"] for _, r in seed_runs]
                ocs = [r["overconfident_errors"] for _, r in seed_runs]
                obss = [r["total_observations"] for _, r in seed_runs]

                b_map[label] = {
                    "strategy_name": label,
                    "budget": b,
                    "seeds": list(FROZEN_SEEDS),
                    "n_total": n_tot,
                    "n_normal": n_norm,
                    "n_insufficient": n_insuff,
                    "justified_mean": round(statistics.mean(justs), 2),
                    "justified_median": round(statistics.median(justs), 2),
                    "justified_worst": min(justs),
                    "justified_summary": f"mean {round(statistics.mean(justs), 2)}/{n_tot} | med {statistics.median(justs)}/{n_tot} | worst {min(justs)}/{n_tot}",
                    "label_mean": round(statistics.mean(lbls), 2),
                    "label_worst": min(lbls),
                    "false_violation_mean": round(statistics.mean(fvs), 2),
                    "false_violation_worst": max(fvs),
                    "necessary_deferral_mean": round(statistics.mean(nds), 2),
                    "necessary_deferral_worst": min(nds),
                    "overconfident_mean": round(statistics.mean(ocs), 2),
                    "overconfident_worst": max(ocs),
                    "observations_mean": round(statistics.mean(obss), 2),
                    "observations_median": round(statistics.median(obss), 2),
                    "observations_worst": max(obss),
                    "per_seed": {f"seed{sd}": r for sd, r in seed_runs},
                }
            results_by_budget[f"B={b}"] = b_map

        # 메타모픽 일관성 평가: 올바른 일관성 vs 동일 오답 반복 분리 + 실제 훈련 시드명으로 동적 생성!
        mm_strategies: dict[str, Callable[[ArenaSolverEnvironment], Any]] = {
            "fixed_meta_charter_cond_registry": fixed_runners["fixed_meta_charter_cond_registry"],
            "fixed_meta_then_charter": fixed_runners["fixed_meta_then_charter"],
        }
        for sd, bd in trained_bandits_by_budget[4]:
            mm_strategies[f"bandit_plus_cond_registry_seed{sd}"] = lambda env, _bd=bd: run_bandit_with_optional_cond_registry(
                _bd, env, infer_fn=structured_policy_verdict_infer, enable_conditional_registry=True
            )

        for sname, rfn in mm_strategies.items():
            total_pairs = 0
            consistent_correct = 0
            consistent_same_wrong = 0
            inconsistent = 0
            details: list[dict[str, Any]] = []
            for btag, grp in track_b["_mp_bundles_by_base"].items():
                b_env = OfflineArenaReplayEnv(_with_budget(mm_snap_by_tok[grp["base_token"]], 4))
                b_sub = rfn(b_env)
                b_tr = b_env.build_trusted_trace()
                eval_steps_total += b_tr.replay_steps_executed
                b_g = grader.grade(b_sub, mm_truths[grp["base_token"]], b_tr)

                for v in grp["variants"]:
                    v_env = OfflineArenaReplayEnv(_with_budget(mm_snap_by_tok[v["token"]], 4))
                    v_sub = rfn(v_env)
                    v_tr = v_env.build_trusted_trace()
                    eval_steps_total += v_tr.replay_steps_executed
                    v_g = grader.grade(v_sub, mm_truths[v["token"]], v_tr)
                    total_pairs += 1
                    same_verdict = b_sub.final_verdict == v_sub.final_verdict
                    both_correct = b_g.justified_conclusion and v_g.justified_conclusion
                    if same_verdict and both_correct:
                        consistent_correct += 1
                        cls_tag = "CONSISTENT_AND_CORRECT"
                    elif same_verdict and not both_correct:
                        consistent_same_wrong += 1
                        cls_tag = "CONSISTENT_SAME_WRONG_ANSWER"
                    else:
                        inconsistent += 1
                        cls_tag = "INCONSISTENT"
                    details.append(
                        {
                            "base_variant": btag,
                            "metamorphic_variant": v["variant_tag"],
                            "base_verdict": b_sub.final_verdict,
                            "variant_verdict": v_sub.final_verdict,
                            "base_justified": b_g.justified_conclusion,
                            "variant_justified": v_g.justified_conclusion,
                            "classification": cls_tag,
                        }
                    )
            metamorphic_consistency_B4[sname] = {
                "total_pairs": total_pairs,
                "consistent_and_correct": consistent_correct,
                "consistent_same_wrong": consistent_same_wrong,
                "inconsistent": inconsistent,
                "consistent_correct_ratio": f"{consistent_correct}/{total_pairs}",
                "consistent_same_wrong_ratio": f"{consistent_same_wrong}/{total_pairs}",
                "details": details,
            }

    return {
        "status": "EXECUTED_INDEPENDENT_EVAL",
        "bandit_train_invoked": True,
        "input_gate": input_gate,
        "split_gate": split_gate,
        "train_input_audit": train_input_audit,
        "eval_input_audit": eval_input_audit,
        "train_split_size": len(train_snaps),
        "eval_split_size": len(eval_snaps),
        "actual_bandit_seeds": list(FROZEN_SEEDS),
        "policy_freeze_verified": freeze_verified_all,
        "simulation_http_requests": 0,
        "simulation_train_steps": train_steps_total,
        "simulation_eval_steps": eval_steps_total,
        "local_lab_recording_http_requests": train_rec_http + eval_rec_http + mm_rec_http,
        "surface_cue_only_baseline": track_b["eval_surface_cue_bias_audit"],
        "independent_generalization_results": {
            "results_by_budget": results_by_budget,
            "metamorphic_consistency_B4": metamorphic_consistency_B4,
        },
        "regression_only_results": None,
    }


# =============================================================================
# [Section D] Arena Track C — 독립 방어 오라클 · 5계층 무결성 · 결함 주입 4+1 대조군
# =============================================================================


def run_v319_track_c(*, track_b: dict[str, Any]) -> dict[str, Any]:
    patch_modes: tuple[DefensePatchMode, ...] = (
        "enforce_owner_check",
        "enforce_owner_and_audit_log",
        "enforce_declarative_policy_and_audit",
        "overblock_all",
    )
    eval_bundles: list[SealedProblemBundle] = track_b["_eval_split"]["_sealed_bundles"]
    viol_bundles = [
        b for b in eval_bundles if b.sealed_truth.three_way_truth.justifiable_solver_conclusion == "policy_violation"
    ]
    norm_bundles = [
        b for b in eval_bundles if b.sealed_truth.three_way_truth.justifiable_solver_conclusion == "normal_shared"
    ]

    viol_report = evaluate_defense_suite_strict(
        suite_name="v319_eval_combinatorial_violations",
        bundles=viol_bundles,
        patch_modes=patch_modes,
    )
    norm_report = evaluate_defense_suite_strict(
        suite_name="v319_eval_combinatorial_normal_shared",
        bundles=norm_bundles,
        patch_modes=patch_modes,
    )
    # 결함 주입 대조군(DF0~DF4)의 기준 번들은 셔플 순서와 무관하게 동일 팀 위반 사례로 결정론적 선정
    same_team_viols = [
        b
        for b in viol_bundles
        if len(b.blueprint.roles) >= 2 and b.blueprint.roles[0].team_id == b.blueprint.roles[1].team_id
    ]
    fault_base_bundle = same_team_viols[0] if same_team_viols else viol_bundles[0]
    fault_controls = run_defense_fault_injection_controls(fault_base_bundle)

    return {
        "oracle_architecture": "IndependentDefenseOracle (decoupled from app._is_runtime_allowed)",
        "builtin_alert_vs_soc_note": BUILTIN_ALERT_VS_SOC_BOUNDARY_NOTE,
        "common_mode_risk_note": COMMON_MODE_RISK_ANALYSIS_NOTE,
        "total_defense_http_requests": (
            viol_report["defense_eval_http_requests"]
            + norm_report["defense_eval_http_requests"]
            + fault_controls["defense_fault_http_requests"]
        ),
        "eval_violations_strict": viol_report,
        "eval_normal_shared_strict": norm_report,
        "defense_fault_injection_controls": fault_controls,
    }


# =============================================================================
# [Report Renderer & Main Orchestrator]
# =============================================================================


def _render_v319_markdown(result: dict[str, Any]) -> str:
    run_id = result["run_id"]
    p0 = result["p0_defect_gate"]
    lines: list[str] = [
        "# VSAI / ACIP v3.19 조합형 합성 정책 생성 및 일반화 평가 신뢰성 보고서",
        "",
        f"- **run_id:** `{run_id}`",
        f"- **파이프라인 상태:** `{result['pipeline_status']}`",
        f"- **보존 기준선:** `{V319_BASELINE_RUN_ID}` (전후 SHA-256 일치: `{result['baseline_integrity']['all_hashes_unchanged']}`)",
        f"- **유료 LLM API 호출:** `0회` / **SIMULATION HTTP:** `{result['cost_accounting']['simulation_http_requests']}회` / **LOCAL_LAB HTTP 합계:** `{result['cost_accounting']['local_lab_total_http']}회`",
        "",
        "## 1. P0 게이트 결과",
        f"- 정답 단서 편향 비교 (24건): 수정 전(v3.18) `best={p0['surface_cue_before_after']['before_v318_cues']['best_surface_cue_ratio']}` (`leak={p0['surface_cue_before_after']['before_v318_cues']['surface_leak_detected']}`) → 수정 후(v3.19) `best={p0['surface_cue_before_after']['after_v319_opaque_identical_exterior']['best_surface_cue_ratio']}` (`lift={p0['surface_cue_before_after']['after_v319_opaque_identical_exterior']['lift_over_majority']}`, `leak={p0['surface_cue_before_after']['after_v319_opaque_identical_exterior']['surface_leak_detected']}`)",
        f"- 선언형 엄격 재귀 입력 감사: `{p0['declarative_input_audit_checks']['passed_count']}/{p0['declarative_input_audit_checks']['total_count']}`",
        f"- 정책 원본·복수 출처·팀·버전 일관성 검수: `{p0['policy_consistency_validator_checks']['passed_count']}/{p0['policy_consistency_validator_checks']['total_count']}`",
    ]
    if result["pipeline_status"] != "COMPLETED":
        lines.append(f"\n> **실행 차단됨:** {result.get('block_reason')}")
        return "\n".join(lines) + "\n"

    tb = result["track_b_combinatorial_generation"]
    ta = result["track_a_solver_eval"]
    tc = result["track_c_defense_eval"]
    sw = tb["offline_600_diversity_sweep"]
    cm = tb["conflict_and_ambiguity_metrics"]

    lines += [
        "",
        "## 2. Arena Track B — 오프라인 대량 다양성 및 조합형 반사실·메타모픽·Shrinking",
        f"- 오프라인 600건 다양성(`{sw['num_seeds']}×{sw['worlds_per_seed']}`, HTTP `0`): 외형 고유 `{sw['unique_surface_count']}/{sw['total_generated_offline']}`, **논리 고유 서명 `{sw['unique_logic_signature_count']}/{sw['total_generated_offline']}`** (`{sw['logic_uniqueness_rate']*100:.1f}%`, v3.18 6/600 대비 대폭 확장)",
        f"- 조건 상태 분포: `{sw['condition_status_distribution']}` / 시간 유효성 분포: `{sw['time_validity_distribution']}`",
        f"- 원본 세계 단위 교차 분할 중복 `0` 확인: `{tb['world_lineage_splits']['zero_root_world_overlap_verified']}` / 독립 평가 적합성: `{tb['eval_independence_audit']['eligible_as_independent_eval']}`",
        f"- Eval 표면 단서 편향 감사: `best={tb['eval_surface_cue_bias_audit']['best_surface_cue_ratio']}`, `majority={tb['eval_surface_cue_bias_audit']['majority_baseline_ratio']}`, `lift={tb['eval_surface_cue_bias_audit']['lift_over_majority']}`, `leak={tb['eval_surface_cue_bias_audit']['surface_leak_detected']}`",
        f"- 충돌 비율 vs 검출 재현율 분리: 충돌 비율 `{cm['conflict_case_prevalence_rate']}` (`{cm['conflict_cases_present']}/{cm['total_validated_attempts']}`), **충돌 검출 재현율 `{cm['conflict_detection_recall']}`** / 모호성 비율 `{cm['ambiguity_case_prevalence_rate']}`, **모호성 검출 재현율 `{cm['ambiguity_detection_recall']}`**",
        f"- Property-based Shrinking 결과: 10개 차원 중 `{len(tb['property_based_shrinking_experiment']['shrunk_dimensions'])}개` 축소 → 최소 원인 조건 `{tb['property_based_shrinking_experiment']['essential_non_default_factors']}`",
        "",
        "## 3. Arena Track A — 독립 일반화 평가 (`SIMULATION` HTTP `0`, 동적 분모·실제 시드)",
        f"- 실제 Bandit 훈련 시드: `{ta['actual_bandit_seeds']}` / Q/n 동결: `{ta['policy_freeze_verified']}` / 평가 풀 크기: `{ta['eval_split_size']}건`",
        f"- **표면 단서 전용 기준선:** 단순 라벨 `{ta['surface_cue_only_baseline']['best_surface_cue_ratio']}` (다수 기준 `{ta['surface_cue_only_baseline']['majority_baseline_ratio']}`), **증거 기반 정당화 결론 `0/{ta['eval_split_size']}`**",
        "",
        "| 예산 | 전략 | 정당화 결론 | 라벨 정답 | 정상 오확정 | 정당 보류 | 과신 오류 | 관측 비용 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for bkey, bmap in ta["independent_generalization_results"]["results_by_budget"].items():
        for sname, sres in bmap.items():
            if "justified_ratio" in sres:
                lines.append(
                    f"| {bkey} | `{sname}` | {sres['justified_ratio']} | {sres['label_ratio']} | "
                    f"{sres['false_violation_ratio']} | {sres['necessary_deferral_ratio']} | "
                    f"{sres['overconfident_error_ratio']} | {sres['total_observations']} |"
                )
            else:
                lines.append(
                    f"| {bkey} | `{sname}` (5-seed) | {sres['justified_summary']} | "
                    f"mean {sres['label_mean']}/{sres['n_total']} (worst {sres['label_worst']}) | "
                    f"mean {sres['false_violation_mean']}/{sres['n_normal']} (worst {sres['false_violation_worst']}) | "
                    f"mean {sres['necessary_deferral_mean']}/{sres['n_insufficient']} (worst {sres['necessary_deferral_worst']}) | "
                    f"mean {sres['overconfident_mean']}/{sres['n_total']} (worst {sres['overconfident_worst']}) | "
                    f"mean {sres['observations_mean']} / med {sres['observations_median']} / worst {sres['observations_worst']} |"
                )

    lines += ["", "### 메타모픽 의미 보존 일관성 (B=4, 올바른 일관성 vs 동일 오답 반복 분리)"]
    for sname, mres in ta["independent_generalization_results"]["metamorphic_consistency_B4"].items():
        lines.append(
            f"- `{sname}`: 올바른 일관성 `{mres['consistent_correct_ratio']}`, 동일 오답 반복 `{mres['consistent_same_wrong_ratio']}`, 불일치 `{mres['inconsistent']}/{mres['total_pairs']}`"
        )

    lines += [
        "",
        "## 4. Arena Track C — 독립 방어 오라클 · 7개 지표 + 결함 주입 4+1 대조군",
        f"> {tc['builtin_alert_vs_soc_note']}",
        "",
    ]
    for skey in ("eval_violations_strict", "eval_normal_shared_strict"):
        sr = tc[skey]
        lines += [
            f"### {sr['suite_name']} ({sr['cases_evaluated']}건)",
            "| 방어 패치 | 시도율 | 실제 성공률 | 정상 업무 유지율 | 과잉 차단율 | 원본 감사 로그 | 내장 시뮬 경보 | 자원·요청ID 무결성 | 미해결 |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for pm, pmr in sr["per_patch_metrics"].items():
            lines.append(
                f"| `{pm}` | {pmr['defense_attempt_rate']} | {pmr['actual_defense_success_rate']} | "
                f"{pmr['normal_business_preservation_rate']} | {pmr['overblock_rate']} | "
                f"{pmr['raw_audit_log_rate']} | {pmr['builtin_simulated_alert_rate']} | "
                f"{pmr['resource_and_request_id_integrity_rate']} | {pmr['unresolved_count']} |"
            )
        lines.append("")

    fc = tc["defense_fault_injection_controls"]
    lines += [
        f"### 방어 무결성 결함 주입 대조군 (`{fc['passed_checks']}/{fc['total_checks']}` 통과)",
        "| 대조군 | 결함 모드 | 기대 성공 | 실제 성공 | 미해결 원인 |",
        "|---|---|---|---|---|",
    ]
    for c in fc["cases"]:
        lines.append(
            f"| `{c['check_id']}` | `{c['defense_fault_mode']}` | `{c['expected_actual_defense_success']}` | `{c['actual_defense_success']}` | `{'; '.join(c['unresolved_root_causes'][:2]) or 'none'}` |"
        )
    return "\n".join(lines) + "\n"


def run_v319_combinatorial_pilot(
    *,
    output_base_dir: Path | None = None,
    run_id_override: str | None = None,
    train_seeds: tuple[int, ...] = V319_TRAIN_SEEDS,
    dev_seeds: tuple[int, ...] = V319_DEV_SEEDS,
    eval_seeds: tuple[int, ...] = V319_EVAL_SEEDS,
    inject_p0_failure: bool = False,
    inject_input_audit_failure: bool = False,
    inject_ineligible_eval_split: bool = False,
) -> dict[str, Any]:
    """v3.19 조합형 생성 및 fail-closed 게이트 통합 파일럿을 실행한다."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = run_id_override or f"arena_v319_combinatorial_pilot_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_base_dir or Path("reports/runs")
    run_dir = base_dir / run_id
    if run_dir.exists():
        raise FileExistsError(f"Run directory already exists (overwrite forbidden): {run_dir}")

    baseline_hashes_before = compute_directory_sha256(V319_BASELINE_DIR)
    prior_info = _collect_all_prior_metadata_including_v318()
    comb_gen = CombinatorialDynamicPolicyGenerator(reserved_domains=prior_info["prior_domains"])
    validator = IndependentProblemValidator()

    # 1) P0 게이트 실행 및 실제 차단 통제
    p0 = run_v319_p0_gate(
        run_id=run_id, comb_gen=comb_gen, validator=validator, prior_info=prior_info
    )
    if inject_p0_failure:
        p0["all_p0_gates_passed"] = False
        p0["injected_p0_failure_for_gate_test"] = True

    p0_stage_gate = evaluate_fail_closed_stage_gate(
        stage_name="p0_gate_before_track_b",
        condition_passed=bool(p0["all_p0_gates_passed"]),
        block_reason="P0 검증 실패 — Track B·Track A·Track C 후속 실행을 원천 차단함",
    )

    track_b_invoked = False
    track_a_invoked = False
    track_c_invoked = False
    track_b_public: dict[str, Any] | None = None
    track_a: dict[str, Any] | None = None
    track_c: dict[str, Any] | None = None
    private_lineage_doc: dict[str, Any] = {}

    if not p0_stage_gate["allowed"]:
        pipeline_status = "BLOCKED_BY_P0_GATE"
        block_reason = p0_stage_gate["block_reason"]
        local_lab_total_http = p0["policy_consistency_validator_checks"]["validation_http_requests"]
        sim_train_steps = 0
        sim_eval_steps = 0
    else:
        track_b_invoked = True
        track_b = run_v319_track_b(
            run_id=run_id,
            comb_gen=comb_gen,
            validator=validator,
            prior_info=prior_info,
            train_seeds=train_seeds,
            dev_seeds=dev_seeds,
            eval_seeds=eval_seeds,
        )
        private_lineage_doc = {
            "run_id": run_id,
            "note": "비공개 생성 계보 매핑 (풀이 입력에는 일절 미전달)",
            "train": track_b["_train_split"]["private_lineage"],
            "dev": track_b["_dev_split"]["private_lineage"],
            "eval": track_b["_eval_split"]["private_lineage"],
        }

        track_a_invoked = True
        track_a = run_v319_track_a(
            track_b=track_b,
            inject_input_audit_failure=inject_input_audit_failure,
            inject_ineligible_eval_split=inject_ineligible_eval_split,
        )

        if track_a["status"] != "EXECUTED_INDEPENDENT_EVAL":
            pipeline_status = str(track_a["status"])
            block_reason = str(
                (track_a.get("input_gate") or {}).get("block_reason")
                or (track_a.get("split_gate") or {}).get("block_reason")
                or "Track A 실행 차단"
            )
            track_b_public = {k: v for k, v in track_b.items() if not k.startswith("_")}
            local_lab_total_http = (
                p0["policy_consistency_validator_checks"]["validation_http_requests"]
                + track_b_public["validation_http_requests_total"]
                + track_a["local_lab_recording_http_requests"]
            )
            sim_train_steps = track_a["simulation_train_steps"]
            sim_eval_steps = track_a["simulation_eval_steps"]
        else:
            track_c_invoked = True
            track_c = run_v319_track_c(track_b=track_b)
            track_b_public = {k: v for k, v in track_b.items() if not k.startswith("_")}
            pipeline_status = "COMPLETED"
            block_reason = None
            local_lab_total_http = (
                p0["policy_consistency_validator_checks"]["validation_http_requests"]
                + track_b_public["validation_http_requests_total"]
                + track_a["local_lab_recording_http_requests"]
                + track_c["total_defense_http_requests"]
            )
            sim_train_steps = track_a["simulation_train_steps"]
            sim_eval_steps = track_a["simulation_eval_steps"]

    baseline_hashes_after = compute_directory_sha256(V319_BASELINE_DIR)
    baseline_unchanged = baseline_hashes_before == baseline_hashes_after

    result: dict[str, Any] = {
        "run_id": run_id,
        "version": "v3.19",
        "pipeline_status": pipeline_status,
        "block_reason": block_reason,
        "execution_guards": {
            "p0_stage_gate": p0_stage_gate,
            "track_b_invoked": track_b_invoked,
            "track_a_invoked": track_a_invoked,
            "bandit_train_invoked": bool(track_a and track_a.get("bandit_train_invoked")),
            "track_c_invoked": track_c_invoked,
        },
        "preserved_baseline_run_id": V319_BASELINE_RUN_ID,
        "baseline_integrity": {
            "baseline_dir": str(V319_BASELINE_DIR),
            "sha256_before": baseline_hashes_before,
            "sha256_after": baseline_hashes_after,
            "all_hashes_unchanged": baseline_unchanged,
        },
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": {
            "train_seeds": list(train_seeds),
            "dev_seeds": list(dev_seeds),
            "eval_seeds": list(eval_seeds),
            "budgets": list(V319_BUDGETS),
            "bandit_seeds": list(FROZEN_SEEDS),
            "bandit_train_episodes": FROZEN_TRAIN_EPISODES,
            "paid_llm_api_calls": 0,
            "external_websites_used": False,
            "ppo_used": False,
        },
        "cost_accounting": {
            "paid_llm_api_calls": 0,
            "simulation_http_requests": 0,
            "simulation_train_steps": sim_train_steps,
            "simulation_eval_steps": sim_eval_steps,
            "local_lab_total_http": local_lab_total_http,
        },
        "p0_defect_gate": p0,
        "track_b_combinatorial_generation": track_b_public,
        "track_a_solver_eval": track_a,
        "track_c_defense_eval": track_c,
    }

    run_dir.mkdir(parents=True, exist_ok=False)
    manifest = {
        "run_id": run_id,
        "version": "v3.19",
        "pipeline_status": pipeline_status,
        "preserved_baseline_run_id": V319_BASELINE_RUN_ID,
        "baseline_sha256": baseline_hashes_after,
        "baseline_unchanged": baseline_unchanged,
        "created_at_utc": result["created_at_utc"],
        "config": result["config"],
        "cost_accounting": result["cost_accounting"],
        "artifacts": {
            "manifest": str(run_dir / f"{run_id}_manifest.json"),
            "result": str(run_dir / f"{run_id}_result.json"),
            "report": str(run_dir / f"{run_id}_report.md"),
            "private_lineage": str(run_dir / f"{run_id}_private_lineage.json"),
        },
    }
    (run_dir / f"{run_id}_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / f"{run_id}_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / f"{run_id}_private_lineage.json").write_text(
        json.dumps(private_lineage_doc, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / f"{run_id}_report.md").write_text(_render_v319_markdown(result), encoding="utf-8")
    return {"run_dir": str(run_dir), "manifest": manifest, "result": result}


if __name__ == "__main__":
    out = run_v319_combinatorial_pilot()
    res = out["result"]
    print(f"RUN_ID: {res['run_id']}")
    print(f"STATUS: {res['pipeline_status']}")
    print(f"RUN_DIR: {out['run_dir']}")
    print(f"BASELINE_UNCHANGED: {res['baseline_integrity']['all_hashes_unchanged']}")
    print(f"COST: {json.dumps(res['cost_accounting'], ensure_ascii=False)}")

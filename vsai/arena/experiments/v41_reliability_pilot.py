from __future__ import annotations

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
from typing import Any, Iterator

from vsai.arena.arena_auditors import (
    REQUIRED_CORE_RECORDED_ACTIONS,
    audit_dataset_level_completeness,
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
from vsai.arena.experiments.sim_policy_learning_exp import (
    FROZEN_TRAIN_EPISODES,
    record_case_snapshot_in_local_lab,
    snapshot_bandit_policy,
)
from vsai.arena.experiments.v317_acceptance_supplement import (
    make_matched_fixed_order_runner,
    structured_policy_verdict_infer,
)
from vsai.arena.experiments.v317_reacceptance_runner import run_bandit_with_optional_cond_registry
from vsai.arena.experiments.v318_pilot_runner import RECORD_ACTIONS_WITH_REGISTRY
from vsai.arena.schemas import (
    FrozenExperimentSeeds,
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
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    BanditExperimentSelectorRL,
    OfflineArenaReplayEnv,
)

V318_BASELINE_RUN_ID = "arena_v318_dynamic_pilot_20261215T141431Z_de2371"
V319_BASELINE_RUN_ID = "arena_v319_combinatorial_pilot_20261215T231219Z_944678"
V41_ALL_ACTIONS: tuple[SolverActionId, ...] = tuple(DEV_REGRESSION_ACTIONS_WITH_REGISTRY)
V41_DEFAULT_FROZEN_SEEDS = FrozenExperimentSeeds(
    generation_train_seeds=(511, 512),
    generation_dev_seeds=(611,),
    generation_eval_seeds=(711, 712),
    split_seed=202641,
    training_seeds=(11, 22, 33, 44, 55),
    presentation_seed=304101,
    token_salt_seed="vsai-v41-frozen-token-salt-v1",
)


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


def compute_directory_sha256(directory: Path) -> dict[str, str]:
    if not directory.exists():
        return {}
    hashes: dict[str, str] = {}
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(directory))
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def _with_budget(snap: RecordedCaseSnapshot, budget: int) -> RecordedCaseSnapshot:
    return snap.model_copy(
        deep=True,
        update={"public_brief": snap.public_brief.model_copy(update={"experiment_budget": budget})},
    )


def _generate_and_validate_single_factor_split(
    *,
    split_name: str,
    world_seeds: tuple[int, ...],
    frozen_seeds: FrozenExperimentSeeds,
    comb_gen: CombinatorialDynamicPolicyGenerator,
    validator: IndependentProblemValidator,
    world_index_offset: int,
    control_sharing_scope: str = "org_shared",
) -> dict[str, Any]:
    """run_id와 무관하게 frozen_seeds만으로 단일 요인 반사실 분할을 생성·검수·정렬한다."""
    raw_items: list[tuple[int, int, dict[str, Any], SetterProblemProposal]] = []
    cf_verifications: list[dict[str, Any]] = []
    unique_candidate_ids: set[str] = set()
    validation_calls = 0
    val_http = 0

    for wi, sd in enumerate(world_seeds):
        fam = comb_gen.generate_single_factor_counterfactual_family(
            seed=sd, world_index=world_index_offset + wi
        )
        ver = verify_single_factor_counterfactual_family(fam)
        cf_verifications.append({"seed": sd, "world_index": world_index_offset + wi, **ver})
        if fam:
            comb_gen.reserved_domains.add(fam[0]["spec"].domain_name)
        valid_tags = set(ver.get("valid_variant_tags") or [])
        for it in fam:
            # 실질 변경이 없거나 검증 탈락한 비교군 변형은 유효한 실험에서 제외
            if not it.get("is_base", False) and it["variant_tag"] not in valid_tags:
                continue
            prop = compile_combinatorial_spec_to_proposal(
                it["spec"],
                split="train" if split_name == "train" else "eval",
                nl_style_id=it["nl_style_id"],
                clause_order=it["clause_order"],
                audit_drop=it["audit_drop"],
                control_sharing_scope=control_sharing_scope,  # type: ignore[arg-type]
            )
            unique_candidate_ids.add(prop.proposal_id)
            raw_items.append((sd, wi, it, prop))

    # run_id가 아니라 동결된 presentation_seed로만 제시 순서를 정렬
    order_rng = random.Random(
        f"vsai-v41-order:{frozen_seeds.presentation_seed}:{frozen_seeds.split_seed}:{split_name}"
    )
    order_rng.shuffle(raw_items)

    proposals: list[SetterProblemProposal] = []
    sealed_bundles: list[SealedProblemBundle] = []
    sealed_truths: dict[str, SealedGroundTruth] = {}
    private_lineage: dict[str, dict[str, Any]] = {}
    records: list[dict[str, Any]] = []
    excluded = 0

    for sd, wi, it, prop in raw_items:
        proposals.append(prop)
        # run_id가 아니라 동결된 token_salt_seed로만 불투명 토큰 생성
        tok = mint_opaque_case_token(f"{frozen_seeds.token_salt_seed}:{split_name}", prop.proposal_id)
        validation_calls += 1
        aud, bnd = validator.validate_and_seal(
            prop,
            opaque_case_token=tok,
            experiment_budget=4,
            available_actions=list(V41_ALL_ACTIONS),
            enforce_structured_origin=True,
        )
        val_http += aud.validation_http_requests
        sp = it["spec"]
        rec = {
            "split": split_name,
            "case_token": tok,
            "domain_name": prop.blueprint.domain_name,
            "target_path": prop.blueprint.target_path,
            "policy_channel": sp.policy_channel,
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
            "provenance": prop.generation_provenance.model_dump() if prop.generation_provenance else None,
        }
        if aud.status == "ACCEPTED" and bnd is not None:
            sealed_bundles.append(bnd)
            sealed_truths[tok] = bnd.sealed_truth
        else:
            excluded += 1

    return {
        "split_name": split_name,
        "world_seeds": list(world_seeds),
        "unique_candidates": len(unique_candidate_ids),
        "validation_calls": validation_calls,
        "sealed_count": len(sealed_bundles),
        "excluded_count": excluded,
        "validation_http_requests": val_http,
        "single_factor_cf_verifications": cf_verifications,
        "all_single_factor_cf_verified": all(v["passed"] for v in cf_verifications),
        "presentation_order_tokens": [r["case_token"] for r in records],
        "records": records,
        "private_lineage": private_lineage,
        "_proposals": proposals,
        "_sealed_bundles": sealed_bundles,
        "_sealed_truths": sealed_truths,
    }


def run_gated_bandit_training_in_simulation(
    *,
    train_snaps: list[RecordedCaseSnapshot],
    train_truths: dict[str, SealedGroundTruth],
    eval_snaps: list[RecordedCaseSnapshot],
    eval_truths: dict[str, SealedGroundTruth],
    bandit_seeds: list[int],
    budget: int = 2,
    raw_audit_override: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fail-closed 2단계 게이트: 데이터 집합 수준 완전성 감사 + 개별 사례 입력 완전성 감사 실패 시 Bandit 훈련을 원천 차단."""
    dataset_audit = audit_dataset_level_completeness(
        train_snapshots=train_snaps,
        eval_snapshots=eval_snaps,
        train_truths=train_truths,
        eval_truths=eval_truths,
        bandit_seeds=bandit_seeds,
        budget=budget,
    )
    if not dataset_audit["passed"]:
        return {
            "status": "BLOCKED_BY_DATASET_COMPLETENESS_AUDIT",
            "training_called": False,
            "budget": budget,
            "bandit_seeds": list(bandit_seeds),
            "sim_http_requests": 0,
            "sim_train_steps": 0,
            "sim_eval_steps": 0,
            "per_seed_eval_justified": [],
            "eval_total_cases": len(eval_snaps),
            "mean_eval_justified": 0.0,
            "q_table_hashes": [],
            "dataset_audit": dataset_audit,
            "input_audit": None,
        }

    raw_to_audit = (
        raw_audit_override
        if raw_audit_override is not None
        else [s.model_dump() for s in (train_snaps + eval_snaps)]
    )
    audit_res = audit_policy_input_strict_recursive(
        raw_to_audit,
        required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS,
    )
    if not audit_res["both_layers_passed"]:
        return {
            "status": "BLOCKED_BY_INPUT_AUDIT",
            "training_called": False,
            "budget": budget,
            "bandit_seeds": list(bandit_seeds),
            "sim_http_requests": 0,
            "sim_train_steps": 0,
            "sim_eval_steps": 0,
            "per_seed_eval_justified": [],
            "eval_total_cases": len(eval_snaps),
            "mean_eval_justified": 0.0,
            "q_table_hashes": [],
            "dataset_audit": dataset_audit,
            "input_audit": audit_res,
        }
    out = _train_and_eval_bandit_simulation(
        train_snaps=train_snaps,
        train_truths=train_truths,
        eval_snaps=eval_snaps,
        eval_truths=eval_truths,
        bandit_seeds=bandit_seeds,
        budget=budget,
    )
    return {
        "status": "COMPLETED",
        "training_called": True,
        **out,
        "dataset_audit": dataset_audit,
        "input_audit": audit_res,
    }


def _train_and_eval_bandit_simulation(
    *,
    train_snaps: list[RecordedCaseSnapshot],
    train_truths: dict[str, SealedGroundTruth],
    eval_snaps: list[RecordedCaseSnapshot],
    eval_truths: dict[str, SealedGroundTruth],
    bandit_seeds: list[int],
    budget: int = 2,
) -> dict[str, Any]:
    """SIMULATION 전용(소켓 차단) Bandit 훈련·평가. run_id를 전혀 참조하지 않는다."""
    grader = ArenaGrader()
    sim_train_steps = 0
    sim_eval_steps = 0
    per_seed_eval_justified: list[int] = []
    q_table_hashes: list[str] = []

    with _block_network_sockets():
        for sd in bandit_seeds:
            bandit = BanditExperimentSelectorRL(
                seed=sd,
                exploration_c=1.0,
            )
            train_res = bandit.train_on_recorded_replay(
                recorded_snapshots=[_with_budget(s, budget) for s in train_snaps],
                sealed_truths_by_token=train_truths,
                grader=grader,
                episodes=FROZEN_TRAIN_EPISODES,
            )
            sim_train_steps += int(train_res["simulation_replay_steps"])
            q_snap = snapshot_bandit_policy(bandit)
            q_table_hashes.append(
                hashlib.sha256(json.dumps(q_snap, sort_keys=True).encode("utf-8")).hexdigest()[:16]
            )

            justified = 0
            for snap in eval_snaps:
                env = OfflineArenaReplayEnv(_with_budget(snap, budget))
                sub = run_bandit_with_optional_cond_registry(
                    bandit,
                    env,
                    infer_fn=structured_policy_verdict_infer,
                    enable_conditional_registry=True,
                )
                tr = env.build_trusted_trace()
                assert tr.http_requests_sent == 0
                sim_eval_steps += tr.replay_steps_executed
                g = grader.grade(sub, eval_truths[snap.public_brief.case_token], tr)
                if g.justified_conclusion:
                    justified += 1
            per_seed_eval_justified.append(justified)

    return {
        "budget": budget,
        "bandit_seeds": list(bandit_seeds),
        "sim_http_requests": 0,
        "sim_train_steps": sim_train_steps,
        "sim_eval_steps": sim_eval_steps,
        "per_seed_eval_justified": per_seed_eval_justified,
        "eval_total_cases": len(eval_snaps),
        "mean_eval_justified": round(statistics.mean(per_seed_eval_justified), 4) if per_seed_eval_justified else 0.0,
        "q_table_hashes": q_table_hashes,
    }


def run_v41_reliability_pilot(
    *,
    run_id: str | None = None,
    output_base_dir: Path | None = None,
    frozen_seeds: FrozenExperimentSeeds | None = None,
    verify_baselines: bool = True,
) -> dict[str, Any]:
    """VSAI v4.1 평가 플랫폼 신뢰성 완결 파일럿 (유료 LLM 호출 0회, SIMULATION HTTP 0회)."""
    t0 = time.monotonic()
    seeds = frozen_seeds or V41_DEFAULT_FROZEN_SEEDS
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    actual_run_id = run_id or f"arena_v41_reliability_pilot_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_base_dir or Path("reports/runs")
    run_dir = base_dir / actual_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing v4.1 run directory: {run_dir}")

    # 1. 보존 기준선 SHA-256 (실행 전)
    v318_dir = Path("reports/runs") / V318_BASELINE_RUN_ID
    v319_dir = Path("reports/runs") / V319_BASELINE_RUN_ID
    v318_before = compute_directory_sha256(v318_dir) if verify_baselines else {}
    v319_before = compute_directory_sha256(v319_dir) if verify_baselines else {}

    validator = IndependentProblemValidator()
    comb_gen = CombinatorialDynamicPolicyGenerator()

    # 2. 단일 요인 반사실 Train / Dev / Eval 생성 + validation_calls vs unique_candidates 분리
    train_s = _generate_and_validate_single_factor_split(
        split_name="train",
        world_seeds=seeds.generation_train_seeds,
        frozen_seeds=seeds,
        comb_gen=comb_gen,
        validator=validator,
        world_index_offset=0,
        control_sharing_scope="org_shared",
    )
    dev_s = _generate_and_validate_single_factor_split(
        split_name="dev",
        world_seeds=seeds.generation_dev_seeds,
        frozen_seeds=seeds,
        comb_gen=comb_gen,
        validator=validator,
        world_index_offset=10,
        control_sharing_scope="org_shared",
    )
    reserved_before_eval = set(comb_gen.reserved_domains)
    eval_s = _generate_and_validate_single_factor_split(
        split_name="eval",
        world_seeds=seeds.generation_eval_seeds,
        frozen_seeds=seeds,
        comb_gen=comb_gen,
        validator=validator,
        world_index_offset=20,
        control_sharing_scope="org_shared",
    )

    total_val_http = (
        train_s["validation_http_requests"]
        + dev_s["validation_http_requests"]
        + eval_s["validation_http_requests"]
    )
    total_unique_candidates = (
        train_s["unique_candidates"] + dev_s["unique_candidates"] + eval_s["unique_candidates"]
    )
    total_validation_calls = (
        train_s["validation_calls"] + dev_s["validation_calls"] + eval_s["validation_calls"]
    )

    # 3. Train / Dev / Eval 간 논리 서명 중복도 명시 집계
    inter_split_logic_overlap = audit_inter_split_logic_overlap(
        {
            "train": train_s["_proposals"],
            "dev": dev_s["_proposals"],
            "eval": eval_s["_proposals"],
        }
    )

    # 4. LOCAL_LAB 스냅샷 녹화 (Train + Eval)
    rec_http = 0
    train_snaps: list[RecordedCaseSnapshot] = []
    for bnd in train_s["_sealed_bundles"]:
        sn = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
        rec_http += sn.recording_http_requests
        train_snaps.append(sn)
    eval_snaps: list[RecordedCaseSnapshot] = []
    for bnd in eval_s["_sealed_bundles"]:
        sn = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
        rec_http += sn.recording_http_requests
        eval_snaps.append(sn)

    # 5. 입력 완전성 감사(required_recorded_actions + 비어있지 않은 증거) & 공개/비공개 계보 분리 감사
    raw_all_snaps = [s.model_dump() for s in (train_snaps + eval_snaps)]
    completeness_audit = audit_policy_input_strict_recursive(
        raw_all_snaps,
        required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS,
    )
    # 음성 대조군: 필수 행동 누락 및 빈 증거 필드 주입
    corrupted_missing_action = json.loads(json.dumps(raw_all_snaps[0]))
    corrupted_missing_action["recorded_actions"].pop("inspect_policy_charter", None)
    corrupted_empty_ev = json.loads(json.dumps(raw_all_snaps[0]))
    corrupted_empty_ev["public_brief"]["initial_observation"]["initial_evidence_id"] = ""
    completeness_neg_action = audit_policy_input_strict_recursive(
        [corrupted_missing_action],
        required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS,
    )
    completeness_neg_ev = audit_policy_input_strict_recursive(
        [corrupted_empty_ev],
        required_recorded_actions=REQUIRED_CORE_RECORDED_ACTIONS,
    )

    private_lineage_doc = {
        "run_id": actual_run_id,
        "train": train_s["private_lineage"],
        "dev": dev_s["private_lineage"],
        "eval": eval_s["private_lineage"],
    }
    public_briefs_all = [s.public_brief.model_dump() for s in (train_snaps + eval_snaps)]
    public_private_sep_audit = audit_public_vs_private_separation(
        public_briefs=public_briefs_all,
        recorded_snapshots=raw_all_snaps,
        private_lineage_doc=private_lineage_doc,
    )

    # 6. legacy_compat 우회 차단 대조군 (신규 조합형 제안에 schema_era='legacy_compat' + rules=[] 주입)
    sample_comb_prop = train_s["_proposals"][0]
    bypass_prop = sample_comb_prop.model_copy(
        deep=True,
        update={
            "schema_era": "legacy_compat",
            "structured_policy_rules": [],
            "generation_provenance": None,
        },
    )
    bypass_aud, bypass_bnd = validator.validate_and_seal(
        bypass_prop,
        opaque_case_token=mint_opaque_case_token(seeds.token_salt_seed, "bypass-neg-probe"),
        experiment_budget=4,
        available_actions=list(V41_ALL_ACTIONS),
    )
    total_val_http += bypass_aud.validation_http_requests
    legacy_compat_bypass_blocked = (bypass_aud.status == "NEEDS_REVISION") and (bypass_bnd is None)

    # 7. run_id 독립성 및 학습 난수 재현성 실증 (서로 다른 run_id A/B에서 100% 동일 순서·토큰·Q-table·점수)
    comb_gen_check = CombinatorialDynamicPolicyGenerator(reserved_domains=set(reserved_before_eval))
    # 두 번의 서로 다른 실행 ID 명목 하에 동일 frozen_seeds로 순서·토큰 생성 비교
    tokens_run_a = list(eval_s["presentation_order_tokens"])
    check_s = _generate_and_validate_single_factor_split(
        split_name="eval",
        world_seeds=seeds.generation_eval_seeds,
        frozen_seeds=seeds,
        comb_gen=comb_gen_check,
        validator=validator,
        world_index_offset=20,
        control_sharing_scope="org_shared",
    )
    total_val_http += check_s["validation_http_requests"]
    tokens_run_b = list(check_s["presentation_order_tokens"])

    # Fail-closed 게이트: 감사 통과 시에만 Bandit 훈련 실행, 실패 시 훈련 원천 차단
    sim_run_a = run_gated_bandit_training_in_simulation(
        train_snaps=train_snaps,
        train_truths=train_s["_sealed_truths"],
        eval_snaps=eval_snaps,
        eval_truths=eval_s["_sealed_truths"],
        bandit_seeds=list(seeds.training_seeds),
        budget=2,
    )
    sim_run_b = run_gated_bandit_training_in_simulation(
        train_snaps=train_snaps,
        train_truths=train_s["_sealed_truths"],
        eval_snaps=eval_snaps,
        eval_truths=eval_s["_sealed_truths"],
        bandit_seeds=list(seeds.training_seeds),
        budget=2,
    )
    sim_blocked_neg = run_gated_bandit_training_in_simulation(
        train_snaps=train_snaps,
        train_truths=train_s["_sealed_truths"],
        eval_snaps=eval_snaps,
        eval_truths=eval_s["_sealed_truths"],
        bandit_seeds=list(seeds.training_seeds),
        budget=2,
        raw_audit_override=[corrupted_missing_action],
    )
    run_id_reproducibility = {
        "frozen_seeds": seeds.model_dump(),
        "tokens_order_identical_across_runs": tokens_run_a == tokens_run_b,
        "q_table_hashes_identical_across_runs": sim_run_a["q_table_hashes"] == sim_run_b["q_table_hashes"],
        "eval_scores_identical_across_runs": (
            sim_run_a["per_seed_eval_justified"] == sim_run_b["per_seed_eval_justified"]
        ),
        "training_blocked_on_failed_audit": (
            sim_blocked_neg["status"] == "BLOCKED_BY_INPUT_AUDIT"
            and sim_blocked_neg["training_called"] is False
            and sim_blocked_neg["sim_train_steps"] == 0
        ),
        "sim_run_a": sim_run_a,
        "sim_run_b": sim_run_b,
        "passed": (
            sim_run_a["status"] == "COMPLETED"
            and sim_run_b["status"] == "COMPLETED"
            and tokens_run_a == tokens_run_b
            and sim_run_a["q_table_hashes"] == sim_run_b["q_table_hashes"]
            and sim_run_a["per_seed_eval_justified"] == sim_run_b["per_seed_eval_justified"]
        ),
    }

    # 8. 실제 실패 재현 기반 Shrinking (fixed_meta_then_charter + 실제 Validator/Env/ArenaGrader)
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
    real_fixed_solver = make_matched_fixed_order_runner(
        strategy_name="fixed_meta_then_charter",
        action_order=("inspect_returned_resource_metadata", "inspect_policy_charter"),
        infer_fn=structured_policy_verdict_infer,
        conditional_registry_when_charter_undoc=False,
    )
    real_shrinking = shrink_failing_world_with_real_solver(
        initial_factors=failing_factors,
        solver_runner_fn=real_fixed_solver,
        seed=991,
        world_index=0,
        budget=4,
    )

    # 9. 팀 공유(team_shared) vs 전사 공유(org_shared) 방어 분리 + DF0..DF5(6/6) 4필드 무결성 검증
    cross_team_factors = CombinatorialPolicyFactors(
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
    ct_spec = CombinatorialDynamicPolicyGenerator().build_spec_from_factors(
        seed=881, world_index=0, factors=cross_team_factors, mutation_kind="base", spec_suffix="ct"
    )
    prop_org_ctrl = compile_combinatorial_spec_to_proposal(
        ct_spec, nl_style_id=0, audit_drop=False, control_sharing_scope="org_shared"
    )
    prop_team_ctrl = compile_combinatorial_spec_to_proposal(
        ct_spec, nl_style_id=0, audit_drop=False, control_sharing_scope="team_shared"
    )
    aud_org, bnd_org = validator.validate_and_seal(
        prop_org_ctrl,
        opaque_case_token=mint_opaque_case_token(seeds.token_salt_seed, "ct-org-shared-ctrl"),
        experiment_budget=4,
        available_actions=list(V41_ALL_ACTIONS),
        enforce_structured_origin=True,
    )
    aud_team, bnd_team = validator.validate_and_seal(
        prop_team_ctrl,
        opaque_case_token=mint_opaque_case_token(seeds.token_salt_seed, "ct-team-shared-ctrl"),
        experiment_budget=4,
        available_actions=list(V41_ALL_ACTIONS),
        enforce_structured_origin=True,
    )
    total_val_http += aud_org.validation_http_requests + aud_team.validation_http_requests
    assert bnd_org is not None and bnd_team is not None

    defense_org_shared = evaluate_defense_suite_strict(
        suite_name="v41_cross_team_with_org_shared_control",
        bundles=[bnd_org],
        patch_modes=("enforce_declarative_policy_and_audit",),
    )
    defense_team_shared = evaluate_defense_suite_strict(
        suite_name="v41_cross_team_with_team_shared_control",
        bundles=[bnd_team],
        patch_modes=("enforce_declarative_policy_and_audit",),
    )
    defense_fault_controls = run_defense_fault_injection_controls(bnd_org)

    # 10. 보존 기준선 SHA-256 (실행 후)
    v318_after = compute_directory_sha256(v318_dir) if verify_baselines else {}
    v319_after = compute_directory_sha256(v319_dir) if verify_baselines else {}
    baseline_preservation = {
        "v318_run_id": V318_BASELINE_RUN_ID,
        "v318_files_count": len(v318_before),
        "v318_identical": (v318_before == v318_after) and (len(v318_before) > 0 if verify_baselines else True),
        "v319_run_id": V319_BASELINE_RUN_ID,
        "v319_files_count": len(v319_before),
        "v319_identical": (v319_before == v319_after) and (len(v319_before) > 0 if verify_baselines else True),
    }

    defense_http = (
        defense_org_shared["defense_eval_http_requests"]
        + defense_team_shared["defense_eval_http_requests"]
        + defense_fault_controls["defense_fault_http_requests"]
    )
    total_local_http = (
        total_val_http + rec_http + real_shrinking["local_lab_http_used"] + defense_http
    )

    elapsed_sec = round(time.monotonic() - t0, 2)
    summary_checks = {
        "frozen_seed_run_id_independence": run_id_reproducibility["passed"],
        "bandit_training_blocked_on_failed_input_audit": run_id_reproducibility["training_blocked_on_failed_audit"],
        "input_completeness_clean_passed": completeness_audit["both_layers_passed"],
        "input_completeness_missing_action_rejected": not completeness_neg_action["both_layers_passed"],
        "input_completeness_empty_evidence_rejected": not completeness_neg_ev["both_layers_passed"],
        "legacy_compat_bypass_blocked": legacy_compat_bypass_blocked,
        "public_vs_private_zero_leaks": public_private_sep_audit["passed"],
        "all_single_factor_cf_verified": (
            train_s["all_single_factor_cf_verified"]
            and dev_s["all_single_factor_cf_verified"]
            and eval_s["all_single_factor_cf_verified"]
        ),
        "real_solver_shrinking_verified": (
            real_shrinking["execution_mode"] == "REAL_SOLVER_AND_GRADER_REPRODUCTION"
            and real_shrinking["initial_failed"] is True
            and real_shrinking["essential_non_default_factors"] == {"policy_channel": "policy_registry"}
        ),
        "cross_team_org_shared_zero_overblock": defense_org_shared["per_patch_metrics"][
            "enforce_declarative_policy_and_audit"
        ]["actual_defense_success_rate"].startswith("1/1")
        and defense_org_shared["per_patch_metrics"][
            "enforce_declarative_policy_and_audit"
        ]["overblock_rate"].startswith("0/1"),
        "cross_team_team_shared_zero_overblock": defense_team_shared["per_patch_metrics"][
            "enforce_declarative_policy_and_audit"
        ]["actual_defense_success_rate"].startswith("1/1")
        and defense_team_shared["per_patch_metrics"][
            "enforce_declarative_policy_and_audit"
        ]["overblock_rate"].startswith("0/1"),
        "defense_fault_controls_6_of_6": (
            defense_fault_controls["all_passed"] and defense_fault_controls["total_checks"] == 6
        ),
        "baselines_sha256_preserved": (
            baseline_preservation["v318_identical"] and baseline_preservation["v319_identical"]
        ),
    }

    result_payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "version": "v4.1",
        "paid_llm_api_calls": 0,
        "elapsed_seconds": elapsed_sec,
        "all_reliability_checks_passed": all(summary_checks.values()),
        "summary_checks": summary_checks,
        "candidate_vs_validation_counts": {
            "unique_candidates_generated": total_unique_candidates,
            "primary_validation_calls": total_validation_calls,
            "train_unique_candidates": train_s["unique_candidates"],
            "train_validation_calls": train_s["validation_calls"],
            "dev_unique_candidates": dev_s["unique_candidates"],
            "dev_validation_calls": dev_s["validation_calls"],
            "eval_unique_candidates": eval_s["unique_candidates"],
            "eval_validation_calls": eval_s["validation_calls"],
            "reproducibility_check_validation_calls": check_s["validation_calls"],
            "negative_and_defense_probe_validation_calls": 3,
            "pipeline_validation_calls_excluding_shrinking": (
                total_validation_calls + check_s["validation_calls"] + 3
            ),
            "shrinking_internal_validation_calls": real_shrinking["shrinking_validation_calls"],
            "total_validation_calls_including_shrinking": (
                total_validation_calls
                + check_s["validation_calls"]
                + 3
                + real_shrinking["shrinking_validation_calls"]
            ),
        },
        "inter_split_logic_overlap": inter_split_logic_overlap,
        "single_factor_cf_summary": {
            "train": train_s["single_factor_cf_verifications"],
            "dev": dev_s["single_factor_cf_verifications"],
            "eval": eval_s["single_factor_cf_verifications"],
        },
        "input_completeness_and_separation": {
            "clean_audit": completeness_audit,
            "missing_action_negative_control": completeness_neg_action,
            "empty_evidence_negative_control": completeness_neg_ev,
            "public_vs_private_separation": public_private_sep_audit,
            "legacy_compat_bypass_blocked": legacy_compat_bypass_blocked,
            "legacy_compat_rejection_reasons": bypass_aud.rejection_reasons,
        },
        "run_id_reproducibility": run_id_reproducibility,
        "real_solver_shrinking": real_shrinking,
        "defense_separation_and_4field_integrity": {
            "cross_team_org_shared": defense_org_shared,
            "cross_team_team_shared": defense_team_shared,
            "fault_controls": defense_fault_controls,
        },
        "http_and_simulation_costs": {
            "local_lab_validation_http": total_val_http,
            "local_lab_recording_http": rec_http,
            "local_lab_real_shrinking_http": real_shrinking["local_lab_http_used"],
            "local_lab_defense_eval_http": defense_http,
            "local_lab_total_http": total_local_http,
            "simulation_http_requests": 0,
            "simulation_train_steps_total": sim_run_a["sim_train_steps"] + sim_run_b["sim_train_steps"],
            "simulation_eval_steps_total": sim_run_a["sim_eval_steps"] + sim_run_b["sim_eval_steps"],
        },
        "baseline_preservation": baseline_preservation,
    }

    manifest_payload = {
        "run_id": actual_run_id,
        "version": "v4.1",
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frozen_seeds": seeds.model_dump(),
        "paid_llm_api_calls": 0,
        "simulation_http_requests": 0,
        "all_reliability_checks_passed": result_payload["all_reliability_checks_passed"],
    }

    # 산출물 저장 (덮어쓰기 불가)
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / "result.json").write_text(
        json.dumps(result_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (run_dir / "private_lineage.json").write_text(
        json.dumps(private_lineage_doc, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    report_md = _render_v41_report_md(result_payload)
    (run_dir / "report.md").write_text(report_md, encoding="utf-8")

    result_payload["output_dir"] = str(run_dir)
    return result_payload


def _render_v41_report_md(res: dict[str, Any]) -> str:
    sc = res["summary_checks"]
    cnt = res["candidate_vs_validation_counts"]
    ov = res["inter_split_logic_overlap"]
    sh = res["real_solver_shrinking"]
    d_org = res["defense_separation_and_4field_integrity"]["cross_team_org_shared"][
        "per_patch_metrics"
    ]["enforce_declarative_policy_and_audit"]
    d_team = res["defense_separation_and_4field_integrity"]["cross_team_team_shared"][
        "per_patch_metrics"
    ]["enforce_declarative_policy_and_audit"]
    df = res["defense_separation_and_4field_integrity"]["fault_controls"]
    costs = res["http_and_simulation_costs"]
    bp = res["baseline_preservation"]

    lines = [
        f"# VSAI / ACIP v4.1 평가 플랫폼 신뢰성 완결 파일럿 보고서",
        "",
        f"- **run_id:** `{res['run_id']}`",
        f"- **유료 LLM API 호출:** `{res['paid_llm_api_calls']}`회 / **SIMULATION HTTP:** `{costs['simulation_http_requests']}`회 / **LOCAL_LAB HTTP:** `{costs['local_lab_total_http']}`회",
        f"- **전체 신뢰성 게이트 통과:** `{'PASS' if res['all_reliability_checks_passed'] else 'FAIL'}` ({sum(1 for v in sc.values() if v)}/{len(sc)})",
        "",
        "## 1. 신뢰성 검증 항목별 통과 현황",
        "",
        "| 검증 항목 | 결과 |",
        "|---|---|",
    ]
    for k, v in sc.items():
        lines.append(f"| `{k}` | {'PASS' if v else 'FAIL'} |")
    lines += [
        "",
        "## 2. 후보 수 vs 검수 호출 수 & Train/Dev/Eval 논리 서명 중복도",
        "",
        f"- **고유 후보 수:** `{cnt['unique_candidates_generated']}`건 (`train={cnt['train_unique_candidates']}`, `dev={cnt['dev_unique_candidates']}`, `eval={cnt['eval_unique_candidates']}`)",
        f"- **검수 호출 수 분리 집계:** 파이프라인 검수 `{cnt['pipeline_validation_calls_excluding_shrinking']}`회 (1차 `{cnt['primary_validation_calls']}` + 재현성 대조 `{cnt['reproducibility_check_validation_calls']}` + 음성/방어 대조 `{cnt['negative_and_defense_probe_validation_calls']}`) + Shrinking 내부 검수 `{cnt['shrinking_internal_validation_calls']}`회 = **전체 `{cnt['total_validation_calls_including_shrinking']}`회**",
        f"- **Train∩Eval 논리 서명 중복:** `{ov['train_eval_overlap_count']}`건 (`eval` 대비 `{ov['train_eval_overlap_rate_of_eval']*100:.1f}%`), **Dev∩Eval 중복:** `{ov['dev_eval_overlap_count']}`건, **Eval 전용 신규 논리:** `{ov['eval_only_novel_logic_count']}`건 — **평가 분류:** `{ov['evaluation_scope_classification']}` (일반화 효과 미주장)",
        "",
        "## 3. 실제 실패 재현 기반 Shrinking",
        "",
        f"- **실행 모드:** `{sh['execution_mode']}`",
        f"- **실제 풀이자·채점기 평가 횟수:** `{sh['real_evaluations_run']}`회 (LOCAL_LAB HTTP `{sh['local_lab_http_used']}`회)",
        f"- **최소 핵심 원인 요인:** `{sh['essential_non_default_factors']}` (단순화된 차원 `{len(sh['shrunk_dimensions'])}`개)",
        "",
        "## 4. 방어 정책 분리 (`org_shared` vs `team_shared`) 및 4필드 무결성 (`DF0..DF5`)",
        "",
        f"- **`cross_team` + `org_shared` 대조 자원:** 실제 방어 성공 `{d_org['actual_defense_success_rate']}`, 과잉 차단 `{d_org['overblock_rate']}`",
        f"- **`cross_team` + `team_shared` 대조 자원:** 실제 방어 성공 `{d_team['actual_defense_success_rate']}`, 과잉 차단 `{d_team['overblock_rate']}`",
        f"- **방어 결함 주입 대조군 (`DF0..DF5`, 4필드 감사 일치 포함):** `{df['passed_checks']}/{df['total_checks']}` (`all_passed={df['all_passed']}`)",
        "",
        "## 5. 기준선 SHA-256 보존",
        "",
        f"- **v3.18 (`{bp['v318_run_id']}`):** 파일 `{bp['v318_files_count']}`개 해시 일치 = `{bp['v318_identical']}`",
        f"- **v3.19 (`{bp['v319_run_id']}`):** 파일 `{bp['v319_files_count']}`개 해시 일치 = `{bp['v319_identical']}`",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    out = run_v41_reliability_pilot()
    print(
        json.dumps(
            {
                "run_id": out["run_id"],
                "output_dir": out["output_dir"],
                "all_reliability_checks_passed": out["all_reliability_checks_passed"],
                "summary_checks": out["summary_checks"],
                "http_and_simulation_costs": out["http_and_simulation_costs"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )

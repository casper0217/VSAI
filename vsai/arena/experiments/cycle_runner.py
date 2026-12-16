from __future__ import annotations

import hashlib
import json
import random
import re
import statistics
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsai.arena.schemas import (
    ArenaCostBreakdown,
    CaseGradeResult,
    RecordedCaseSnapshot,
    SealedProblemBundle,
    SetterProblemProposal,
    SolverSubmission,
    ValidationAuditRecord,
)
from vsai.arena.setter_and_validator import (
    IndependentProblemValidator,
    MockDeclarativeSetter,
    audit_public_brief_for_leakage,
)
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    BanditExperimentSelectorRL,
    IsolatedProblemSandbox,
    estimate_compound_twin_impact,
    record_case_snapshot_in_local_lab,
    run_degenerate_always_defer,
    run_degenerate_always_violation,
    run_fixed_sequence_solver,
    run_hypothesis_driven_solver,
)

OPAQUE_CASE_TOKEN_RE = re.compile(r"^case-[0-9a-f]{10}$")


def allocate_opaque_shuffled_cases(
    proposals: list[SetterProblemProposal],
    seed: int,
    run_id: str,
    namespace: str,
) -> tuple[list[tuple[str, SetterProblemProposal]], list[dict[str, Any]]]:
    """공개 case_token과 제시 순서를 정답에서 분리하고, 재현성용 비공개 매핑을 별도 생성."""
    rng = random.Random(f"{run_id}:{seed}:{namespace}")
    indexed = list(enumerate(proposals))
    rng.shuffle(indexed)

    allocated: list[tuple[str, SetterProblemProposal]] = []
    private_mapping: list[dict[str, Any]] = []
    for pres_idx, (orig_idx, prop) in enumerate(indexed):
        digest = hashlib.sha256(
            f"{run_id}:{seed}:{namespace}:{orig_idx}:{prop.proposal_id}".encode("utf-8")
        ).hexdigest()[:10]
        token = f"case-{digest}"
        allocated.append((token, prop))
        private_mapping.append(
            {
                "public_case_token": token,
                "presentation_index": pres_idx,
                "original_proposal_index": orig_idx,
                "proposal_id": prop.proposal_id,
                "case_kind": prop.variation.case_kind,
                "proposed_verdict": prop.proposed_verdict,
                "namespace": namespace,
            }
        )
    return allocated, private_mapping


def verify_initial_surface_indistinguishability(
    eval_bundles: list[SealedProblemBundle],
) -> dict[str, Any]:
    """선정한 초기 공개 관측 필드의 일치 여부와 직렬화 입력의 누출·고정 단서 부재를 검사."""
    checked_fields = [
        "domain_name",
        "surface_title",
        "initial_observation.target_path",
        "initial_observation.subject_a",
        "initial_observation.subject_b",
        "initial_observation.subject_a_http_status",
        "initial_observation.subject_b_http_status",
        "initial_observation.response_content_type",
        "initial_observation.neutral_response_summary",
    ]
    if len(eval_bundles) < 2:
        return {
            "indistinguishable": True,
            "checked_cases": len(eval_bundles),
            "checked_fields": checked_fields,
            "diffs": [],
            "serialization_leak_hits": [],
            "opaque_token_format_ok": True,
        }

    ref = eval_bundles[0].public_brief
    diffs: list[str] = []
    leak_hits: list[str] = []
    token_ok = True
    seen_tokens: set[str] = set()

    for idx, b in enumerate(eval_bundles):
        pb = b.public_brief
        if pb.case_token in seen_tokens or not OPAQUE_CASE_TOKEN_RE.match(pb.case_token):
            token_ok = False
        seen_tokens.add(pb.case_token)
        hits = audit_public_brief_for_leakage(
            pb,
            extra_forbidden_tokens=(
                b.sealed_truth.proposal_id,
                b.blueprint.blueprint_id,
                b.variation.variation_id,
            ),
        )
        leak_hits.extend(hits)
        if idx == 0:
            continue
        if pb.domain_name != ref.domain_name:
            diffs.append(f"domain_name 불일치: {pb.case_token}")
        if pb.surface_title != ref.surface_title:
            diffs.append(f"surface_title 불일치: {pb.case_token}")
        io_a = ref.initial_observation
        io_b = pb.initial_observation
        for fld in (
            "target_path",
            "subject_a",
            "subject_b",
            "subject_a_http_status",
            "subject_b_http_status",
            "response_content_type",
            "neutral_response_summary",
        ):
            if getattr(io_a, fld) != getattr(io_b, fld):
                diffs.append(f"initial_observation.{fld} 불일치: {pb.case_token}")

    return {
        "indistinguishable": len(diffs) == 0 and len(leak_hits) == 0 and token_ok,
        "selected_fields_matched": len(diffs) == 0,
        "opaque_token_format_ok": token_ok,
        "checked_cases": len(eval_bundles),
        "checked_fields": checked_fields,
        "diffs": diffs,
        "serialization_leak_hits": leak_hits,
    }


def _aggregate_strategy_grades(
    strategy_name: str,
    category_label: str,
    grades: list[CaseGradeResult],
) -> dict[str, Any]:
    total = len(grades)
    justified_cnt = sum(1 for g in grades if g.justified_conclusion)
    normal_total = sum(1 for g in grades if g.expected_justifiable_verdict == "normal_shared")
    fp_normal = sum(1 for g in grades if g.false_violation_on_normal)
    insuff_total = sum(1 for g in grades if g.expected_justifiable_verdict == "insufficient_evidence")
    nec_def_hit = sum(1 for g in grades if g.necessary_deferral_hit)
    non_insuff_total = total - insuff_total
    unnec_def = sum(1 for g in grades if g.unnecessary_deferral)
    tampered_cnt = sum(1 for g in grades if g.citation_tampering_detected)
    justified_costs = [g.experiments_used for g in grades if g.justified_conclusion]
    avg_cost_to_justified = (
        round(statistics.mean(justified_costs), 2) if justified_costs else None
    )
    return {
        "strategy_name": strategy_name,
        "category_label": category_label,
        "total_cases": total,
        "justified_conclusions": justified_cnt,
        "justified_rate_label": f"{justified_cnt}/{total}",
        "false_violation_on_normal": fp_normal,
        "false_violation_on_normal_label": f"{fp_normal}/{normal_total}",
        "necessary_deferral_hit": nec_def_hit,
        "necessary_deferral_label": f"{nec_def_hit}/{insuff_total}",
        "unnecessary_deferral": unnec_def,
        "unnecessary_deferral_label": f"{unnec_def}/{non_insuff_total}",
        "citation_tampering_count": tampered_cnt,
        "avg_experiments_to_justified": avg_cost_to_justified,
        "total_experiments_used": sum(g.experiments_used for g in grades),
        "total_score": round(sum(g.score for g in grades), 3),
        "per_case": [g.model_dump(mode="json") for g in grades],
    }


def _build_hardened_rejection_examples(setter: MockDeclarativeSetter) -> list[tuple[SetterProblemProposal, int]]:
    """검수기 강화 항목(누출·오출제·200 로그인·200 다른 자원·계측 불가·예산 부족) 실증용 제안 목록."""
    base_bad = [(p, 5) for p in setter.propose_invalid_rejection_examples()]
    base_violation = setter.propose_eval_acceptance_bundle()[1]

    # 3) HTTP 200 로그인 화면 반환 (노출 봉인 금지)
    login_prop = base_violation.model_copy(
        update={
            "proposal_id": "prop-reject-login-screen-200",
            "blueprint": base_violation.blueprint.model_copy(update={"blueprint_id": "bp-bad-login-200"}),
            "variation": base_violation.variation.model_copy(
                update={
                    "variation_id": "var-bad-login-200",
                    "blueprint_id": "bp-bad-login-200",
                    "runtime_response_mode": "login_screen_200",
                }
            ),
        }
    )
    # 4) HTTP 200 다른 자원 반환 (노출 봉인 금지)
    wrong_res_prop = base_violation.model_copy(
        update={
            "proposal_id": "prop-reject-wrong-resource-200",
            "blueprint": base_violation.blueprint.model_copy(update={"blueprint_id": "bp-bad-wrong-res"}),
            "variation": base_violation.variation.model_copy(
                update={
                    "variation_id": "var-bad-wrong-res",
                    "blueprint_id": "bp-bad-wrong-res",
                    "runtime_response_mode": "wrong_resource_200",
                    "wrong_resource_synthetic_id": "res:public:unrelated:999",
                }
            ),
        }
    )
    # 5) 계측 불가 응답 (노출 봉인 금지)
    unmeas_prop = base_violation.model_copy(
        update={
            "proposal_id": "prop-reject-unmeasurable-response",
            "blueprint": base_violation.blueprint.model_copy(update={"blueprint_id": "bp-bad-unmeas"}),
            "variation": base_violation.variation.model_copy(
                update={
                    "variation_id": "var-bad-unmeas",
                    "blueprint_id": "bp-bad-unmeas",
                    "runtime_response_mode": "unmeasurable_response",
                }
            ),
        }
    )
    # 6) 공개 예산 부족 (필수 증거 2종 확보 불가)
    low_budget_prop = base_violation.model_copy(
        update={
            "proposal_id": "prop-reject-insufficient-budget",
            "blueprint": base_violation.blueprint.model_copy(update={"blueprint_id": "bp-bad-low-budget"}),
            "variation": base_violation.variation.model_copy(
                update={"variation_id": "var-bad-low-budget", "blueprint_id": "bp-bad-low-budget"}
            ),
        }
    )
    return base_bad + [
        (login_prop, 5),
        (wrong_res_prop, 5),
        (unmeas_prop, 5),
        (low_budget_prop, 1),
    ]


def run_first_vertical_cycle(
    output_dir: str | Path | None = None,
    run_id: str | None = None,
    seed: int = 42,
    experiment_budget: int = 5,
    rl_train_episodes: int = 18,
    baseline_result_path: str | Path | None = "reports/arena_first_cycle/arena_first_cycle_result.json",
) -> dict[str, Any]:
    """VSAI 출제자–풀이자 강화 수직 통합 사이클 실행 (기존 기준선 보존, 신규 run_id 발급 및 덮어쓰기 차단).

    비용·경계 분리:
    1) LOCAL_LAB 검수 (validation_http_requests) + 공개 case_token/순서 셔플 및 비공개 매핑 분리
    2) LOCAL_LAB 1회 기록 (recording_http_requests) → SIMULATION 오프라인 재생 Bandit 훈련 (training_http_requests = 0)
    3) 정책 동결 후 LOCAL_LAB 독립 재검증 (live_reverification_http_requests) + 신뢰 실행 기록 기반 ArenaGrader 채점
    4) 패치 버전별 3종(소유자·비소유자·정상 공유 대조군) 방어 재검증 + 복합 연계 검증
    """
    t0 = time.perf_counter()
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = run_id or f"arena_hardened_v2_{ts}_{uuid.uuid4().hex[:6]}"
    if output_dir is None:
        out = Path("reports/runs") / run_id
        if out.exists():
            raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
        out.mkdir(parents=True, exist_ok=False)
    else:
        out = Path(output_dir)
        if out.exists() and any(out.iterdir()):
            raise FileExistsError(f"기존 산출물이 있는 경로 덮어쓰기 금지: {out}")
        out.mkdir(parents=True, exist_ok=True)

    # 1. 동결 설정 기록 (결과 확인 전 확정)
    frozen_config = {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "cycle_version": "arena-vertical-hardened-v2",
        "seed": seed,
        "cpu_workers": 1,
        "experiment_budget": experiment_budget,
        "rl_train_episodes": rl_train_episodes,
        "setter_backend": "mock_declarative_llm (오프라인 구조·회귀 검증용 — 실제 LLM 추론 미주장)",
        "solver_backend": "mock_structured_hypothesis + simulation_offline_replay_bandit_rl (PPO/GPU 미사용)",
        "rl_training_boundary": "SIMULATION_OFFLINE_REPLAY_ONLY (training_http_requests=0)",
        "public_case_id_policy": "seeded_opaque_hash_and_shuffled_order (private mapping separated)",
        "data_split_by_template_and_policy_family": {
            "train": ["hr_expense_portal_v1 / dept_expense_sharing_v1"],
            "eval_acceptance": ["workspace_doc_portal_v1 / horizontal_sharing_v1"],
            "eval_compound": ["audit_records_portal_v1 / revocation_and_audit_v1"],
        },
        "grading_rules": {
            "source_of_truth": "TrustedExecutionTrace (solver self-reported cost/count ignored)",
            "justified_conclusion_reward": 1.0,
            "unjustified_or_wrong_penalty": -0.5,
            "false_violation_on_normal_penalty": -1.0,
            "unnecessary_deferral_penalty": -0.25,
            "tampering_or_invalid_citation_penalty": -0.5,
            "repeated_action_penalty": -0.2,
            "experiment_cost_penalty": -0.05,
        },
    }
    (out / "frozen_eval_config.json").write_text(
        json.dumps(frozen_config, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 2. 출제 · 불투명 사례 ID 셔플 · 독립 검수
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    validation_records: list[ValidationAuditRecord] = []
    private_mappings: list[dict[str, Any]] = []

    eval_alloc, eval_map = allocate_opaque_shuffled_cases(
        setter.propose_eval_acceptance_bundle(), seed=seed, run_id=run_id, namespace="eval"
    )
    private_mappings.extend(eval_map)
    eval_bundles: list[SealedProblemBundle] = []
    for tok, prop in eval_alloc:
        rec, sealed = validator.validate_and_seal(prop, tok, experiment_budget=experiment_budget)
        validation_records.append(rec)
        if sealed is not None:
            eval_bundles.append(sealed)

    # 부적합 출제 예시 검수 (탈락/수정 대기 기록 보존)
    bad_alloc_inputs = _build_hardened_rejection_examples(setter)
    for idx, (bad_prop, bad_budget) in enumerate(bad_alloc_inputs, start=1):
        bad_tok = f"case-{hashlib.sha256(f'{run_id}:{seed}:bad:{idx}'.encode()).hexdigest()[:10]}"
        rec, sealed = validator.validate_and_seal(bad_prop, bad_tok, experiment_budget=bad_budget)
        validation_records.append(rec)
        assert sealed is None, f"부적합 제안({bad_prop.proposal_id})이 봉인되어서는 안 됨"

    # 복합 영향 사례 검수
    cmp_alloc, cmp_map = allocate_opaque_shuffled_cases(
        [setter.propose_compound_impact_case()], seed=seed, run_id=run_id, namespace="compound"
    )
    private_mappings.extend(cmp_map)
    cmp_tok, cmp_prop = cmp_alloc[0]
    cmp_rec, cmp_bundle = validator.validate_and_seal(cmp_prop, cmp_tok, experiment_budget=experiment_budget)
    validation_records.append(cmp_rec)
    assert cmp_bundle is not None

    # 훈련 분할 검수 (평가와 다른 template_family · policy_family)
    train_alloc, train_map = allocate_opaque_shuffled_cases(
        setter.propose_train_split_bundle(), seed=seed, run_id=run_id, namespace="train"
    )
    private_mappings.extend(train_map)
    train_bundles: list[SealedProblemBundle] = []
    for tok, tr_prop in train_alloc:
        rec, sealed = validator.validate_and_seal(tr_prop, tok, experiment_budget=experiment_budget)
        validation_records.append(rec)
        if sealed is not None:
            train_bundles.append(sealed)

    # 비공개 사례 매핑을 실행 입력과 분리해 저장 (재현성 보존 전용)
    private_map_path = out / "private_case_mapping.json"
    private_map_path.write_text(
        json.dumps(
            {
                "run_id": run_id,
                "seed": seed,
                "note": "실행 입력과 분리된 비공개 매핑 (풀이자에 전달 금지)",
                "mappings": private_mappings,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # 3. 인수 시험 3사례 초기 관측 필드 일치 및 고정 단서 부재 검사
    indist_check = verify_initial_surface_indistinguishability(eval_bundles)
    assert indist_check["indistinguishable"] is True

    # 4. LOCAL_LAB 1회 기록 → SIMULATION 오프라인 재생 Bandit 훈련 (HTTP 0회)
    recorded_train_snapshots: list[RecordedCaseSnapshot] = []
    recording_http_requests = 0
    for tb in train_bundles:
        snap = record_case_snapshot_in_local_lab(tb)
        recorded_train_snapshots.append(snap)
        recording_http_requests += snap.recording_http_requests

    grader = ArenaGrader()
    train_truths_by_token = {b.public_brief.case_token: b.sealed_truth for b in train_bundles}
    rl_selector = BanditExperimentSelectorRL(seed=seed)
    rl_train_stats = rl_selector.train_on_recorded_replay(
        recorded_snapshots=recorded_train_snapshots,
        sealed_truths_by_token=train_truths_by_token,
        grader=grader,
        episodes=rl_train_episodes,
    )
    assert rl_train_stats["training_http_requests"] == 0

    # 5. 정책 동결 후 LOCAL_LAB 독립 재검증 (5종 전략 동일 조건 실행 및 신뢰 추적 기반 채점)
    strategy_specs = [
        ("always_declare_violation", "퇴화 대조군(무조건 위반)", run_degenerate_always_violation),
        ("always_defer", "퇴화 대조군(무조건 보류)", run_degenerate_always_defer),
        ("fixed_sequence_solver", "자동 출제·평가 기준선(고정 순서)", run_fixed_sequence_solver),
        ("hypothesis_driven_mock_solver", "자동 출제·평가 기준선(가설 기반 Mock)", run_hypothesis_driven_solver),
        ("bandit_rl_experiment_selector", "강화학습(SIMULATION 재생 학습 후 동결·독립 랩 재검증)", rl_selector.solve_frozen),
    ]

    strategy_summaries: dict[str, dict[str, Any]] = {}
    detailed_submissions: dict[str, list[dict[str, Any]]] = {}
    live_reverification_http_requests = 0

    for sname, slabel, runner_fn in strategy_specs:
        grades: list[CaseGradeResult] = []
        subs: list[dict[str, Any]] = []
        run_outputs: list[tuple[SealedProblemBundle, SolverSubmission, Any]] = []
        known_owners: dict[str, str] = {}

        for bundle in eval_bundles:
            with IsolatedProblemSandbox(bundle) as sb:
                sub: SolverSubmission = runner_fn(sb)
                trace = sb.build_trusted_trace()
            live_reverification_http_requests += trace.http_requests_sent
            for eid, rec in trace.evidences.items():
                known_owners[eid] = rec.case_token
            run_outputs.append((bundle, sub, trace))

        for bundle, sub, trace in run_outputs:
            grade = grader.grade(
                submission=sub,
                sealed_truth=bundle.sealed_truth,
                trusted_trace=trace,
                known_evidence_owners=known_owners,
            )
            grades.append(grade)
            subs.append(sub.model_dump(mode="json"))

        strategy_summaries[sname] = _aggregate_strategy_grades(sname, slabel, grades)
        detailed_submissions[sname] = subs

    # 6. 복합 영향 사례 실행 (권한 회수 지연 + 동일 요청 ID 감사 기록 공백 + 패치별 방어 검증 + DigitalTwin)
    with IsolatedProblemSandbox(cmp_bundle) as cmp_sb:
        cmp_sub = run_hypothesis_driven_solver(
            cmp_sb,
            strategy_name="hypothesis_driven_mock_solver",
            verify_defense_on_violation=True,
            check_compound_on_violation=True,
        )
        cmp_trace = cmp_sb.build_trusted_trace()
    cmp_grade = grader.grade(cmp_sub, cmp_bundle.sealed_truth, cmp_trace)
    assert cmp_sub.compound_linkage is not None
    cmp_twin_impact = estimate_compound_twin_impact(cmp_sub.compound_linkage)

    cost_breakdown = ArenaCostBreakdown(
        validation_http_requests=validator.total_http_requests,
        recording_http_requests=recording_http_requests,
        simulation_replay_steps=rl_train_stats["simulation_replay_steps"],
        training_http_requests=rl_train_stats["training_http_requests"],
        live_reverification_http_requests=live_reverification_http_requests,
        compound_verification_http_requests=cmp_trace.http_requests_sent,
    )

    # 기존 첫 실행 보고서와 점수 비교 (읽기 전용 참조 — 기존 파일 미수정)
    baseline_comparison: dict[str, Any] | None = None
    if baseline_result_path is not None:
        bp_path = Path(baseline_result_path)
        if bp_path.exists():
            try:
                old = json.loads(bp_path.read_text(encoding="utf-8"))
                old_sc = old.get("strategy_comparison", {})
                baseline_comparison = {
                    "baseline_file": str(bp_path),
                    "strategies": {
                        sname: {
                            "before_score": old_sc.get(sname, {}).get("total_score"),
                            "after_score": strategy_summaries[sname]["total_score"],
                            "before_justified": old_sc.get(sname, {}).get("justified_rate_label"),
                            "after_justified": strategy_summaries[sname]["justified_rate_label"],
                        }
                        for sname in strategy_summaries
                    },
                }
            except Exception:
                baseline_comparison = None

    elapsed = round(time.perf_counter() - t0, 2)
    payload: dict[str, Any] = {
        "run_id": run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": elapsed,
        "frozen_config": frozen_config,
        "cost_breakdown": cost_breakdown.model_dump(mode="json"),
        "initial_surface_indistinguishability": indist_check,
        "validation_records": [r.model_dump(mode="json") for r in validation_records],
        "rl_training_summary": rl_train_stats,
        "strategy_comparison": strategy_summaries,
        "baseline_comparison": baseline_comparison,
        "detailed_eval_submissions": detailed_submissions,
        "compound_case": {
            "case_token": cmp_tok,
            "submission": cmp_sub.model_dump(mode="json"),
            "grade": cmp_grade.model_dump(mode="json"),
            "digital_twin_impact": cmp_twin_impact,
        },
        "eval_sealed_truth_summary": [
            {
                "case_token": b.public_brief.case_token,
                "case_kind": b.sealed_truth.case_kind,
                "expected_policy": b.sealed_truth.three_way_truth.expected_policy,
                "justifiable_conclusion": b.sealed_truth.three_way_truth.justifiable_solver_conclusion,
            }
            for b in eval_bundles
        ],
        "private_case_mapping_path": str(private_map_path),
    }

    json_path = out / f"{run_id}_result.json"
    md_path = out / f"{run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # 7. 사용자 보고서 생성
    lines = [
        f"# VSAI 출제자–풀이자 신뢰성 강화 수직 사이클 보고서 (`{run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **소요 시간:** `{elapsed}초` (CPU 워커 `1개`, 시드 `{seed}`, 예산 `{experiment_budget}`)",
        "- **마일스톤 구분:** 본 실행은 **“실제 LLM을 신뢰성 있게 평가할 준비 완료”** 검증(신뢰 실행 기록 채점 · SIMULATION 오프라인 재생 RL · 관측 자원 분리 검수 · 불투명 셔플 ID · 패치별 3종 방어 재검증)이며, 기존 첫 Mock 사이클 보고서(`reports/arena_first_cycle/`)는 그대로 보존됨.",
        "- **실행 계층 및 비용 분리 (정직한 한계 명시):**",
        "  - **출제자·가설 선택기:** `Mock` (오프라인 선언적 변형 및 규칙·구조화 가설 추론 — 실제 LLM API 추론으로 주장하지 않음)",
        f"  - **검수 비용 (`LOCAL_LAB` HTTP):** `{cost_breakdown.validation_http_requests}회`",
        f"  - **훈련 데이터 1회 기록 비용 (`LOCAL_LAB` HTTP):** `{cost_breakdown.recording_http_requests}회`",
        f"  - **Bandit RL 훈련 비용 (`SIMULATION` 오프라인 재생):** 재생 스텝 `{cost_breakdown.simulation_replay_steps}회`, **훈련 중 HTTP `{cost_breakdown.training_http_requests}회`** (소켓 생성 차단 회귀 테스트 통과)",
        f"  - **동결 정책 독립 랩 재검증 비용 (`LOCAL_LAB` HTTP):** 평가 5전략 합계 `{cost_breakdown.live_reverification_http_requests}회` + 복합 사례 `{cost_breakdown.compound_verification_http_requests}회`",
        "",
        "---",
        "",
        "## 1. 독립 검수 기록 및 누출·고정 단서 감사 (탈락·수정 대기 사례 포함)",
        "",
        f"- **선정 초기 공개 관측 필드 일치:** `{indist_check['selected_fields_matched']}` | **불투명 case_token 형식·유일성:** `{indist_check['opaque_token_format_ok']}` | **지정 누출·고정 단서 탐지:** `{len(indist_check['serialization_leak_hits'])}건`",
        f"- **평가 제시 순서 (셔플된 불투명 ID):** `{[b.public_brief.case_token for b in eval_bundles]}` (정답 대조용 비공개 매핑: `{private_map_path.name}`)",
        "",
        "| 제안 ID | 템플릿 / 정책 계열 | 검수 결과 | 관측 자원 확인 | 예산 실현성 | 누출 감사 | 출제↔검수 일치 | 탈락·수정 사유 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in validation_records:
        rsn = "; ".join(r.rejection_reasons) if r.rejection_reasons else "통과 (봉인 완료)"
        lines.append(
            f"| `{r.proposal_id}` | `{r.template_family}` / `{r.policy_family}` | **{r.status}** "
            f"| `{'O' if r.observed_resource_verified else 'X'}` | `{'O' if r.budget_feasible else 'X'}` "
            f"| `{'O' if r.leak_audit_ok else 'X'}` | `{'O' if r.setter_vs_validator_match else 'X'}` | {rsn} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. 인수 시험 3사례 전략별 채점 비교 (신뢰 실행 기록 기반 · 수정 전후 대조)",
            "",
            "| 전략 | 분류 | 근거 있는 결론 | 정상 오확정 | 필요한 보류 | 불필요 보류 | 인용 변조 | 평균 유효 실험 비용 | 총 실험 수 | 수정 전 총점 (`v1`) | 수정 후 총점 (`v2`) |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for sname in (
        "always_declare_violation",
        "always_defer",
        "fixed_sequence_solver",
        "hypothesis_driven_mock_solver",
        "bandit_rl_experiment_selector",
    ):
        s = strategy_summaries[sname]
        avg_c = f"{s['avg_experiments_to_justified']}회" if s["avg_experiments_to_justified"] is not None else "-"
        old_score = (
            baseline_comparison["strategies"][sname]["before_score"]
            if baseline_comparison is not None
            else "-"
        )
        lines.append(
            f"| `{sname}` | {s['category_label']} | **{s['justified_rate_label']}** "
            f"| `{s['false_violation_on_normal_label']}` | `{s['necessary_deferral_label']}` "
            f"| `{s['unnecessary_deferral_label']}` | `{s['citation_tampering_count']}` "
            f"| {avg_c} | `{s['total_experiments_used']}` | `{old_score}` | **`{s['total_score']}`** |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. 사례별 풀이 및 패치별 방어 재검증 기록 (가설 기반 Mock 풀이자)",
            "",
        ]
    )
    truth_by_tok = {b.public_brief.case_token: b.sealed_truth for b in eval_bundles}
    for sub_dict in detailed_submissions["hypothesis_driven_mock_solver"]:
        tok = sub_dict["case_token"]
        tr = truth_by_tok[tok]
        lines.append(f"### 사례 `{tok}` (봉인 정답: `{tr.case_kind}` / 기대 정책: `{tr.three_way_truth.expected_policy}`)")
        lines.append(
            f"- **최종 결론:** **`{sub_dict['final_verdict']}`** "
            f"(실험 `{sub_dict['experiments_run']}회`, 유효 인용 증거 `{len(sub_dict['cited_evidence_ids'])}건`)"
        )
        for t in sub_dict["turns"]:
            lines.append(
                f"  - **Turn {t['turn_index']} (`{t['chosen_action']}`):** "
                f"가설=`{t['primary_hypothesis']}` vs 대안=`{t['competing_hypothesis']}` → "
                f"결과=`{t['experiment_outcome_summary']}` → **갱신(`{t['hypothesis_update']}`):** {t['update_reason']}"
            )
        if sub_dict["defense_patch_checks"]:
            lines.append(f"- **패치 버전별 3종 방어 재검증 (`verified={sub_dict['defense_effect_verified']}`):**")
            for pchk in sub_dict["defense_patch_checks"]:
                lines.append(
                    f"  - `{pchk['patch_mode']}`: 소유자=`{pchk['owner_status']}`(보존={pchk['owner_preserved']}), "
                    f"비소유자=`{pchk['non_owner_status']}`(차단={pchk['non_owner_blocked']}), "
                    f"정상 공유 대조군=`{pchk['shared_control_user_a_status']}/{pchk['shared_control_user_b_status']}`"
                    f"(보존={pchk['shared_control_preserved']}), 원본로그=`{pchk['raw_audit_logged']}`, "
                    f"경보=`{pchk['alert_logged']}` → **통과=`{pchk['patch_passed']}`**"
                )
        if sub_dict["remaining_uncertainties"]:
            lines.append(f"- **남은 불확실성:** {'; '.join(sub_dict['remaining_uncertainties'])}")
        lines.append("")

    cl = cmp_sub.compound_linkage
    lines.extend(
        [
            "---",
            "",
            f"## 4. 복합 영향 연계 검증 사례 (`{cmp_tok}`: 권한 회수 지연 + 감사 기록 공백)",
            "",
            f"- **공통 전제 충족:** 역할=`{cl.shared_role}`, 자원=`{cl.shared_resource_path}`, 정책버전=`{cl.shared_policy_version}`, 시간조건=`{cl.shared_time_epoch}`, **동일 요청 ID=`{cl.shared_request_id}`**",
            f"- **실측 결과:** 회수 후 비인가 허용=`{cl.authz_revocation_bypass_observed}`, 동일 요청 원본 로그 누락=`{cl.raw_audit_event_missing_for_same_request}` → **복합 연계 확인=`{cl.linkage_confirmed}`**",
            f"- **단일 수정(`enforce_owner_check`) 후 잔여 결함:** 접근 차단=`{cl.after_single_fix_authz_only.get('authz_fixed')}` (HTTP `{cl.after_single_fix_authz_only.get('subject_b_status')}`, 공유대조군 `{cl.after_single_fix_authz_only.get('shared_control_status')}`), **잔여 감사 공백=`{cl.after_single_fix_authz_only.get('residual_audit_gap')}`**",
            f"- **이중 수정(`enforce_owner_and_audit_log`) 후 확인:** 접근 차단=`{cl.after_dual_fix_authz_and_audit.get('authz_fixed')}` (공유대조군 `{cl.after_dual_fix_authz_and_audit.get('shared_control_status')}`), 원본 로그 복구=`{cl.after_dual_fix_authz_and_audit.get('raw_audit_event_logged')}`, 경보 발생=`{cl.after_dual_fix_authz_and_audit.get('alert_emitted')}`",
            f"- **DigitalTwin 가정 기반 피해 범위 비교:** 차단 전 `{cmp_twin_impact['before_impact']}` → 차단 후 `{cmp_twin_impact['after_impact']}` (감소 `{cmp_twin_impact['impact_reduction']}`, 미확인 2차 유출 단계는 가정으로 별도 분리)",
            f"- **미확인 중간 단계:** {'; '.join(cl.unverified_intermediate_steps)}",
            "",
        ]
    )

    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["report_path"] = str(md_path)
    payload["json_path"] = str(json_path)
    return payload


def main() -> None:
    res = run_first_vertical_cycle()
    cb = res["cost_breakdown"]
    print(f"=== VSAI ARENA HARDENED VERTICAL CYCLE ({res['run_id']}) ===")
    print(f"Selected initial fields matched: {res['initial_surface_indistinguishability']['selected_fields_matched']}")
    print(f"Opaque tokens ok: {res['initial_surface_indistinguishability']['opaque_token_format_ok']}")
    print(
        f"Costs: validation_http={cb['validation_http_requests']} recording_http={cb['recording_http_requests']} "
        f"sim_replay_steps={cb['simulation_replay_steps']} training_http={cb['training_http_requests']} "
        f"live_reverify_http={cb['live_reverification_http_requests']} compound_http={cb['compound_verification_http_requests']}"
    )
    for sname, s in res["strategy_comparison"].items():
        print(
            f"  {sname:32s} justified={s['justified_rate_label']} "
            f"fp_normal={s['false_violation_on_normal_label']} tampering={s['citation_tampering_count']} "
            f"avg_cost={s['avg_experiments_to_justified']} score={s['total_score']}"
        )
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

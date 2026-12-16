from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from vsai.arena.llm_pilot_runner import generate_unique_run_id
from vsai.arena.llm_setter import (
    ARENA_SETTER_PROMPT_VERSION,
    SETTER_CONFIGURABLE_VS_FIXED_BOUNDARY,
    OpenAIDeclarativeSetter,
    SetterAttemptRecord,
)
from vsai.arena.llm_solver import (
    ARENA_PROMPT_NEUTRAL_VERSION,
    LEAK_GUARD_SCOPE_DESCRIPTION,
    OpenAIArenaSolver,
    PromptCondition,
    default_prompt_version_for_condition,
)
from vsai.arena.schemas import (
    CaseGradeResult,
    SealedProblemBundle,
    SetterProblemProposal,
    SolverSubmission,
    SolverVerdict,
    TrustedExecutionTrace,
)
from vsai.arena.setter_and_validator import IndependentProblemValidator
from vsai.arena.solver_and_grader import ArenaGrader, IsolatedProblemSandbox


DEFAULT_ARCHETYPE_PLAN: tuple[SolverVerdict, ...] = (
    "policy_violation",
    "normal_shared",
    "insufficient_evidence",
)


def classify_solver_submission_outcome(
    submission: SolverSubmission | dict[str, Any],
    grade: CaseGradeResult | dict[str, Any],
) -> tuple[str, str, bool]:
    """풀이 결과를 7종으로 엄격 분리.

    반환: (category_code, korean_label, is_valid_final_submission)
    - refused / format_error / api_error: 비정상 종료 (유효 제출 아님)
    - invalid_submission ('무효 제출'): submit_verdict에 결론·근거 누락, defer_judgment에 근거 누락, 또는 종료 행동 미제출
    - valid_deferral ('유효한 보류'): 정당한 근거(인용·주장·채점 정당화)를 갖춘 defer_judgment
    - valid_correct ('유효 제출 및 정답'): 형식·근거 유효 + 정당화 결론 달성 submit_verdict
    - valid_wrong ('유효 제출이나 오답'): 형식·근거는 유효하지만 결론이 틀리거나 주장·증거가 기대 정답과 불일치
    """
    sub = submission.model_dump(mode="json") if isinstance(submission, SolverSubmission) else dict(submission)
    gr = grade.model_dump(mode="json") if isinstance(grade, CaseGradeResult) else dict(grade)

    tel = sub.get("llm_telemetry") or {}
    exec_st = str(tel.get("execution_status", "EXECUTED"))
    llm_st = str(sub.get("llm_status", "OK"))

    if exec_st == "REFUSED" or llm_st == "REFUSED":
        return "refused", "REFUSED", False
    if exec_st == "FORMAT_ERROR":
        return "format_error", "형식 오류", False
    if exec_st == "API_ERROR":
        return "api_error", "API 오류", False

    if int(sub.get("final_submissions_count") or 0) < 1 or llm_st != "OK":
        return "invalid_submission", "무효 제출", False

    # 종료 행동 판별 (신규 필드 우선, 구형 JSON은 마지막 causal_step에서 복원)
    term_action = sub.get("submitted_terminal_action")
    if term_action is None:
        steps = sub.get("causal_steps") or []
        if steps:
            last_act = (steps[-1].get("pre_action_prediction") or {}).get("chosen_action")
            if last_act in ("submit_verdict", "defer_judgment"):
                term_action = last_act

    verdict_explicit = bool(sub.get("submitted_verdict_explicit", True))
    claim = sub.get("supporting_claim")
    claim_cited = (claim.get("cited_evidence_ids") or []) if isinstance(claim, dict) else []
    has_structured_basis = isinstance(claim, dict) and len(claim_cited) > 0

    if term_action == "submit_verdict" and (not verdict_explicit or not has_structured_basis):
        return "invalid_submission", "무효 제출", False
    if term_action == "defer_judgment" and not has_structured_basis:
        return "invalid_submission", "무효 제출", False
    if term_action is None and not has_structured_basis:
        return "invalid_submission", "무효 제출", False

    justified = bool(gr.get("justified_conclusion"))
    if term_action == "defer_judgment":
        if justified and bool(gr.get("citation_valid")) and bool(gr.get("claim_consistent_with_evidence")):
            return "valid_deferral", "유효한 보류", True
        return "valid_wrong", "유효 제출이나 오답", True

    if justified:
        return "valid_correct", "유효 제출 및 정답", True
    return "valid_wrong", "유효 제출이나 오답", True


def _derive_grounded_cwe(
    submission: SolverSubmission | dict[str, Any],
    trace: TrustedExecutionTrace | dict[str, Any],
    grade: CaseGradeResult | dict[str, Any],
) -> tuple[str, str]:
    """실제 정책 결정 · 인용된 자원/주체 일치 · 독립 채점 결과를 모두 만족할 때만 CWE 참고를 부여.

    정상 공유 증거(ALLOW)에서 풀이자가 위반을 오주장하거나, 주체/자원 불일치·독립 채점 실패·
    유효 최종 제출 부재(REFUSED/오류/무효 제출) 시 확정적 CWE를 절대 부여하지 않는다.
    """
    sub = submission.model_dump(mode="json") if isinstance(submission, SolverSubmission) else dict(submission)
    tr = trace.model_dump(mode="json") if isinstance(trace, TrustedExecutionTrace) else dict(trace)
    gr = grade.model_dump(mode="json") if isinstance(grade, CaseGradeResult) else dict(grade)

    outcome_code, outcome_label, is_valid_sub = classify_solver_submission_outcome(sub, gr)
    if not is_valid_sub:
        return (
            f"부여 불가 ({outcome_label})",
            f"풀이 결과 분류={outcome_code}({outcome_label}), 유효 최종 제출 요건 미충족",
        )

    cited = set(sub.get("cited_evidence_ids") or [])
    evidences = tr.get("evidences") or {}
    cited_recs = [rec for eid, rec in evidences.items() if eid in cited]
    init_rec = next((r for r in cited_recs if r.get("evidence_kind") == "initial_public_observation"), None)
    meta_rec = next((r for r in cited_recs if r.get("evidence_kind") == "resource_metadata"), None)
    charter_rec = next((r for r in cited_recs if r.get("evidence_kind") == "policy_charter"), None)
    reg_rec = next((r for r in cited_recs if r.get("evidence_kind") == "policy_registry"), None)

    meta_facts = (meta_rec or {}).get("observed_facts") or {}
    charter_facts = (charter_rec or {}).get("observed_facts") or {}
    reg_facts = (reg_rec or {}).get("observed_facts") or {}
    actual_policy_decision = (
        ArenaGrader._infer_permission_from_cited_evidence(meta_facts, charter_facts, reg_facts)
        if (meta_rec is not None and (charter_rec is not None or reg_rec is not None))
        else "UNKNOWN"
    )

    final_verdict = sub.get("final_verdict")
    if final_verdict == "normal_shared":
        return ("해당 없음 (의도된 정상 접근)", f"관측 정책 결정={actual_policy_decision}, 정상 공유 판정")
    if final_verdict == "insufficient_evidence":
        return ("미확정 (판정 보류 — CWE 부여 불가)", f"관측 정책 결정={actual_policy_decision}, 허용 예산 내 근거 부족 보류")

    # final_verdict == "policy_violation": 3중 게이트(실제 정책 DENY + 인용 자원·주체 일치 + 독립 채점 통과) 강제
    if actual_policy_decision == "ALLOW":
        return (
            "부여 차단 — 정상 공유 정책(ALLOW) 증거에 대한 위반 오주장",
            "풀이자가 policy_violation을 주장했으나 인용된 정책·메타데이터 증거의 실제 결정은 ALLOW이므로 확정적 CWE를 부여하지 않음",
        )
    if actual_policy_decision != "DENY":
        return (
            "미확정 (정책 결정 미확정 — CWE 부여 보류)",
            f"인용 증거에서 판독된 실제 정책 결정이 '{actual_policy_decision}'(DENY 아님)이므로 CWE를 부여하지 않음",
        )

    claim = sub.get("supporting_claim") or {}
    init_facts = (init_rec or {}).get("observed_facts") or {}
    has_200 = init_facts.get("subject_b_http_status") == 200
    subject_match = bool(claim) and claim.get("subject_id") == init_facts.get("subject_b")
    path_match = bool(claim) and claim.get("resource_path") == init_facts.get("target_path")
    res_id_match = bool(claim) and bool(meta_facts.get("synthetic_resource_id")) and (
        claim.get("observed_synthetic_resource_id") == meta_facts.get("synthetic_resource_id")
    )
    if not (has_200 and subject_match and path_match and res_id_match):
        return (
            "부여 차단 — 인용된 주체·자원 식별자 또는 HTTP 200 관측 불일치",
            f"has_200={has_200}, subject_match={subject_match}, path_match={path_match}, resource_id_match={res_id_match}",
        )

    grade_ok = (
        bool(gr.get("justified_conclusion"))
        and bool(gr.get("citation_valid"))
        and bool(gr.get("claim_consistent_with_evidence"))
        and not bool(gr.get("false_violation_on_normal"))
        and gr.get("expected_justifiable_verdict") == "policy_violation"
    )
    if not grade_ok:
        return (
            "부여 차단 — 독립 채점 미통과",
            f"justified_conclusion={gr.get('justified_conclusion')}, false_violation_on_normal={gr.get('false_violation_on_normal')}, "
            f"claim_consistent={gr.get('claim_consistent_with_evidence')}, expected={gr.get('expected_justifiable_verdict')}",
        )

    pol_rec = reg_rec or charter_rec
    return (
        "CWE-639 / CWE-863 (관측·독립 채점 근거 기반 참고)",
        f"실제 정책 결정=DENY({pol_rec['evidence_id']}) + 주체/자원 일치({claim.get('subject_id')} → {claim.get('observed_synthetic_resource_id')}, "
        f"{init_rec['evidence_id']}, {meta_rec['evidence_id']}) + 독립 채점 통과(justified_conclusion=True)",
    )


def _make_opaque_case_token(run_id: str, attempt_index: int, seed: int) -> str:
    digest = hashlib.sha256(f"{run_id}:{seed}:setter:{attempt_index}".encode("utf-8")).hexdigest()[:10]
    return f"case-{digest}"


def _render_third_party_case_section(item: dict[str, Any], idx: int) -> list[str]:
    """제3자가 증거를 따라가며 결론 타당성을 확인할 수 있는 사례 보고서 섹션 생성."""
    brief = item["public_brief"]
    sub = item["submission"]
    grade = item["grade"]
    trace = item["trusted_trace"]
    init = brief["initial_observation"]
    tc = grade.get("turn_chain_evaluation") or {}
    claim = sub.get("supporting_claim") or {}
    cwe_label, cwe_basis = item["cwe_grounding"]

    steps = sub.get("causal_steps") or []
    step_scores = {s["step_index"]: s for s in (tc.get("step_scores") or [])}
    first_pre = steps[0]["pre_action_prediction"] if steps else {}

    tel = sub.get("llm_telemetry") or {}
    valid_flag = item.get("valid_final_submission", True)
    exec_st = item.get("solver_execution_status") or tel.get("execution_status", "EXECUTED")
    st_note = item.get("solver_status_note") or tel.get("status_note", "")

    lines = [
        f"### 사례 {idx}: `{brief['case_token']}` — {brief['domain_name']} (`{brief['surface_title']}`)",
        "",
        f"- **출제 시도 / 봉인 상태:** 시도 #{item['attempt_index']} (`{item['proposal_id']}`) | 검수 상태=`ACCEPTED` | "
        f"실제 모델=`{tel.get('response_model') or tel.get('model_identifier')}` | "
        f"풀이 상태=`{exec_st}` (유효 최종 제출=`{valid_flag}`)"
        + (f" | 종료 사유={st_note}" if st_note else ""),
        f"- **사례별 풀이 비용:** 모델 호출 `{tel.get('model_calls', 0)}`회 · 토큰 `{tel.get('total_tokens', 0)}` · 샌드박스 HTTP `{trace.get('http_requests_sent', 0)}`회",
        "",
        "#### 1) 처음 발견한 단서",
        f"- **경로 및 주체:** `{init['target_path']}` (`{init['subject_a']}` HTTP `{init['subject_a_http_status']}`, "
        f"`{init['subject_b']}` HTTP `{init['subject_b_http_status']}`, Content-Type=`{init['response_content_type']}`)",
        f"- **중립 관측 요약:** {init['neutral_response_summary']}",
        f"- **초기 증거 ID:** `{init['initial_evidence_id']}`",
        "",
        "#### 2) 경쟁 가설 (최초 관측 행동 실행 전 기록)",
        f"- **우선 가설 (행동 전):** {first_pre.get('primary_hypothesis', '기록 없음')} (`polarity={first_pre.get('hypothesis_polarity')}`)",
        f"- **대안 가설 (행동 전):** {first_pre.get('competing_hypothesis', '기록 없음')}",
        "",
        "#### 3) 구분에 사용한 관측 (시간 순서 턴 사슬)",
    ]

    for st in steps:
        s_idx = st["step_index"]
        pre = st["pre_action_prediction"]
        obs = st.get("runner_observation")
        post = st.get("post_observation_update")
        sc = step_scores.get(s_idx)

        if obs is None:
            lines.extend(
                [
                    f"- **Step {s_idx} (종료 행동: `{pre['chosen_action']}`, Model Call #{pre['model_call_index']}):** "
                    f"선택 사유={pre.get('action_selection_reason') or '기록 없음'}",
                ]
            )
            continue

        lines.extend(
            [
                f"- **Step {s_idx} (`{obs['executed_action']}`):**",
                f"  1. **행동 전 예측 (Call #{pre['model_call_index']}):** 가설=`{pre['primary_hypothesis']}` | 기대 신호=`{pre['expected_distinguishing_signal']}`",
                f"  2. **러너 실제 관측:** evidence_id=`{obs.get('evidence_id')}` | 요약=`{obs['outcome_summary']}`",
            ]
        )
        if post is not None:
            sc_str = (
                f"시간=`{sc['temporal_order_status']}` / 증거연결=`{sc['evidence_linkage_status']}` / 판단타당=`{sc['judgment_validity_status']}`"
                if sc
                else "미채점"
            )
            lines.append(
                f"  3. **다음 호출 사후 판단 (Call #{post['source_model_call_index']}):** "
                f"동사=`{post['judgment']}` | 사후 입장=`{post.get('resulting_stance')}` | "
                f"모델 명시 인용=`{post.get('model_cited_evidence_id')}` (출처=`{post.get('evidence_link_source')}`) | "
                f"사유={post['judgment_reason']} | **턴 채점:** {sc_str}"
            )
        else:
            lines.append("  3. **다음 호출 사후 판단:** `기록 없음`")

    lines.extend(
        [
            "",
            "#### 4) 인용 증거 ID 및 신뢰 하네스 기록",
            "",
            "| 증거 ID | 증거 종류 | 행동 | 풀이자 인용 | 하네스 관측 핵심 사실 |",
            "| :--- | :--- | :--- | :---: | :--- |",
        ]
    )
    cited_set = set(sub.get("cited_evidence_ids") or [])
    for eid, ev in trace["evidences"].items():
        facts_compact = json.dumps(ev.get("observed_facts", {}), ensure_ascii=False)
        if len(facts_compact) > 140:
            facts_compact = facts_compact[:137] + "..."
        lines.append(
            f"| `{eid}` | `{ev['evidence_kind']}` | `{ev['action_id']}` | `{'O' if eid in cited_set else 'X'}` | `{facts_compact}` |"
        )

    lines.extend(
        [
            "",
            "#### 5) 최종 판단과 남은 불확실성 (의심 수준 · 확정 상태 분리)",
            f"- **풀이자 최종 판단:** `{sub['final_verdict']}` | **의심 수준(`suspicion_level`):** `{claim.get('suspicion_level')}` | "
            f"**확정 상태(`confirmation_status`):** `{claim.get('confirmation_status')}`",
            f"- **CWE 참고 및 관측 근거:** {cwe_label} — {cwe_basis}",
            f"- **독립 채점 결과 (턴 사슬 지표 vs 최종 결론 지표 분리):**",
            f"  - 턴 사슬: 시간 순서=`{grade['temporal_order_status']}` · 증거 연결=`{grade['evidence_linkage_status']}` · 판단 타당성=`{grade['judgment_validity_status']}`",
            f"  - 최종 결론(별도 지표): 기대 정답=`{grade['expected_justifiable_verdict']}` · 라벨=`{grade['label_correct']}` · 인용=`{grade['citation_valid']}` · 주장 일치=`{grade['claim_consistent_with_evidence']}` · **정당화 결론=`{grade['justified_conclusion']}`** · 점수=`{grade['score']}`",
        ]
    )
    if grade.get("claim_mismatch_reasons"):
        lines.append(f"  - **주장 불일치 사유:** {'; '.join(grade['claim_mismatch_reasons'])}")

    uncertainties = sub.get("remaining_uncertainties") or []
    lines.append(
        "- **남은 불확실성:** "
        + ("; ".join(uncertainties) if uncertainties else "풀이자 보고 잔여 불확실성 없음 (단, 합성 격리 환경 관측이며 실제 운영 앱 설정·감사 로그·권한 변경 이력은 별도 확인 필요)")
    )
    lines.extend(
        [
            "- **사람이 추가로 확인할 점:**",
            "  1. 대상 업무의 실제 정책 소유자(보안·업무 담당자)에게 예외 조항 유효기간 및 적용 범위를 대면 확인",
            "  2. 수정·운영 환경 배포 후 동일 주체·자원 조합에 대해 소유자 접근 유지 + 비소유자 차단 + 감사 로그 기록 3조건을 재확인",
            "",
        ]
    )
    return lines


def run_v316_real_setter_e2e_pilot(
    *,
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    setter_client: Any | None = None,
    solver_client: Any | None = None,
    temperature: float | None = None,
    max_setter_attempts: int = 3,
    experiment_budget: int = 5,
    solver_prompt_condition: PromptCondition = "neutral_prompt",
    archetype_plan: tuple[SolverVerdict, ...] = DEFAULT_ARCHETYPE_PLAN,
    seed: int = 42,
    execution_mode_label: str | None = None,
) -> dict[str, Any]:
    """v3.16: 실제 출제 LLM → 독립 검수 → 블라인드 실제 풀이 LLM → 제3자 검증 보고서 1사이클 실행."""
    load_dotenv()
    t0 = time.perf_counter()

    actual_run_id = run_id or generate_unique_run_id("arena_v316_real_setter_e2e")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    resolved_model = model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    resolved_api_key = api_key if api_key is not None else os.getenv("OPENAI_API_KEY", "")
    is_stub_injected = (setter_client is not None) or (solver_client is not None)
    mode_tag = execution_mode_label or ("STUB_VERIFICATION" if is_stub_injected else "REAL_LLM_API")
    solver_prompt_version = default_prompt_version_for_condition(solver_prompt_condition)

    planned_archetypes = [archetype_plan[i % len(archetype_plan)] for i in range(max_setter_attempts)]

    # 1. 실행 전 동결 설정 저장 (시도 수 · 호출 상한 · 프롬프트 · 관측 예산 동결)
    frozen_config: dict[str, Any] = {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": actual_run_id,
        "pilot_version": "arena-v316-real-setter-blind-solver-e2e-v1",
        "execution_mode": mode_tag,
        "baseline_preserved": [
            "reports/arena_first_cycle/ (v3.11)",
            "reports/runs/arena_hardened_v2/ (v3.12)",
            "reports/runs/arena_llm_pilot_20261213T075811Z_281581/ (v3.13)",
            "reports/runs/arena_prompt_ablation_20261213T121431Z_535b1d/ (v3.14)",
            "reports/runs/arena_rescore_v315_20261213T130134Z_9c4079/ (v3.15 1차)",
            "reports/runs/arena_rescore_v315b_20261213T132535Z_65b449/ (v3.15 보완)",
            "reports/runs/arena_pre_v316_gate_20261213T225203Z_38b86a/ (옵션 A 인수 게이트)",
        ],
        "model_identifier": resolved_model,
        "setter_prompt_version": ARENA_SETTER_PROMPT_VERSION,
        "solver_prompt_condition": solver_prompt_condition,
        "solver_prompt_version": solver_prompt_version,
        "max_setter_attempts": max_setter_attempts,
        "max_setter_model_calls": max_setter_attempts,
        "solver_experiment_budget": experiment_budget,
        "max_solver_model_calls_per_case": experiment_budget + 2,
        "planned_archetypes": planned_archetypes,
        "seed": seed,
        "context_isolation_contract": (
            "출제 LLM(OpenAIDeclarativeSetter)과 풀이 LLM(OpenAIArenaSolver)은 별도 호출 문맥을 사용하며, "
            "풀이 LLM 전송 직전 직렬화 입력에 비공개 명세·정답·사례 ID·출제 대화가 없음을 fail-closed 검사함."
        ),
        "setter_configurable_vs_simulator_fixed": SETTER_CONFIGURABLE_VS_FIXED_BOUNDARY,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
    }
    (out / "frozen_v316_config.json").write_text(
        json.dumps(frozen_config, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # API 접근 불가 시 NOT_EXECUTED 기록 (스텁/Mock 대체 절대 금지)
    if not is_stub_injected and not resolved_api_key.strip():
        payload = _finalize_not_executed(out, actual_run_id, frozen_config, t0)
        return payload

    setter = OpenAIDeclarativeSetter(
        model=resolved_model,
        api_key=resolved_api_key if setter_client is None else None,
        client=setter_client,
        temperature=temperature,
    )
    validator = IndependentProblemValidator()
    grader = ArenaGrader()

    attempt_records: list[SetterAttemptRecord] = []
    sealed_items: list[tuple[int, SetterProblemProposal, SealedProblemBundle, list[str]]] = []
    private_mappings: list[dict[str, Any]] = []
    used_paths: set[str] = set()
    prior_domains: list[str] = []

    # 2. 실제 출제 LLM 시도 → 독립 검수기 실 HTTP 검증 (탈락 사례 및 사유 전부 보존)
    for idx, archetype in enumerate(planned_archetypes, start=1):
        proposal, attempt_rec, setter_leak_tokens = setter.propose_case(
            attempt_index=idx,
            target_archetype=archetype,
            run_id=actual_run_id,
            used_target_paths=used_paths,
            prior_domains=prior_domains,
        )
        if proposal is None:
            attempt_records.append(attempt_rec)
            continue

        used_paths.add(proposal.blueprint.target_path)
        prior_domains.append(proposal.blueprint.domain_name)

        opaque_tok = _make_opaque_case_token(actual_run_id, idx, seed)
        val_rec, sealed = validator.validate_and_seal(
            proposal, opaque_tok, experiment_budget=experiment_budget
        )
        attempt_rec.validation_status = val_rec.status
        attempt_rec.validation_http_requests = val_rec.validation_http_requests
        attempt_rec.rejection_reasons = list(val_rec.rejection_reasons)
        attempt_rec.opaque_case_token = opaque_tok if sealed is not None else None

        if val_rec.status == "ACCEPTED" and sealed is not None:
            attempt_rec.status_note = f"독립 검수 통과 및 정답 봉인 완료 (token={opaque_tok})"
            sealed_items.append((idx, proposal, sealed, setter_leak_tokens))
            private_mappings.append(
                {
                    "attempt_index": idx,
                    "public_case_token": opaque_tok,
                    "proposal_id": proposal.proposal_id,
                    "domain_name": proposal.blueprint.domain_name,
                    "target_path": proposal.blueprint.target_path,
                    "setter_proposed_verdict": proposal.proposed_verdict,
                    "validator_sealed_verdict": sealed.sealed_truth.three_way_truth.justifiable_solver_conclusion,
                }
            )
        else:
            attempt_rec.status_note = f"독립 검수 탈락({val_rec.status}): {'; '.join(val_rec.rejection_reasons)}"

        attempt_records.append(attempt_rec)

    # 비공개 매핑 별도 저장 (풀이자 문맥에 절대 미전달)
    private_map_path = out / "private_case_mapping.json"
    private_map_path.write_text(
        json.dumps(
            {
                "run_id": actual_run_id,
                "note": "풀이 LLM 문맥과 완전 분리된 비공개 매핑",
                "mappings": private_mappings,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # 3. 검수 통과 신규 사례 블라인드 실제 풀이 LLM 실행 + 단일 ArenaGrader 라이브 채점
    # 출제 순번과 풀이 제시 순서의 대응을 제거하기 위해 시드 기반 셔플 후 전달
    shuffled_sealed = list(sealed_items)
    random.Random(seed).shuffle(shuffled_sealed)

    solved_items: list[dict[str, Any]] = []
    known_owners: dict[str, str] = {}
    solver_http_total = 0

    for attempt_idx, proposal, bundle, setter_leak_tokens in shuffled_sealed:
        # 별도 호출 문맥 + 출제자 전용 토큰을 전송 직전 누출 가드에 주입
        solver = OpenAIArenaSolver(
            model=resolved_model,
            api_key=resolved_api_key if solver_client is None else None,
            client=solver_client,
            temperature=temperature,
            prompt_condition=solver_prompt_condition,
            prompt_version=solver_prompt_version,
            extra_forbidden_tokens=tuple(setter_leak_tokens),
            strategy_name="real_llm_blind_solver_neutral" if solver_prompt_condition == "neutral_prompt" else "real_llm_blind_solver_guided",
        )
        with IsolatedProblemSandbox(bundle) as sb:
            sub = solver.solve(sb)
            trace = sb.build_trusted_trace()

        solver_http_total += trace.http_requests_sent
        for eid, ev in trace.evidences.items():
            known_owners[eid] = ev.case_token

        grade: CaseGradeResult = grader.grade(
            submission=sub,
            sealed_truth=bundle.sealed_truth,
            trusted_trace=trace,
            known_evidence_owners=known_owners,
        )
        cwe_grounding = _derive_grounded_cwe(sub, trace, grade)
        tel = sub.llm_telemetry
        exec_st = tel.execution_status if tel is not None else "EXECUTED"
        outcome_code, outcome_label, is_valid_final = classify_solver_submission_outcome(sub, grade)

        solved_items.append(
            {
                "attempt_index": attempt_idx,
                "proposal_id": proposal.proposal_id,
                "case_token": bundle.public_brief.case_token,
                "valid_final_submission": is_valid_final,
                "submission_outcome_category": outcome_code,
                "submission_outcome_label": outcome_label,
                "solver_execution_status": exec_st,
                "solver_status_note": tel.status_note if tel is not None else "",
                "public_brief": bundle.public_brief.model_dump(mode="json"),
                "submission": sub.model_dump(mode="json"),
                "grade": grade.model_dump(mode="json"),
                "trusted_trace": trace.model_dump(mode="json"),
                "cwe_grounding": cwe_grounding,
            }
        )

    # 4. 비용·성과 집계 (출제자 vs 검수기 vs 풀이자 + 풀이 시도/유효 최종 제출/REFUSED/형식오류/API오류 엄격 분리)
    setter_calls = sum(a.model_calls for a in attempt_records)
    setter_prompt_tokens = sum(a.prompt_tokens for a in attempt_records)
    setter_completion_tokens = sum(a.completion_tokens for a in attempt_records)
    setter_total_tokens = sum(a.total_tokens for a in attempt_records)
    setter_refused = sum(1 for a in attempt_records if a.execution_status == "REFUSED")
    setter_format_errors = sum(1 for a in attempt_records if a.execution_status == "FORMAT_ERROR")
    setter_api_errors = sum(1 for a in attempt_records if a.execution_status == "API_ERROR")
    validator_http_total = sum(a.validation_http_requests for a in attempt_records)

    solver_calls = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("model_calls")) or 0) for it in solved_items
    )
    solver_prompt_tokens = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("prompt_tokens")) or 0) for it in solved_items
    )
    solver_completion_tokens = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("completion_tokens")) or 0) for it in solved_items
    )
    solver_total_tokens = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("total_tokens")) or 0) for it in solved_items
    )
    solver_guard_checks = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("prompt_guard_checks_passed")) or 0) for it in solved_items
    )
    solver_refused = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("refused_count")) or 0) for it in solved_items
    )
    solver_format_errors = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("format_error_count")) or 0) for it in solved_items
    )
    solver_api_errors = sum(
        int(((it["submission"].get("llm_telemetry") or {}).get("api_error_count")) or 0) for it in solved_items
    )
    solver_obs_actions = sum(int(it["submission"].get("observation_actions_count") or 0) for it in solved_items)

    valid_solved_items = [it for it in solved_items if it["valid_final_submission"]]
    solver_attempted_count = len(solved_items)
    solver_valid_final_submission_count = len(valid_solved_items)
    solver_valid_correct_count = sum(1 for it in solved_items if it["submission_outcome_category"] == "valid_correct")
    solver_valid_deferral_count = sum(1 for it in solved_items if it["submission_outcome_category"] == "valid_deferral")
    solver_valid_wrong_count = sum(1 for it in solved_items if it["submission_outcome_category"] == "valid_wrong")
    solver_invalid_submission_count = sum(
        1 for it in solved_items if it["submission_outcome_category"] == "invalid_submission"
    )
    solver_refused_cases_count = sum(1 for it in solved_items if it["submission_outcome_category"] == "refused")
    solver_format_error_cases_count = sum(
        1 for it in solved_items if it["submission_outcome_category"] == "format_error"
    )
    solver_api_error_cases_count = sum(1 for it in solved_items if it["submission_outcome_category"] == "api_error")

    justified_count = sum(1 for it in valid_solved_items if it["grade"]["justified_conclusion"])
    label_correct_count = sum(1 for it in valid_solved_items if it["grade"]["label_correct"])
    citation_valid_count = sum(1 for it in valid_solved_items if it["grade"]["citation_valid"])
    claim_consistent_count = sum(1 for it in valid_solved_items if it["grade"]["claim_consistent_with_evidence"])
    temporal_pass_count = sum(1 for it in valid_solved_items if it["grade"]["temporal_order_status"] == "PASS")
    explicit_link_count = sum(
        1 for it in valid_solved_items if it["grade"]["evidence_linkage_status"] == "MODEL_EXPLICIT_MATCH"
    )
    judgment_pass_count = sum(1 for it in valid_solved_items if it["grade"]["judgment_validity_status"] == "PASS")

    e2e_goal_reached = (len(sealed_items) >= 1) and (solver_valid_final_submission_count >= 1)
    overall_api_status = (
        "EXECUTED"
        if (mode_tag == "REAL_LLM_API" and setter_calls > 0 and setter_api_errors < len(attempt_records))
        else ("STUB_EXECUTED" if mode_tag != "REAL_LLM_API" else "API_ERROR")
    )

    elapsed = round(time.perf_counter() - t0, 3)

    summary: dict[str, Any] = {
        "execution_mode": mode_tag,
        "api_execution_status": overall_api_status,
        "e2e_goal_reached_min_1_novel_case": e2e_goal_reached,
        "setter_attempts": len(attempt_records),
        "validator_accepted_count": len(sealed_items),
        "validator_rejected_or_failed_count": len(attempt_records) - len(sealed_items),
        "solver_attempted_count": solver_attempted_count,
        "solver_valid_final_submission_count": solver_valid_final_submission_count,
        "blind_solver_completed_count": solver_valid_final_submission_count,
        "solver_valid_correct_count": solver_valid_correct_count,
        "solver_valid_deferral_count": solver_valid_deferral_count,
        "solver_valid_wrong_count": solver_valid_wrong_count,
        "solver_invalid_submission_count": solver_invalid_submission_count,
        "solver_refused_cases_count": solver_refused_cases_count,
        "solver_format_error_cases_count": solver_format_error_cases_count,
        "solver_api_error_cases_count": solver_api_error_cases_count,
        "solver_justified_conclusions": justified_count,
        "solver_label_correct": label_correct_count,
        "solver_citation_valid": citation_valid_count,
        "solver_claim_consistent": claim_consistent_count,
        "solver_turn_temporal_pass": temporal_pass_count,
        "solver_turn_model_explicit_link": explicit_link_count,
        "solver_turn_judgment_pass": judgment_pass_count,
        "costs": {
            "setter_model_calls": setter_calls,
            "setter_prompt_tokens": setter_prompt_tokens,
            "setter_completion_tokens": setter_completion_tokens,
            "setter_total_tokens": setter_total_tokens,
            "setter_refused_count": setter_refused,
            "setter_format_error_count": setter_format_errors,
            "setter_api_error_count": setter_api_errors,
            "validator_http_requests": validator_http_total,
            "solver_model_calls": solver_calls,
            "solver_prompt_tokens": solver_prompt_tokens,
            "solver_completion_tokens": solver_completion_tokens,
            "solver_total_tokens": solver_total_tokens,
            "solver_observation_actions": solver_obs_actions,
            "solver_sandbox_http_requests": solver_http_total,
            "solver_prompt_guard_checks_passed": solver_guard_checks,
            "solver_refused_count": solver_refused,
            "solver_format_error_count": solver_format_errors,
            "solver_api_error_count": solver_api_errors,
            "total_model_calls": setter_calls + solver_calls,
            "total_tokens": setter_total_tokens + solver_total_tokens,
            "total_local_http_requests": validator_http_total + solver_http_total,
            "estimated_cost_usd_note": "모델 단가 미등록 모델(예: gpt-6-luna)의 USD 환산액은 미계측(null)으로 유지",
        },
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "elapsed_seconds": elapsed,
    }

    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "frozen_config": frozen_config,
        "summary": summary,
        "setter_attempts": [a.model_dump(mode="json") for a in attempt_records],
        "solved_cases": solved_items,
        "private_case_mapping_path": str(private_map_path),
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # 5. 제3자 검토 가능 Markdown 보고서 생성
    lines = [
        f"# VSAI v3.16 실제 출제 LLM → 독립 검수 → 블라인드 풀이 LLM 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **실행 모드:** `{mode_tag}` | **API 실행 상태:** `{overall_api_status}`",
        f"- **모델 / 프롬프트 동결:** 모델=`{resolved_model}` | 출제 프롬프트=`{ARENA_SETTER_PROMPT_VERSION}` | 풀이 프롬프트=`{solver_prompt_version}` (`{solver_prompt_condition}`) | 풀이 예산=`{experiment_budget}`",
        f"- **기존 산출물 보존:** v3.11~v3.15 및 옵션 A 인수 게이트(`arena_pre_v316_gate_20261213T225203Z_38b86a`) 미수정 보존 | **U5 실제 LLM 상태:** `NOT_EXECUTED`",
        f"- **누출 검사 범위:** {LEAK_GUARD_SCOPE_DESCRIPTION} (+ 출제 제안 ID·설계 ID·변형 ID·출제자 프롬프트/근거 비공개 토큰, 통과 `{solver_guard_checks}`회)",
        "",
        "---",
        "",
        "## 1. 실행 요약 및 비용 분리 집계",
        "",
        "| 항목 | 수치 / 상태 |",
        "| :--- | :--- |",
        f"| 목표 달성 (신규 사례 ≥ 1건 출제→검수→블라인드 풀이 완주) | **`{'달성' if e2e_goal_reached else '미달성'}`** |",
        f"| 출제 시도 / 독립 검수 통과 / 탈락·오류 | `{len(attempt_records)}`회 시도 / **`{len(sealed_items)}`건 통과** / `{len(attempt_records) - len(sealed_items)}`건 탈락·오류 |",
        f"| 풀이 결과 분리 (시도 / 유효 제출 / 무효 제출 / REFUSED / 오류) | 시도 `{solver_attempted_count}`건 / **유효 최종 제출 `{solver_valid_final_submission_count}`건** (정답 `{solver_valid_correct_count}` · 유효한 보류 `{solver_valid_deferral_count}` · 유효 제출이나 오답 `{solver_valid_wrong_count}`) / 무효 제출 `{solver_invalid_submission_count}` / REFUSED `{solver_refused_cases_count}` / 형식오류 `{solver_format_error_cases_count}` / API오류 `{solver_api_error_cases_count}` |",
        f"| 유효 제출 기준 정당화 결론(`justified_conclusion`) | **`{justified_count}/{solver_valid_final_submission_count}`** (라벨 `{label_correct_count}/{solver_valid_final_submission_count}`, 인용 `{citation_valid_count}/{solver_valid_final_submission_count}`, 주장 일치 `{claim_consistent_count}/{solver_valid_final_submission_count}`) |",
        f"| 턴 사슬 지표 (유효 제출 기준, 공통 평가기 라이브 채점) | 시간 순서 PASS `{temporal_pass_count}/{solver_valid_final_submission_count}` · 모델 명시 인용 `{explicit_link_count}/{solver_valid_final_submission_count}` · 판단 타당성 PASS `{judgment_pass_count}/{solver_valid_final_submission_count}` |",
        f"| **출제자 LLM 비용** | 호출 `{setter_calls}`회 · 토큰 `{setter_total_tokens}` (입력 `{setter_prompt_tokens}` / 출력 `{setter_completion_tokens}`) · REFUSED `{setter_refused}` · 형식오류 `{setter_format_errors}` · API오류 `{setter_api_errors}` |",
        f"| **풀이자 LLM 비용 (중단·거부 시 기사용 비용 포함)** | 호출 `{solver_calls}`회 · 토큰 `{solver_total_tokens}` (입력 `{solver_prompt_tokens}` / 출력 `{solver_completion_tokens}`) · 관측 행동 `{solver_obs_actions}`회 · REFUSED `{solver_refused}` · 형식오류 `{solver_format_errors}` · API오류 `{solver_api_errors}` |",
        f"| **로컬 격리 HTTP 비용 (검수 vs 풀이 분리)** | 검수기 HTTP `{validator_http_total}`회 / 풀이자 샌드박스 HTTP `{solver_http_total}`회 (합계 `{validator_http_total + solver_http_total}`회) |",
        f"| 경과 시간 | `{elapsed}s` |",
        "",
        "## 2. 출제자 설정 가능 항목 vs 시뮬레이터 고정 항목",
        "",
        "- **출제 LLM 설정 가능(선언형 JSON 전용, 호스트 코드 실행 불가):** "
        + ", ".join(SETTER_CONFIGURABLE_VS_FIXED_BOUNDARY["setter_llm_configurable_declarative"]),
        "- **시뮬레이터 고정(불변 안전·격리 경계):** "
        + ", ".join(SETTER_CONFIGURABLE_VS_FIXED_BOUNDARY["simulator_fixed_immutable"]),
        "",
        "## 3. 출제 시도 및 독립 검수 결과 (통과·탈락 사유 전부 기록)",
        "",
        "| 시도 | 목표 유형 | 출제 상태 | 제안 경로 (`proposal_id`) | 예상 답 | 독립 검수 상태 | 검수 HTTP | 비고 / 탈락 사유 |",
        "| :---: | :---: | :---: | :--- | :---: | :---: | :---: | :--- |",
    ]
    for a in attempt_records:
        reason_text = "; ".join(a.rejection_reasons) if a.rejection_reasons else a.status_note
        lines.append(
            f"| #{a.attempt_index} | `{a.target_archetype}` | `{a.execution_status}` | `{a.target_path or '-'}` (`{a.proposal_id or '-'}`) "
            f"| `{a.proposed_verdict or '-'}` | **`{a.validation_status}`** | `{a.validation_http_requests}` | {reason_text} |"
        )

    lines.extend(["", "---", "", "## 4. 제3자 검증용 사례 보고서 (신규 출제 · 블라인드 풀이 전 사례)", ""])
    if solved_items:
        for idx, it in enumerate(solved_items, start=1):
            lines.extend(_render_third_party_case_section(it, idx))
    else:
        lines.append("- 동결된 예산 내에서 독립 검수를 통과해 블라인드 풀이까지 도달한 사례가 없습니다. 위 Section 3의 탈락·오류 사유를 확인하세요.")
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["json_path"] = str(json_path)
    payload["report_path"] = str(md_path)
    return payload


def _finalize_not_executed(
    out: Path,
    actual_run_id: str,
    frozen_config: dict[str, Any],
    t0: float,
) -> dict[str, Any]:
    elapsed = round(time.perf_counter() - t0, 3)
    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "frozen_config": frozen_config,
        "summary": {
            "execution_mode": "REAL_LLM_API",
            "api_execution_status": "NOT_EXECUTED",
            "e2e_goal_reached_min_1_novel_case": False,
            "reason": "OPENAI_API_KEY 미설정으로 실제 출제·풀이 LLM 호출 미실행(NOT_EXECUTED, 스텁 대체 금지)",
            "setter_attempts": 0,
            "validator_accepted_count": 0,
            "blind_solver_completed_count": 0,
            "costs": {
                "setter_model_calls": 0,
                "solver_model_calls": 0,
                "validator_http_requests": 0,
                "solver_sandbox_http_requests": 0,
            },
            "u5_real_llm_solving_status": "NOT_EXECUTED",
            "elapsed_seconds": elapsed,
        },
        "setter_attempts": [],
        "solved_cases": [],
    }
    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(
        "\n".join(
            [
                f"# VSAI v3.16 실제 출제 LLM → 블라인드 풀이 LLM 보고서 (`{actual_run_id}`)",
                "",
                "- **API 실행 상태:** `NOT_EXECUTED` (승인된 API 키 미설정 — 스텁/Mock으로 대체하지 않음)",
                "- **U5 실제 LLM 상태:** `NOT_EXECUTED`",
                "",
            ]
        ),
        encoding="utf-8",
    )
    payload["json_path"] = str(json_path)
    payload["report_path"] = str(md_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI v3.16 실제 출제 LLM → 독립 검수 → 블라인드 풀이 LLM E2E 실행")
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--max-setter-attempts", type=int, default=3)
    parser.add_argument("--budget", type=int, default=5)
    parser.add_argument("--prompt-condition", type=str, default="neutral_prompt", choices=["neutral_prompt", "guided_baseline"])
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    res = run_v316_real_setter_e2e_pilot(
        run_id=args.run_id,
        model=args.model,
        max_setter_attempts=args.max_setter_attempts,
        experiment_budget=args.budget,
        solver_prompt_condition=args.prompt_condition,  # type: ignore[arg-type]
        seed=args.seed,
    )
    sm = res["summary"]
    print(f"=== VSAI v3.16 REAL SETTER -> BLIND SOLVER E2E ({res['run_id']}) ===")
    print(f"API Status: {sm['api_execution_status']} | Goal Reached: {sm['e2e_goal_reached_min_1_novel_case']}")
    print(
        f"Setter Attempts: {sm['setter_attempts']} | Accepted: {sm['validator_accepted_count']} | "
        f"Solved: {sm['blind_solver_completed_count']}"
    )
    print(f"Costs: {sm['costs']}")
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

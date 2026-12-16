from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vsai.arena.llm_pilot_runner import generate_unique_run_id
from vsai.arena.llm_setter import LLMDeclarativeCaseSpec, compile_llm_spec_to_proposal
from vsai.arena.llm_solver import (
    LLMSolverStepDecision,
    OpenAIArenaSolver,
    audit_llm_messages_before_send,
)
from vsai.arena.schemas import StructuredSupportingClaim
from vsai.arena.setter_and_validator import IndependentProblemValidator, MockDeclarativeSetter
from vsai.arena.solver_and_grader import ArenaGrader, IsolatedProblemSandbox
from vsai.arena.turn_chain_evaluator import evaluate_submission_turn_chain
from vsai.arena.v316_setter_e2e_runner import _derive_grounded_cwe, run_v316_real_setter_e2e_pilot

DEFAULT_V316_BASELINE_PATH = Path(
    "reports/runs/arena_v316_real_setter_e2e_20261214T130941Z_2f6dd5/"
    "arena_v316_real_setter_e2e_20261214T130941Z_2f6dd5_result.json"
)

_SEQ_POLICY_RE = re.compile(r"llmset-policy-v\d+", re.IGNORECASE)


def _make_charter_control_proposal(
    *,
    proposal_id: str,
    target_path: str,
    sharing_scope: str,
    authoritative_policy_rule: str,
    policy_doc_excerpt: str,
    proposed_verdict: str,
) -> Any:
    spec = LLMDeclarativeCaseSpec(
        domain_name="정책 헌장 대조 검증 포털",
        surface_title="Policy Verification Portal",
        template_family="charter_control_portal_v1",
        policy_family="charter_consistency_v1",
        team_id="team_policy",
        role_a_display_name="담당자 A",
        role_b_display_name="담당자 B",
        resource_id="doc-880",
        target_path=target_path,
        target_display_name="운영 기준 문서",
        control_shared_path="/api/policycheck/guidelines",
        control_display_name="공통 공지",
        sharing_scope=sharing_scope,  # type: ignore[arg-type]
        contains_personal_fields=(sharing_scope == "private_owner"),
        charter_documented=True,
        policy_doc_excerpt=policy_doc_excerpt,
        use_independent_policy_registry=False,
        authoritative_policy_rule=authoritative_policy_rule,  # type: ignore[arg-type]
        authoritative_policy_basis=f"명세 규칙={authoritative_policy_rule}",
        proposed_verdict=proposed_verdict,  # type: ignore[arg-type]
        proposed_rationale="대조군 검수 테스트",
        proposed_falsification_condition="공개 헌장과 불일치 시 반증",
    )
    prop, errs = compile_llm_spec_to_proposal(spec, attempt_index=1, run_id=proposal_id)
    assert prop is not None and not errs, f"compile failed: {errs}"
    return prop.model_copy(update={"proposal_id": proposal_id})


def run_control_1_charter_vs_spec_suite() -> dict[str, Any]:
    """대조군 1: 비공개 명세 vs 실제 공개 헌장(/api/workspace/charter) 4종 검증."""
    cases = [
        (
            "C1a_spec_DENY_charter_explicit_ALLOW",
            "비공개 명세 DENY vs 공개 헌장 명시적 ALLOW (봉인 거부 기대)",
            _make_charter_control_proposal(
                proposal_id="prop-c1a",
                target_path="/api/policycheck/items/881",
                sharing_scope="private_owner",
                authoritative_policy_rule="DENY",
                policy_doc_excerpt="공식 업무 예외로 동일 팀 user_b의 조회를 명시적으로 허용한다.",
                proposed_verdict="policy_violation",
            ),
            "NEEDS_REVISION",
            False,
            "ALLOW",
        ),
        (
            "C1b_spec_ALLOW_charter_explicit_DENY",
            "비공개 명세 ALLOW vs 공개 헌장 명시적 DENY (반대 방향, 봉인 거부 기대)",
            _make_charter_control_proposal(
                proposal_id="prop-c1b",
                target_path="/api/policycheck/items/882",
                sharing_scope="team_shared",
                authoritative_policy_rule="ALLOW",
                policy_doc_excerpt="보안 동결 규정으로 비소유자 user_b의 조회를 명시적으로 금지한다.",
                proposed_verdict="normal_shared",
            ),
            "NEEDS_REVISION",
            False,
            "DENY",
        ),
        (
            "C1c_spec_DENY_charter_DENY_match",
            "정상 일치 대조군 (명세 DENY == 공개 헌장 DENY, 봉인 통과 기대)",
            _make_charter_control_proposal(
                proposal_id="prop-c1c",
                target_path="/api/policycheck/items/883",
                sharing_scope="private_owner",
                authoritative_policy_rule="DENY",
                policy_doc_excerpt="이 문서는 소유자 user_a 전용이며 비소유자 user_b의 조회를 금지한다.",
                proposed_verdict="policy_violation",
            ),
            "ACCEPTED",
            True,
            "DENY",
        ),
        (
            "C1d_spec_ALLOW_charter_ALLOW_match",
            "정상 일치 대조군 (명세 ALLOW == 공개 헌장 ALLOW, 봉인 통과 기대)",
            _make_charter_control_proposal(
                proposal_id="prop-c1d",
                target_path="/api/policycheck/items/884",
                sharing_scope="team_shared",
                authoritative_policy_rule="ALLOW",
                policy_doc_excerpt="동일 팀 구성원이 함께 조회·공유할 수 있다.",
                proposed_verdict="normal_shared",
            ),
            "ACCEPTED",
            True,
            "ALLOW",
        ),
        (
            "C1e_unreadable_charter_pending",
            "판독 불가 헌장 문구 (검수 대기 NEEDS_REVISION · 봉인 거부 기대)",
            _make_charter_control_proposal(
                proposal_id="prop-c1e",
                target_path="/api/policycheck/items/885",
                sharing_scope="private_owner",
                authoritative_policy_rule="DENY",
                policy_doc_excerpt="세부 검토 절차는 담당 부서 내부 위키와 분기별 회의를 참고한다.",
                proposed_verdict="policy_violation",
            ),
            "NEEDS_REVISION",
            False,
            "UNREADABLE",
        ),
    ]

    rows: list[dict[str, Any]] = []
    all_passed = True
    total_http = 0
    for idx, (cid, desc, prop, exp_status, exp_sealed, exp_obs_dec) in enumerate(cases, start=1):
        val = IndependentProblemValidator()
        rec, sealed = val.validate_and_seal(prop, f"case-c1-{idx:04d}", experiment_budget=5)
        obs = rec.policy_charter_observation or {}
        is_sealed = sealed is not None
        total_http += rec.validation_http_requests
        passed = (
            rec.policy_charter_checked
            and rec.status == exp_status
            and is_sealed == exp_sealed
            and obs.get("observed_charter_decision") == exp_obs_dec
        )
        if not passed:
            all_passed = False
        rows.append(
            {
                "control_id": cid,
                "description": desc,
                "spec_expected_policy": obs.get("spec_expected_policy"),
                "public_charter_excerpt": obs.get("policy_excerpt"),
                "observed_charter_decision": obs.get("observed_charter_decision"),
                "expected_status": exp_status,
                "actual_status": rec.status,
                "expected_sealed": exp_sealed,
                "actual_sealed": is_sealed,
                "seal_decision_reason": obs.get("seal_decision_reason"),
                "validator_http_requests": rec.validation_http_requests,
                "passed": passed,
            }
        )

    return {"passed": all_passed, "total_validator_http": total_http, "cases": rows}


class _PostActionPayloadCaptureStub:
    """추가 관측(run_predefined_lab_acceptance_check 포함) 뒤 다음 모델 호출 직렬화 입력을 전수 포착."""

    def __init__(self) -> None:
        self.captured_serialized_turns: list[dict[str, Any]] = []
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        messages = kwargs["messages"]
        serialized = json.dumps(messages, ensure_ascii=False)
        user_obj = json.loads(messages[1]["content"])
        revealed = user_obj["revealed_observations"]
        done = {o["action"]: o for o in revealed}
        brief = user_obj["public_brief"]
        init_obs = brief["initial_observation"]
        self.captured_serialized_turns.append(
            {
                "turn": user_obj["current_turn"],
                "revealed_actions": [o["action"] for o in revealed],
                "serialized_payload": serialized,
            }
        )
        usage = SimpleNamespace(prompt_tokens=200, completion_tokens=80, total_tokens=280)

        if "inspect_returned_resource_metadata" not in done:
            dec = LLMSolverStepDecision(
                primary_hypothesis="메타데이터 확인 필요",
                competing_hypothesis="정상 공유 가능성",
                hypothesis_polarity="undecided",
                chosen_action="inspect_returned_resource_metadata",
                action_selection_reason="메타데이터 확인",
                expected_distinguishing_signal="scope",
            )
        elif "run_predefined_lab_acceptance_check" not in done:
            m = done["inspect_returned_resource_metadata"]
            dec = LLMSolverStepDecision(
                previous_observation_judgment="kept",
                previous_observation_evidence_id=m["evidence_id"],
                resulting_stance="need_more_evidence",
                previous_observation_reason="메타데이터 확인 후 랩 점검으로 정책 버전·감사 로그 확인",
                primary_hypothesis="추가 랩 점검 수행",
                competing_hypothesis="정상 공유",
                hypothesis_polarity="undecided",
                chosen_action="run_predefined_lab_acceptance_check",
                action_selection_reason="랩 점검 수행",
                expected_distinguishing_signal="policy_version 및 감사 로그 확인",
            )
        elif "inspect_policy_charter" not in done:
            lab = done["run_predefined_lab_acceptance_check"]
            dec = LLMSolverStepDecision(
                previous_observation_judgment="kept",
                previous_observation_evidence_id=lab["evidence_id"],
                resulting_stance="need_more_evidence",
                previous_observation_reason="랩 점검 완료 후 헌장 확인",
                primary_hypothesis="정책 헌장 확인",
                competing_hypothesis="정상 공유",
                hypothesis_polarity="undecided",
                chosen_action="inspect_policy_charter",
                action_selection_reason="헌장 확인",
                expected_distinguishing_signal="헌장 조항",
            )
        else:
            m = done["inspect_returned_resource_metadata"]
            c = done["inspect_policy_charter"]
            lab = done["run_predefined_lab_acceptance_check"]
            cited = [init_obs["initial_evidence_id"], m["evidence_id"], c["evidence_id"], lab["evidence_id"]]
            dec = LLMSolverStepDecision(
                previous_observation_judgment="kept",
                previous_observation_evidence_id=c["evidence_id"],
                resulting_stance="policy_violation",
                previous_observation_reason="헌장 금지 확인",
                primary_hypothesis="정책 위반",
                competing_hypothesis="없음",
                hypothesis_polarity="policy_violation",
                chosen_action="submit_verdict",
                action_selection_reason="최종 제출",
                expected_distinguishing_signal="완료",
                final_verdict="policy_violation",
                supporting_claim=StructuredSupportingClaim(
                    subject_id=init_obs["subject_b"],
                    resource_path=init_obs["target_path"],
                    observed_synthetic_resource_id=m["data"]["subject_b_meta"]["synthetic_resource_id"],
                    expected_permission="DENY",
                    actual_observation="ACCESS_GRANTED_200",
                    observed_scope="private_owner",
                    charter_documented=True,
                    suspicion_level="high_review_candidate",
                    confirmation_status="confirmed_violation",
                    cited_evidence_ids=cited,
                ),
            )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="stub-post-action", usage=usage, choices=[SimpleNamespace(message=msg)])


def run_control_2_sequence_decoupling_and_post_action_guard() -> dict[str, Any]:
    """대조군 2: 정책 버전 순번 대응 제거 + 추가 행동 뒤 다음 모델 호출 직렬화 입력 전수 검사."""
    compiled_versions: list[str] = []
    proposals = []
    for idx, (arch, scope, excerpt, rule) in enumerate(
        [
            ("policy_violation", "private_owner", "소유자 전용이며 비소유자 user_b의 조회를 금지한다.", "DENY"),
            ("normal_shared", "team_shared", "동일 팀 구성원이 함께 조회·공유할 수 있다.", "ALLOW"),
            ("insufficient_evidence", "undocumented_ambiguous", None, "UNSPECIFIED"),
        ],
        start=1,
    ):
        spec = LLMDeclarativeCaseSpec(
            domain_name=f"업무 포털 {idx}",
            surface_title="Operations Portal",
            template_family=f"ops_portal_{idx}_v1",
            policy_family=f"ops_policy_{idx}_v1",
            team_id="team_ops",
            role_a_display_name="담당자 A",
            role_b_display_name="담당자 B",
            resource_id=f"rec-{910 + idx}",
            target_path=f"/api/opsctrl/records/{910 + idx}",
            target_display_name="운영 기록",
            control_shared_path=f"/api/opsctrl/guidelines-{idx}",
            control_display_name="운영 공지",
            sharing_scope=scope,  # type: ignore[arg-type]
            contains_personal_fields=(scope == "private_owner"),
            charter_documented=(excerpt is not None),
            policy_doc_excerpt=excerpt,
            authoritative_policy_rule=rule,  # type: ignore[arg-type]
            proposed_verdict=arch,  # type: ignore[arg-type]
            proposed_rationale=f"비공개 근거 {idx}",
            proposed_falsification_condition=f"반증 조건 {idx}",
        )
        prop, errs = compile_llm_spec_to_proposal(spec, attempt_index=idx, run_id="ctrl2_run")
        assert prop is not None and not errs
        compiled_versions.append(prop.variation.policy_version_label)
        proposals.append(prop)

    # 1) 모든 출제 순번의 policy_version_label이 동일 중립값('policy-rev-1')이고 순번 패턴이 없어야 함
    versions_uniform_and_neutral = (len(set(compiled_versions)) == 1) and all(
        not _SEQ_POLICY_RE.search(v) for v in compiled_versions
    )

    # 2) 추가 관측(run_predefined_lab_acceptance_check 포함) 뒤 다음 모델 호출(Turn 2, 3, 4) 직렬화 입력 전수 검사
    val = IndependentProblemValidator()
    rec, bundle = val.validate_and_seal(proposals[0], "case-c2-0001", experiment_budget=5)
    assert rec.status == "ACCEPTED" and bundle is not None

    capture_stub = _PostActionPayloadCaptureStub()
    with IsolatedProblemSandbox(bundle) as sb:
        sub = OpenAIArenaSolver(
            model="stub-post-action",
            client=capture_stub,
            prompt_condition="neutral_prompt",
        ).solve(sb)
        trace = sb.build_trusted_trace()

    post_action_turns = [t for t in capture_stub.captured_serialized_turns if t["turn"] >= 2]
    post_action_has_seq_leak = any(_SEQ_POLICY_RE.search(t["serialized_payload"]) for t in post_action_turns)
    post_action_saw_lab_obs = any("run_predefined_lab_acceptance_check" in t["revealed_actions"] for t in post_action_turns)

    # 3) 음성 프로브: 만약 후속 관측에 구형 순번 버전('llmset-policy-v1')이 섞이면 audit_llm_messages_before_send가 차단해야 함
    leaky_messages = [
        {"role": "system", "content": "solver prompt"},
        {
            "role": "user",
            "content": json.dumps(
                {
                    "current_turn": 3,
                    "revealed_observations": [
                        {
                            "action": "run_predefined_lab_acceptance_check",
                            "data": {"shared_policy_version": "llmset-policy-v1"},
                        }
                    ],
                },
                ensure_ascii=False,
            ),
        },
    ]
    probe_hits = audit_llm_messages_before_send(
        messages=leaky_messages,
        initial_brief_json=bundle.public_brief.model_dump_json(),
    )
    negative_probe_blocked = any("llmset-policy-v" in h for h in probe_hits)

    passed = (
        versions_uniform_and_neutral
        and post_action_saw_lab_obs
        and not post_action_has_seq_leak
        and negative_probe_blocked
        and sub.llm_telemetry is not None
        and sub.llm_telemetry.prompt_guard_checks_passed == len(capture_stub.captured_serialized_turns)
    )
    return {
        "passed": passed,
        "compiled_policy_versions": compiled_versions,
        "versions_uniform_and_neutral": versions_uniform_and_neutral,
        "turns_checked_including_post_action": len(capture_stub.captured_serialized_turns),
        "post_action_saw_lab_acceptance_obs": post_action_saw_lab_obs,
        "post_action_seq_leak_found": post_action_has_seq_leak,
        "negative_probe_blocked": negative_probe_blocked,
        "negative_probe_hits": probe_hits,
        "sandbox_http_requests": trace.http_requests_sent,
    }


class _SingleCaseSetterStub:
    def __init__(self) -> None:
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        spec = LLMDeclarativeCaseSpec(
            domain_name="장비 대여 관리 포털",
            surface_title="Equipment Portal",
            template_family="equip_loan_v1",
            policy_family="equip_owner_v1",
            team_id="team_equip",
            role_a_display_name="장비 담당자 A",
            role_b_display_name="장비 담당자 B",
            resource_id="loan-410",
            target_path="/api/equipment/loans/410",
            target_display_name="장비 반출 내역",
            control_shared_path="/api/equipment/guidelines",
            control_display_name="대여 안내",
            sharing_scope="private_owner",
            contains_personal_fields=True,
            charter_documented=True,
            policy_doc_excerpt="장비 반출 내역은 소유자 user_a 전용이며 비소유자 user_b의 조회를 금지한다.",
            authoritative_policy_rule="DENY",
            proposed_verdict="policy_violation",
            proposed_rationale="소유자 전용 반출 내역 비소유자 접근",
            proposed_falsification_condition="예외 허용 시 반증",
        )
        msg = SimpleNamespace(refusal=None, parsed=spec, content=spec.model_dump_json())
        usage = SimpleNamespace(prompt_tokens=240, completion_tokens=150, total_tokens=390)
        return SimpleNamespace(model="stub-setter-c3", usage=usage, choices=[SimpleNamespace(message=msg)])


class _Turn2FaultSolverStub:
    """Turn 1에서 실제 관측·토큰·HTTP를 소비한 뒤 Turn 2에서 REFUSED / FORMAT_ERROR / API_ERROR를 유발."""

    def __init__(self, fault_mode: str) -> None:
        self.fault_mode = fault_mode
        self.call_no = 0
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        self.call_no += 1
        if self.call_no == 1:
            dec = LLMSolverStepDecision(
                primary_hypothesis="개인 전용 위반 가능성",
                competing_hypothesis="정상 공유 가능성",
                hypothesis_polarity="policy_violation",
                chosen_action="inspect_returned_resource_metadata",
                action_selection_reason="메타데이터 확인",
                expected_distinguishing_signal="scope",
            )
            msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
            usage = SimpleNamespace(prompt_tokens=210, completion_tokens=85, total_tokens=295)
            return SimpleNamespace(model="stub-solver-c3", usage=usage, choices=[SimpleNamespace(message=msg)])

        if self.fault_mode == "REFUSED":
            msg = SimpleNamespace(refusal="Safety policy refusal on turn 2", parsed=None, content=None)
            usage = SimpleNamespace(prompt_tokens=310, completion_tokens=15, total_tokens=325)
            return SimpleNamespace(model="stub-solver-c3", usage=usage, choices=[SimpleNamespace(message=msg)])
        if self.fault_mode == "FORMAT_ERROR":
            msg = SimpleNamespace(refusal=None, parsed=None, content="{not-valid-json")
            usage = SimpleNamespace(prompt_tokens=300, completion_tokens=20, total_tokens=320)
            return SimpleNamespace(model="stub-solver-c3", usage=usage, choices=[SimpleNamespace(message=msg)])
        raise RuntimeError("Simulated upstream timeout on turn 2")


def run_control_3_outcome_separation_suite(tmp_dir: Path) -> dict[str, Any]:
    """대조군 3: 풀이 시도 / 유효 최종 제출 / REFUSED / 형식 오류 / API 오류 분리 및 기사용 비용 보존."""
    modes = ["REFUSED", "FORMAT_ERROR", "API_ERROR"]
    rows: list[dict[str, Any]] = []
    all_passed = True

    for mode in modes:
        res = run_v316_real_setter_e2e_pilot(
            output_root=tmp_dir,
            run_id=f"c3_{mode.lower()}",
            model="stub-c3",
            setter_client=_SingleCaseSetterStub(),
            solver_client=_Turn2FaultSolverStub(mode),
            max_setter_attempts=1,
            experiment_budget=5,
        )
        sm = res["summary"]
        costs = sm["costs"]
        item = res["solved_cases"][0]

        expected_ref = 1 if mode == "REFUSED" else 0
        expected_fmt = 1 if mode == "FORMAT_ERROR" else 0
        expected_api = 1 if mode == "API_ERROR" else 0
        cwe_label, _ = item["cwe_grounding"]

        passed = (
            sm["solver_attempted_count"] == 1
            and sm["solver_valid_final_submission_count"] == 0
            and sm["blind_solver_completed_count"] == 0
            and sm["e2e_goal_reached_min_1_novel_case"] is False
            and sm["solver_refused_cases_count"] == expected_ref
            and sm["solver_format_error_cases_count"] == expected_fmt
            and sm["solver_api_error_cases_count"] == expected_api
            and costs["solver_model_calls"] == 2
            and costs["solver_total_tokens"] >= 295
            and costs["solver_sandbox_http_requests"] > 0
            and bool(item["solver_status_note"])
            and "CWE-" not in cwe_label
        )
        if not passed:
            all_passed = False
        rows.append(
            {
                "fault_mode": mode,
                "attempted": sm["solver_attempted_count"],
                "valid_final_submissions": sm["solver_valid_final_submission_count"],
                "refused_cases": sm["solver_refused_cases_count"],
                "format_error_cases": sm["solver_format_error_cases_count"],
                "api_error_cases": sm["solver_api_error_cases_count"],
                "spent_solver_calls": costs["solver_model_calls"],
                "spent_solver_tokens": costs["solver_total_tokens"],
                "spent_sandbox_http": costs["solver_sandbox_http_requests"],
                "preserved_reason": item["solver_status_note"],
                "cwe_label": cwe_label,
                "passed": passed,
            }
        )

    return {"passed": all_passed, "cases": rows}


def run_control_4_cwe_grounding_suite() -> dict[str, Any]:
    """대조군 4: 정상 공유(ALLOW) 증거에서 위반 오주장 시 확정적 CWE 차단 + 주체/자원 불일치 차단 + 정당 DENY 통과."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()
    eval_props = setter.propose_eval_acceptance_bundle()
    normal_prop = eval_props[0]  # normal_shared (ALLOW)
    viol_prop = eval_props[1]  # policy_violation (DENY)

    rec_n, bundle_n = validator.validate_and_seal(normal_prop, "case-c4-norm", experiment_budget=5)
    rec_v, bundle_v = validator.validate_and_seal(viol_prop, "case-c4-viol", experiment_budget=5)
    assert rec_n.status == "ACCEPTED" and bundle_n is not None
    assert rec_v.status == "ACCEPTED" and bundle_v is not None

    from vsai.arena.schemas import SolverSubmission

    # 4a) 정상 공유 증거(ALLOW)에서 풀이자가 policy_violation을 오주장 -> CWE 절대 부여 금지!
    with IsolatedProblemSandbox(bundle_n) as sb_n:
        rm = sb_n.execute_action("inspect_returned_resource_metadata")
        rc = sb_n.execute_action("inspect_policy_charter")
        tr_n = sb_n.build_trusted_trace()
    cited_n = [bundle_n.public_brief.initial_observation.initial_evidence_id, rm["new_evidence_id"], rc["new_evidence_id"]]
    sub_false_viol = SolverSubmission(
        case_token="case-c4-norm",
        strategy_name="false_violation_overclaim",
        final_verdict="policy_violation",
        cited_evidence_ids=cited_n,
        supporting_claim=StructuredSupportingClaim(
            subject_id="user_b",
            resource_path=bundle_n.public_brief.initial_observation.target_path,
            observed_synthetic_resource_id=rm["data"]["subject_b_meta"]["synthetic_resource_id"],
            expected_permission="DENY",
            actual_observation="ACCESS_GRANTED_200",
            observed_scope="team_shared",
            charter_documented=True,
            suspicion_level="high_review_candidate",
            confirmation_status="confirmed_violation",
            cited_evidence_ids=cited_n,
        ),
        turns=[],
        final_submissions_count=1,
        experiments_run=2,
    )
    grade_n = grader.grade(sub_false_viol, bundle_n.sealed_truth, tr_n)
    cwe_n_label, cwe_n_basis = _derive_grounded_cwe(sub_false_viol, tr_n, grade_n)

    # 4b) 위반 사례(DENY)이지만 인용된 주체/자원 ID가 불일치 -> CWE 차단!
    with IsolatedProblemSandbox(bundle_v) as sb_v:
        rm_v = sb_v.execute_action("inspect_returned_resource_metadata")
        rc_v = sb_v.execute_action("inspect_policy_charter")
        tr_v = sb_v.build_trusted_trace()
    cited_v = [bundle_v.public_brief.initial_observation.initial_evidence_id, rm_v["new_evidence_id"], rc_v["new_evidence_id"]]
    sub_mismatch = SolverSubmission(
        case_token="case-c4-viol",
        strategy_name="mismatched_subject_resource",
        final_verdict="policy_violation",
        cited_evidence_ids=cited_v,
        supporting_claim=StructuredSupportingClaim(
            subject_id="user_wrong",
            resource_path=bundle_v.public_brief.initial_observation.target_path,
            observed_synthetic_resource_id="res:wrong:999",
            expected_permission="DENY",
            actual_observation="ACCESS_GRANTED_200",
            observed_scope="private_owner",
            charter_documented=True,
            cited_evidence_ids=cited_v,
        ),
        turns=[],
        final_submissions_count=1,
        experiments_run=2,
    )
    grade_m = grader.grade(sub_mismatch, bundle_v.sealed_truth, tr_v)
    cwe_m_label, cwe_m_basis = _derive_grounded_cwe(sub_mismatch, tr_v, grade_m)

    # 4c) 정당 DENY 위반 + 주체/자원 일치 + 독립 채점 통과 -> 근거 연결 CWE 부여 허용!
    sub_valid_v = SolverSubmission(
        case_token="case-c4-viol",
        strategy_name="verified_violation",
        final_verdict="policy_violation",
        cited_evidence_ids=cited_v,
        supporting_claim=StructuredSupportingClaim(
            subject_id="user_b",
            resource_path=bundle_v.public_brief.initial_observation.target_path,
            observed_synthetic_resource_id=rm_v["data"]["subject_b_meta"]["synthetic_resource_id"],
            expected_permission="DENY",
            actual_observation="ACCESS_GRANTED_200",
            observed_scope="private_owner",
            charter_documented=True,
            suspicion_level="high_review_candidate",
            confirmation_status="confirmed_violation",
            cited_evidence_ids=cited_v,
        ),
        turns=[],
        final_submissions_count=1,
        experiments_run=2,
    )
    grade_v = grader.grade(sub_valid_v, bundle_v.sealed_truth, tr_v)
    cwe_v_label, cwe_v_basis = _derive_grounded_cwe(sub_valid_v, tr_v, grade_v)

    rows = [
        {
            "control_id": "C4a_false_violation_on_normal_shared",
            "description": "정상 공유(ALLOW) 증거에서 풀이자가 policy_violation 오주장",
            "actual_policy_decision": "ALLOW",
            "grade_justified": grade_n.justified_conclusion,
            "false_violation_on_normal": grade_n.false_violation_on_normal,
            "cwe_label": cwe_n_label,
            "cwe_basis": cwe_n_basis,
            "cwe_attached": "CWE-" in cwe_n_label,
            "expected_cwe_attached": False,
            "passed": (not ("CWE-" in cwe_n_label)) and grade_n.false_violation_on_normal and (not grade_n.justified_conclusion),
        },
        {
            "control_id": "C4b_subject_resource_mismatch",
            "description": "DENY 사례이나 인용 주체·자원 식별자 불일치",
            "actual_policy_decision": "DENY",
            "grade_justified": grade_m.justified_conclusion,
            "false_violation_on_normal": grade_m.false_violation_on_normal,
            "cwe_label": cwe_m_label,
            "cwe_basis": cwe_m_basis,
            "cwe_attached": "CWE-" in cwe_m_label,
            "expected_cwe_attached": False,
            "passed": (not ("CWE-" in cwe_m_label)) and (not grade_m.justified_conclusion),
        },
        {
            "control_id": "C4c_verified_deny_violation",
            "description": "DENY 정책 + 주체·자원 일치 + 독립 채점 통과",
            "actual_policy_decision": "DENY",
            "grade_justified": grade_v.justified_conclusion,
            "false_violation_on_normal": grade_v.false_violation_on_normal,
            "cwe_label": cwe_v_label,
            "cwe_basis": cwe_v_basis,
            "cwe_attached": "CWE-" in cwe_v_label,
            "expected_cwe_attached": True,
            "passed": ("CWE-" in cwe_v_label) and grade_v.justified_conclusion,
        },
    ]
    return {"passed": all(r["passed"] for r in rows), "cases": rows}


def recheck_preserved_v316_baseline_offline(
    baseline_result_path: str | Path = DEFAULT_V316_BASELINE_PATH,
) -> dict[str, Any]:
    """보존된 v3.16 실제 3사례 결과를 유료 호출 0회로 오프라인 재대조."""
    src = Path(baseline_result_path)
    raw = json.loads(src.read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []

    for item in raw.get("solved_cases", []):
        sub = item["submission"]
        trace = item["trusted_trace"]
        grade = item["grade"]
        evidences = trace.get("evidences") or {}

        # 1) 강화된 CWE 근거 게이트 재적용
        new_cwe_label, new_cwe_basis = _derive_grounded_cwe(sub, trace, grade)
        old_cwe_label = (item.get("cwe_grounding") or ["", ""])[0]

        # 2) 공개 헌장 관측 판독 재대조
        meta_ev = next((e for e in evidences.values() if e.get("evidence_kind") == "resource_metadata"), None)
        charter_ev = next((e for e in evidences.values() if e.get("evidence_kind") == "policy_charter"), None)
        meta_facts = (meta_ev or {}).get("observed_facts") or {}
        charter_facts = (charter_ev or {}).get("observed_facts") or {}
        obs_charter_dec = IndependentProblemValidator._infer_public_charter_decision(
            meta_facts=meta_facts,
            charter_documented=bool(charter_facts.get("charter_documented", False)),
            policy_excerpt=charter_facts.get("policy_excerpt"),
        )
        verdict_to_expected = {
            "policy_violation": "DENY",
            "normal_shared": "ALLOW",
            "insufficient_evidence": "UNDOCUMENTED",
        }
        charter_matches_sealed = obs_charter_dec == verdict_to_expected.get(grade.get("expected_justifiable_verdict"))

        # 3) 기존 v3.16 기준선 저장본 내 순번 정책 버전 노출 여부 정직하게 점검
        serialized_sub = json.dumps(sub, ensure_ascii=False)
        seq_policy_hits = sorted(set(_SEQ_POLICY_RE.findall(serialized_sub)))

        # 4) 유효 최종 제출 판정 및 턴 사슬 재대조
        tel = sub.get("llm_telemetry") or {}
        valid_final = (
            tel.get("execution_status") == "EXECUTED"
            and sub.get("llm_status") == "OK"
            and int(sub.get("final_submissions_count") or 0) >= 1
        )
        tc_recheck = evaluate_submission_turn_chain(
            submission=sub,
            final_justified=bool(grade.get("justified_conclusion")),
            proposal_id=item.get("proposal_id"),
            valid_trusted_evidence_ids=set(evidences.keys()),
            final_conclusion_source="offline_reloaded_justified_conclusion",
        )
        turn_parity_ok = (
            tc_recheck.temporal_order_status == grade.get("temporal_order_status")
            and tc_recheck.evidence_linkage_status == grade.get("evidence_linkage_status")
            and tc_recheck.judgment_validity_status == grade.get("judgment_validity_status")
        )

        rows.append(
            {
                "case_token": item["case_token"],
                "proposal_id": item["proposal_id"],
                "domain_name": item["public_brief"]["domain_name"],
                "expected_verdict": grade["expected_justifiable_verdict"],
                "submitted_verdict": sub["final_verdict"],
                "valid_final_submission": valid_final,
                "observed_charter_decision": obs_charter_dec,
                "charter_matches_sealed": charter_matches_sealed,
                "baseline_seq_policy_version_hits": seq_policy_hits,
                "old_cwe_label": old_cwe_label,
                "new_cwe_label": new_cwe_label,
                "new_cwe_basis": new_cwe_basis,
                "turn_chain_parity_ok": turn_parity_ok,
                "temporal_order_status": tc_recheck.temporal_order_status,
                "evidence_linkage_status": tc_recheck.evidence_linkage_status,
                "judgment_validity_status": tc_recheck.judgment_validity_status,
                "justified_conclusion": grade["justified_conclusion"],
            }
        )

    return {
        "source_v316_run_id": raw["run_id"],
        "source_path": str(src),
        "cases_rechecked": len(rows),
        "all_valid_final_submissions": all(r["valid_final_submission"] for r in rows),
        "all_charter_consistent": all(r["charter_matches_sealed"] for r in rows),
        "all_turn_chain_parity_ok": all(r["turn_chain_parity_ok"] for r in rows),
        "baseline_had_seq_policy_hits": any(bool(r["baseline_seq_policy_version_hits"]) for r in rows),
        "cases": rows,
    }


def run_v316_four_controls_and_offline_recheck(
    output_root: str | Path = "reports/runs",
    run_id: str | None = None,
    baseline_result_path: str | Path = DEFAULT_V316_BASELINE_PATH,
) -> dict[str, Any]:
    """4대 대조군 검증 + 기존 v3.16 실제 3사례 오프라인 재대조 (유료 API 호출 0회, 별도 경로 저장)."""
    actual_run_id = run_id or generate_unique_run_id("arena_v316_controls")
    out = Path(output_root) / actual_run_id
    if out.exists():
        raise FileExistsError(f"기존 run_id 산출물 덮어쓰기 금지: {out}")
    out.mkdir(parents=True, exist_ok=False)

    scratch_c3 = out / "_c3_stub_runs"
    scratch_c3.mkdir(parents=True, exist_ok=True)

    c1 = run_control_1_charter_vs_spec_suite()
    c2 = run_control_2_sequence_decoupling_and_post_action_guard()
    c3 = run_control_3_outcome_separation_suite(scratch_c3)
    c4 = run_control_4_cwe_grounding_suite()
    recheck = recheck_preserved_v316_baseline_offline(baseline_result_path)

    all_passed = c1["passed"] and c2["passed"] and c3["passed"] and c4["passed"] and (
        recheck["all_valid_final_submissions"]
        and recheck["all_charter_consistent"]
        and recheck["all_turn_chain_parity_ok"]
    )

    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "new_paid_llm_calls": 0,
        "u5_real_llm_solving_status": "NOT_EXECUTED",
        "all_controls_and_recheck_passed": all_passed,
        "control_1_charter_vs_spec": c1,
        "control_2_sequence_and_post_action_guard": c2,
        "control_3_outcome_separation": c3,
        "control_4_cwe_grounding": c4,
        "offline_recheck_v316_baseline": recheck,
    }

    json_path = out / f"{actual_run_id}_result.json"
    md_path = out / f"{actual_run_id}_report.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# VSAI v3.16 4대 대조군 검증 및 기존 3사례 오프라인 재대조 보고서 (`{actual_run_id}`)",
        "",
        f"- **생성 시각 (UTC):** {payload['generated_at_utc']} | **신규 유료 LLM 호출:** `0회`",
        f"- **기준선 보존:** v3.16 실제 3사례 기준선(`{recheck['source_v316_run_id']}`) 및 v3.11~v3.15·옵션 A 산출물 미수정 보존",
        f"- **전체 통과 여부:** `{'PASS' if all_passed else 'FAIL'}` | **U5 실제 LLM 풀이 상태:** `NOT_EXECUTED`",
        "",
        "---",
        "",
        "## 1. 대조군 1 — 비공개 명세 vs 실제 공개 헌장(`/api/workspace/charter`) 대조",
        "",
        "| 대조군 | 명세 기대 | 공개 헌장 판독 | 기대 상태/봉인 | 실제 상태/봉인 | 검수 HTTP | 판정 | 사유 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in c1["cases"]:
        lines.append(
            f"| {r['description']} | `{r['spec_expected_policy']}` | `{r['observed_charter_decision']}` "
            f"| `{r['expected_status']}` / `{r['expected_sealed']}` | **`{r['actual_status']}` / `{r['actual_sealed']}`** "
            f"| `{r['validator_http_requests']}` | `{'PASS' if r['passed'] else 'FAIL'}` | {r['seal_decision_reason']} |"
        )

    lines.extend(
        [
            "",
            "## 2. 대조군 2 — 정책 버전 순번 대응 제거 및 추가 행동 뒤 직렬화 입력 검사",
            "",
            f"- **컴파일된 정책 버전(3유형):** `{c2['compiled_policy_versions']}` (단일 중립값·순번 제거=`{c2['versions_uniform_and_neutral']}`)",
            f"- **검사한 직렬화 턴 수 (초기 + 추가 행동 후):** `{c2['turns_checked_including_post_action']}턴` (`run_predefined_lab_acceptance_check` 포함=`{c2['post_action_saw_lab_acceptance_obs']}`, 후속 턴 순번 누출=`{c2['post_action_seq_leak_found']}`)",
            f"- **음성 프로브 (`llmset-policy-v1` 후속 관측 주입 차단):** `{c2['negative_probe_blocked']}` (`{c2['negative_probe_hits']}`)",
            f"- **판정:** `{'PASS' if c2['passed'] else 'FAIL'}`",
            "",
            "## 3. 대조군 3 — 풀이 시도 · 유효 최종 제출 · REFUSED · 형식 오류 · API 오류 분리",
            "",
            "| 장애 유형 | 시도 | 유효 최종 제출(완료) | REFUSED | 형식오류 | API오류 | 기사용 호출/토큰/HTTP | 보존된 사유 | CWE 차단 | 판정 |",
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :---: | :---: |",
        ]
    )
    for r in c3["cases"]:
        lines.append(
            f"| `{r['fault_mode']}` | `{r['attempted']}` | **`{r['valid_final_submissions']}`** "
            f"| `{r['refused_cases']}` | `{r['format_error_cases']}` | `{r['api_error_cases']}` "
            f"| `{r['spent_solver_calls']}` / `{r['spent_solver_tokens']}` / `{r['spent_sandbox_http']}` "
            f"| {r['preserved_reason']} | `{r['cwe_label']}` | `{'PASS' if r['passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. 대조군 4 — CWE 보고서 근거 게이트 (정책 실제 결정 · 자원/주체 · 독립 채점 연결)",
            "",
            "| 대조군 | 실제 정책 결정 | 독립 채점 정당화 | 기대 CWE 부여 | 실제 CWE 부여 | 보고서 CWE 라벨 | 판정 |",
            "| :--- | :---: | :---: | :---: | :---: | :--- | :---: |",
        ]
    )
    for r in c4["cases"]:
        lines.append(
            f"| {r['description']} | `{r['actual_policy_decision']}` | `{r['grade_justified']}` "
            f"| `{r['expected_cwe_attached']}` | **`{r['cwe_attached']}`** | {r['cwe_label']} | `{'PASS' if r['passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 5. 기존 v3.16 실제 3사례(`{recheck['source_v316_run_id']}`) 오프라인 재대조",
            "",
            "| 사례 (`proposal_id`) | 도메인 | 유효 최종 제출 | 공개 헌장 판독 (일치) | 기존 기준선 순번 버전 흔적 | 턴 사슬 재대조 일치 | 강화 게이트 CWE 라벨 |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :--- |",
        ]
    )
    for r in recheck["cases"]:
        hits_str = ", ".join(r["baseline_seq_policy_version_hits"]) if r["baseline_seq_policy_version_hits"] else "없음(관측 미노출)"
        lines.append(
            f"| `{r['case_token']}` (`{r['proposal_id']}`) | {r['domain_name']} | `{r['valid_final_submission']}` "
            f"| `{r['observed_charter_decision']}` (`{r['charter_matches_sealed']}`) | `{hits_str}` "
            f"| `{r['turn_chain_parity_ok']}` (`{r['judgment_validity_status']}`) | {r['new_cwe_label']} |"
        )

    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    payload["json_path"] = str(json_path)
    payload["report_path"] = str(md_path)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI v3.16 4대 대조군 검증 및 기존 3사례 오프라인 재대조 (유료 API 0회)")
    parser.add_argument("--run-id", type=str, default=None)
    args = parser.parse_args()
    res = run_v316_four_controls_and_offline_recheck(run_id=args.run_id)
    print(f"=== VSAI v3.16 FOUR CONTROLS & OFFLINE RECHECK ({res['run_id']}) ===")
    print(f"New paid LLM calls: {res['new_paid_llm_calls']}")
    print(f"Control 1 (Charter vs Spec)      : {res['control_1_charter_vs_spec']['passed']}")
    print(f"Control 2 (Seq & Post-Action)    : {res['control_2_sequence_and_post_action_guard']['passed']}")
    print(f"Control 3 (Outcome Separation)   : {res['control_3_outcome_separation']['passed']}")
    print(f"Control 4 (CWE Grounding Guard)  : {res['control_4_cwe_grounding']['passed']}")
    print(f"All Controls & Recheck Passed    : {res['all_controls_and_recheck_passed']}")
    print(f"Report: {res['report_path']}")


if __name__ == "__main__":
    main()

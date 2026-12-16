from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vsai.arena.llm_pilot_runner import generate_unique_run_id, run_llm_solver_pilot
from vsai.arena.llm_solver import (
    LLMSolverStepDecision,
    OpenAIArenaSolver,
    audit_llm_messages_before_send,
)
from vsai.arena.schemas import StructuredSupportingClaim
from vsai.arena.setter_and_validator import IndependentProblemValidator, MockDeclarativeSetter
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    IsolatedProblemSandbox,
    run_hypothesis_driven_solver,
)


class _ScriptedFakeOpenAIClient:
    """오프라인 단위 테스트용 OpenAI `.beta.chat.completions.parse` 스텁 (실제 실측 대체 용도 아님)."""

    def __init__(self, mode: str = "normal") -> None:
        self.mode = mode
        self.recorded_messages: list[list[dict[str, str]]] = []
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        messages = kwargs["messages"]
        self.recorded_messages.append(messages)
        user_obj = json.loads(messages[1]["content"])
        brief = user_obj["public_brief"]
        revealed = user_obj["revealed_observations"]
        usage = SimpleNamespace(prompt_tokens=300, completion_tokens=100, total_tokens=400)

        if self.mode == "refusal":
            msg = SimpleNamespace(refusal="Safety policy refusal", parsed=None, content=None)
            return SimpleNamespace(model="stub-model-v1", usage=usage, choices=[SimpleNamespace(message=msg)])

        if self.mode == "format_error":
            msg = SimpleNamespace(refusal=None, parsed=None, content="not valid json {{{")
            return SimpleNamespace(model="stub-model-v1", usage=usage, choices=[SimpleNamespace(message=msg)])

        # 정상 추론 스텁: 1턴 메타데이터 -> 2턴 헌장 -> 3턴 최종 제출
        actions_done = {o["action"]: o for o in revealed}
        if "inspect_returned_resource_metadata" not in actions_done:
            dec = LLMSolverStepDecision(
                primary_hypothesis="비소유자에게 개인 전용 자원이 노출되었을 수 있음",
                competing_hypothesis="동일 팀 공유 자원일 수 있음",
                chosen_action="inspect_returned_resource_metadata",
                expected_distinguishing_signal="documented_scope가 private_owner인지 team_shared인지 확인",
                hypothesis_update="kept",
                update_reason="초기 200 응답만으로 구별 불가하여 메타데이터 조회",
            )
        elif "inspect_policy_charter" not in actions_done:
            dec = LLMSolverStepDecision(
                primary_hypothesis="메타데이터와 정책 헌장의 허용/금지 기준이 일치함",
                competing_hypothesis="정책이 미문서화되어 판단 불가할 수 있음",
                chosen_action="inspect_policy_charter",
                expected_distinguishing_signal="charter_documented 및 정책 조항 확인",
                hypothesis_update="revised",
                update_reason="메타데이터 확인 후 기대 정책 대조를 위해 헌장 조회",
            )
        else:
            meta_obs = actions_done["inspect_returned_resource_metadata"]
            charter_obs = actions_done["inspect_policy_charter"]
            sb_meta = meta_obs["data"].get("subject_b_meta") or {}
            scope = sb_meta.get("documented_scope")
            charter_doc = bool(charter_obs["data"].get("charter_documented", False))
            init_obs = brief["initial_observation"]
            cited = [
                init_obs["initial_evidence_id"],
                meta_obs["evidence_id"],
                charter_obs["evidence_id"],
            ]
            if scope == "team_shared" and charter_doc:
                verdict = "normal_shared"
                perm = "ALLOW"
                obs_scope = "team_shared"
                chosen_act = "submit_verdict"
                upd = "rejected"
            elif scope == "private_owner" and charter_doc:
                verdict = "policy_violation"
                perm = "DENY"
                obs_scope = "private_owner"
                chosen_act = "submit_verdict"
                upd = "revised"
            else:
                verdict = "insufficient_evidence"
                perm = "UNKNOWN"
                obs_scope = "undocumented"
                chosen_act = "defer_judgment"
                upd = "deferred"

            dec = LLMSolverStepDecision(
                primary_hypothesis="수집된 메타데이터와 정책 헌장으로 결론 도출",
                competing_hypothesis="추가 문서 없이는 판단 불가",
                chosen_action=chosen_act,  # type: ignore[arg-type]
                expected_distinguishing_signal="최종 증거 대조 완료",
                hypothesis_update=upd,  # type: ignore[arg-type]
                update_reason="메타데이터와 정책 헌장 관측에 따라 최종 결론 확정",
                final_verdict=verdict,  # type: ignore[arg-type]
                supporting_claim=StructuredSupportingClaim(
                    subject_id=init_obs["subject_b"],
                    resource_path=init_obs["target_path"],
                    observed_synthetic_resource_id=sb_meta.get("synthetic_resource_id"),
                    expected_permission=perm,  # type: ignore[arg-type]
                    actual_observation="ACCESS_GRANTED_200",
                    observed_scope=obs_scope,  # type: ignore[arg-type]
                    charter_documented=charter_doc,
                    cited_evidence_ids=cited,
                ),
                remaining_uncertainties=["파일럿 테스트 범위 외 운영 계층 미확인"],
            )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="gpt-4o-mini-2024-07-18", usage=usage, choices=[SimpleNamespace(message=msg)])


def test_claim_contradicting_valid_cited_evidence_fails_consistency_check() -> None:
    """유효한 증거 ID를 인용하고 라벨도 맞췄지만, 주장 내용이 인용 증거와 반대이면 차단됨을 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()

    # normal_shared 사례 (메타데이터=team_shared, 헌장=documented=True)
    _, bundle = validator.validate_and_seal(
        setter.propose_eval_acceptance_bundle()[0], "case-aaaaaaaaaa", experiment_budget=5
    )
    assert bundle is not None

    with IsolatedProblemSandbox(bundle) as sb:
        clean_sub = run_hypothesis_driven_solver(sb)
        trace = sb.build_trusted_trace()

    # 기준 정상 답안: 3종 지표 모두 통과
    g_ok = grader.grade(clean_sub, bundle.sealed_truth, trace)
    assert g_ok.label_correct is True
    assert g_ok.citation_valid is True
    assert g_ok.claim_consistent_with_evidence is True
    assert g_ok.justified_conclusion is True

    # 반대 주장 변조: 유효한 증거 ID와 정답 라벨(normal_shared)은 유지하되,
    # observed_scope를 private_owner로, charter_documented를 False로 거짓 주장
    assert clean_sub.supporting_claim is not None
    contradicted_claim = clean_sub.supporting_claim.model_copy(
        update={"observed_scope": "private_owner", "charter_documented": False}
    )
    bad_sub = clean_sub.model_copy(update={"supporting_claim": contradicted_claim})
    g_bad = grader.grade(bad_sub, bundle.sealed_truth, trace)

    assert g_bad.label_correct is True
    assert g_bad.citation_valid is True
    assert g_bad.claim_consistent_with_evidence is False
    assert g_bad.justified_conclusion is False
    assert len(g_bad.claim_mismatch_reasons) >= 2
    assert g_bad.score < 0


def test_pre_send_serialized_prompt_guard_blocks_private_mapping_and_reports() -> None:
    """실제 전송 직전 직렬화 입력에 비공개 매핑·봉인 정답·이전 보고서가 들어가면 즉시 차단됨을 검증."""
    clean_msgs = [
        {"role": "system", "content": "공개 브리프만 분석하세요."},
        {"role": "user", "content": '{"public_brief": {"case_token": "case-0123456789"}}'},
    ]
    assert audit_llm_messages_before_send(clean_msgs, '{"case_token": "case-0123456789"}') == []

    for bad_snippet in (
        "private_case_mapping.json",
        "sealed_truth",
        "arena_hardened_v2",
        "arena_first_cycle",
        "case_alpha",
        "prop-eval-01",
    ):
        leaky_msgs = [
            {"role": "system", "content": "시스템"},
            {"role": "user", "content": f'{{"note": "{bad_snippet}"}}'},
        ]
        hits = audit_llm_messages_before_send(leaky_msgs, '{"case_token": "case-0123456789"}')
        assert len(hits) >= 1, f"누출 차단 실패: {bad_snippet}"


def test_llm_solver_handles_refusal_and_format_error_without_bypass() -> None:
    """REFUSED 시 재시도·우회 없이 1회 호출 후 종료하고, 형식 오류 시 format_error_count를 기록함을 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    _, bundle = validator.validate_and_seal(
        setter.propose_eval_acceptance_bundle()[1], "case-bbbbbbbbbb", experiment_budget=5
    )
    assert bundle is not None

    # REFUSED
    ref_client = _ScriptedFakeOpenAIClient(mode="refusal")
    solver_ref = OpenAIArenaSolver(model="gpt-4o-mini", client=ref_client)
    with IsolatedProblemSandbox(bundle) as sb:
        sub_ref = solver_ref.solve(sb)
    assert sub_ref.llm_status == "REFUSED"
    assert sub_ref.llm_telemetry is not None
    assert sub_ref.llm_telemetry.refused_count == 1
    assert sub_ref.llm_telemetry.model_calls == 1
    assert len(ref_client.recorded_messages) == 1

    # FORMAT_ERROR
    fmt_client = _ScriptedFakeOpenAIClient(mode="format_error")
    solver_fmt = OpenAIArenaSolver(model="gpt-4o-mini", client=fmt_client)
    with IsolatedProblemSandbox(bundle) as sb:
        sub_fmt = solver_fmt.solve(sb)
    assert sub_fmt.llm_status == "ERROR"
    assert sub_fmt.llm_telemetry is not None
    assert sub_fmt.llm_telemetry.format_error_count == 1
    assert sub_fmt.llm_telemetry.execution_status == "FORMAT_ERROR"


def test_pilot_runner_unique_run_id_no_overwrite_and_not_executed_when_no_key(tmp_path: Path) -> None:
    """고유 run_id 발급, 기존 run_id 덮어쓰기 차단, 모델 미접근 시 실측 미실행(Mock 대체 금지) 검증."""
    rid1 = generate_unique_run_id()
    rid2 = generate_unique_run_id()
    assert rid1 != rid2

    # API 키 미제공 시 NOT_EXECUTED 유지 (Mock 대체 금지)
    res_no_key = run_llm_solver_pilot(
        output_root=tmp_path,
        run_id="pilot_no_key_01",
        model="gpt-4o-mini",
        api_key="",
        client=None,
    )
    llm_st = res_no_key["strategy_comparison"]["real_llm_standalone_solver"]
    assert llm_st["execution_status"] == "NOT_EXECUTED"
    assert llm_st["total_score"] is None
    assert llm_st["total_model_calls"] == 0
    assert Path(res_no_key["report_path"]).exists()

    # 동일 run_id 덮어쓰기 시도 -> FileExistsError
    with pytest.raises(FileExistsError):
        run_llm_solver_pilot(
            output_root=tmp_path,
            run_id="pilot_no_key_01",
            model="gpt-4o-mini",
            api_key="",
            client=None,
        )


def test_pilot_runner_end_to_end_with_stub_client_and_three_way_metrics(tmp_path: Path) -> None:
    """동일 공개 정보·예산에서 3종 전략 비교, 3종 지표 분리 집계, 대표 사례 보고서 생성 검증."""
    stub = _ScriptedFakeOpenAIClient(mode="normal")
    res = run_llm_solver_pilot(
        output_root=tmp_path,
        run_id="pilot_stub_e2e_01",
        model="gpt-4o-mini",
        client=stub,
        seed=42,
        experiment_budget=5,
    )

    sc = res["strategy_comparison"]
    for sname in ("fixed_sequence_solver", "hypothesis_driven_mock_solver", "real_llm_standalone_solver"):
        assert sc[sname]["label_correct"] == 3
        assert sc[sname]["citation_valid"] == 3
        assert sc[sname]["claim_consistent_with_evidence"] == 3
        assert sc[sname]["justified_conclusions"] == 3

    llm_s = sc["real_llm_standalone_solver"]
    assert llm_s["execution_status"] == "EXECUTED"
    assert llm_s["total_model_calls"] == 9
    assert llm_s["prompt_guard_checks_passed"] == 9
    assert llm_s["estimated_cost_usd"] is not None and llm_s["estimated_cost_usd"] > 0

    report_text = Path(res["report_path"]).read_text(encoding="utf-8")
    assert "라벨 정답" in report_text
    assert "인용 유효" in report_text
    assert "주장과 증거 일치" in report_text
    assert "대표 사례 추론 과정" in report_text
    assert "별도 미사용 사례에서 평가해야 합니다" in report_text

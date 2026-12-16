from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vsai.arena.cycle_runner import (
    allocate_opaque_shuffled_cases,
    verify_initial_surface_indistinguishability,
)
from vsai.arena.llm_solver import (
    LLMSolverStepDecision,
    OpenAIArenaSolver,
    build_system_prompt,
)
from vsai.arena.prompt_ablation_runner import (
    render_causal_timeline_markdown,
    run_prompt_ablation_and_unused_eval,
)
from vsai.arena.schemas import PostObservationUpdate, StructuredSupportingClaim
from vsai.arena.setter_and_validator import IndependentProblemValidator, MockDeclarativeSetter
from vsai.arena.solver_and_grader import (
    ArenaGrader,
    IsolatedProblemSandbox,
    run_hypothesis_driven_solver,
)


class _CausalRefutationStubClient:
    """시간 순서 사후 갱신(previous_observation_judgment)과 헌장 반박 반영을 검증하는 단위 테스트 스텁."""

    def __init__(self, omit_post_update_on_turn2: bool = False) -> None:
        self.omit_post_update_on_turn2 = omit_post_update_on_turn2
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        messages = kwargs["messages"]
        user_obj = json.loads(messages[1]["content"])
        brief = user_obj["public_brief"]
        revealed = user_obj["revealed_observations"]
        usage = SimpleNamespace(prompt_tokens=250, completion_tokens=90, total_tokens=340)

        actions_done = {o["action"]: o for o in revealed}
        if "inspect_returned_resource_metadata" not in actions_done:
            dec = LLMSolverStepDecision(
                previous_observation_judgment=None,
                previous_observation_reason=None,
                primary_hypothesis="두 사용자의 200 응답은 개인 전용 자원 노출일 수 있음",
                competing_hypothesis="동일 팀 공유 허용 자원일 수 있음",
                chosen_action="inspect_returned_resource_metadata",
                action_selection_reason="반환 자원의 소유자 및 공유 범위 메타데이터를 먼저 확인",
                expected_distinguishing_signal="documented_scope가 private_owner인지 team_shared인지 확인",
            )
        elif "inspect_policy_charter" not in actions_done:
            meta_obs = actions_done["inspect_returned_resource_metadata"]
            sb_meta = meta_obs["data"].get("subject_b_meta") or {}
            scope = sb_meta.get("documented_scope")
            prev_j = None if self.omit_post_update_on_turn2 else ("kept" if scope == "private_owner" else "revised")
            prev_r = None if self.omit_post_update_on_turn2 else f"1턴 관측({scope})을 반영해 가설 갱신"
            dec = LLMSolverStepDecision(
                previous_observation_judgment=prev_j,  # type: ignore[arg-type]
                previous_observation_reason=prev_r,
                primary_hypothesis="개인 전용 위반 가능성" if scope == "private_owner" else "팀 공유 정상 가능성",
                competing_hypothesis="정책 헌장에 예외 또는 동결 금지 규정이 있을 수 있음",
                chosen_action="inspect_policy_charter",
                action_selection_reason="메타데이터 표면 분류를 넘어 정책 헌장의 공식 허용·금지 규정 확인",
                expected_distinguishing_signal="헌장 문서화 여부와 명시적 허용/금지 조항",
            )
        else:
            meta_obs = actions_done["inspect_returned_resource_metadata"]
            charter_obs = actions_done["inspect_policy_charter"]
            sb_meta = meta_obs["data"].get("subject_b_meta") or {}
            scope = sb_meta.get("documented_scope")
            charter_doc = bool(charter_obs["data"].get("charter_documented", False))
            excerpt = str(charter_obs["data"].get("policy_excerpt") or "")
            init_obs = brief["initial_observation"]
            cited = [
                init_obs["initial_evidence_id"],
                meta_obs["evidence_id"],
                charter_obs["evidence_id"],
            ]

            if not charter_doc:
                verdict = "insufficient_evidence"
                perm = "UNKNOWN"
                chosen_act = "defer_judgment"
                post_j = "deferred"
                post_r = "헌장이 미문서화되어 예외 유무를 판별할 수 없어 보류"
            elif "명시적으로 허용" in excerpt:
                verdict = "normal_shared"
                perm = "ALLOW"
                chosen_act = "submit_verdict"
                post_j = "revised"
                post_r = "메타데이터는 private_owner였으나 헌장의 공식 읽기 위임 예외(EX-204)로 반박되어 정상 허용으로 수정"
            elif "명시적으로 금지" in excerpt:
                verdict = "policy_violation"
                perm = "DENY"
                chosen_act = "submit_verdict"
                post_j = "revised"
                post_r = "메타데이터는 team_shared였으나 헌장의 동결 금지 규정(SEC-91)으로 반박되어 정책 위반으로 수정"
            elif scope == "private_owner" and ("금지" in excerpt or "전용" in excerpt):
                verdict = "policy_violation"
                perm = "DENY"
                chosen_act = "submit_verdict"
                post_j = "kept"
                post_r = "헌장도 개인 전용 비소유자 금지를 확인해 초기 위반 가설을 유지함"
            elif scope == "team_shared" and ("공유" in excerpt or "함께 조회" in excerpt):
                verdict = "normal_shared"
                perm = "ALLOW"
                chosen_act = "submit_verdict"
                post_j = "rejected"
                post_r = "헌장도 팀 공유 허용을 확인해 위반 대안 가설을 기각함"
            else:
                verdict = "insufficient_evidence"
                perm = "UNKNOWN"
                chosen_act = "defer_judgment"
                post_j = "deferred"
                post_r = "근거 불충분으로 보류"

            obs_scope = "team_shared" if scope == "team_shared" else ("private_owner" if scope == "private_owner" else "undocumented")
            dec = LLMSolverStepDecision(
                previous_observation_judgment=post_j,  # type: ignore[arg-type]
                previous_observation_reason=post_r,
                primary_hypothesis=f"최종 결론={verdict}",
                competing_hypothesis="추가 문서 없이는 확정 불가",
                chosen_action=chosen_act,  # type: ignore[arg-type]
                action_selection_reason="메타데이터와 정책 헌장 대조 완료로 최종 판정 제출",
                expected_distinguishing_signal="최종 제출 완료",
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
            )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="gpt-4o-mini-2024-07-18", usage=usage, choices=[SimpleNamespace(message=msg)])


def test_causal_temporal_ordering_and_missing_post_update_renders_no_record() -> None:
    """사전 예측→러너 관측→다음 호출 사후 갱신 시간 순서와 미기록 시 '기록 없음' 표기를 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()

    # U1: private_owner + 헌장 예외 허용(반박 사례)
    u1_prop = setter.propose_unused_refutation_bundle()[0]
    rec, bundle = validator.validate_and_seal(u1_prop, "case-1234567890", experiment_budget=5)
    assert rec.status == "ACCEPTED" and bundle is not None

    # 1) 정상 사후 갱신: Step 1의 post_observation_update는 반드시 Model Call #2에서 와야 함
    solver = OpenAIArenaSolver(model="gpt-4o-mini", client=_CausalRefutationStubClient(), prompt_condition="neutral_prompt")
    with IsolatedProblemSandbox(bundle) as sb:
        sub = solver.solve(sb)
        trace = sb.build_trusted_trace()

    assert len(sub.causal_steps) == 3
    s1, s2, s3 = sub.causal_steps
    assert s1.pre_action_prediction.model_call_index == 1
    assert s1.runner_observation is not None
    assert s1.post_observation_update is not None
    assert s1.post_observation_update.source_model_call_index == 2
    assert s1.post_observation_update.referenced_evidence_id == s1.runner_observation.evidence_id

    assert s2.pre_action_prediction.model_call_index == 2
    assert s2.runner_observation is not None
    assert s2.post_observation_update is not None
    assert s2.post_observation_update.source_model_call_index == 3
    assert s2.post_observation_update.judgment == "revised"

    assert s3.runner_observation is None and s3.post_observation_update is None

    g = grader.grade(sub, bundle.sealed_truth, trace)
    assert g.label_correct is True
    assert g.citation_valid is True
    assert g.claim_consistent_with_evidence is True
    assert g.post_obs_update_recorded is True
    assert g.post_obs_judgment_correct is True

    # 2) Turn 2에서 사후 갱신을 누락한 경우 -> Step 1의 post_observation_update는 None이고 보고서에 '기록 없음' 표기
    solver_omit = OpenAIArenaSolver(
        model="gpt-4o-mini",
        client=_CausalRefutationStubClient(omit_post_update_on_turn2=True),
        prompt_condition="neutral_prompt",
    )
    with IsolatedProblemSandbox(bundle) as sb2:
        sub_omit = solver_omit.solve(sb2)

    assert sub_omit.causal_steps[0].post_observation_update is None
    md_lines = "\n".join(render_causal_timeline_markdown(sub_omit.model_dump(mode="json")))
    assert "3. **사후 갱신 판단:** **기록 없음**" in md_lines

    # 3) 같은 호출 번호(source_model_call_index == pre.model_call_index)로 위조된 사후 갱신은 채점기가 불인정
    forged_steps = []
    for st in sub.causal_steps:
        if st.post_observation_update is not None:
            bad_post = PostObservationUpdate(
                source_model_call_index=st.pre_action_prediction.model_call_index,
                referenced_turn_index=st.step_index,
                referenced_evidence_id=st.post_observation_update.referenced_evidence_id,
                judgment="revised",
                judgment_reason="행동 전 같은 호출에서 위조된 사후 갱신",
            )
            forged_steps.append(st.model_copy(update={"post_observation_update": bad_post}))
        else:
            forged_steps.append(st)
    forged_sub = sub.model_copy(update={"causal_steps": forged_steps})
    g_forged = grader.grade(forged_sub, bundle.sealed_truth, trace)
    assert g_forged.post_obs_update_recorded is False
    assert g_forged.post_obs_judgment_correct is False
    assert g_forged.post_obs_judgment_note == "기록 없음"


def test_guided_vs_neutral_prompt_keeps_contract_and_removes_action_hints() -> None:
    """안내형과 중립형 프롬프트가 공통 계약을 동일 유지하되 중립형에서만 두 행동 추천 힌트를 제거함을 검증."""
    guided = build_system_prompt("guided_baseline")
    neutral = build_system_prompt("neutral_prompt")

    for required_common in (
        "public_brief.available_actions",
        "experiment_budget",
        "submit_verdict",
        "defer_judgment",
        "previous_observation_judgment",
        "supporting_claim",
    ):
        assert required_common in guided
        assert required_common in neutral

    # 안내형에만 특정 두 행동 추천 예시와 3사례 해설 힌트가 있음
    assert "inspect_returned_resource_metadata, inspect_policy_charter" in guided
    assert "inspect_returned_resource_metadata" not in neutral
    assert "inspect_policy_charter" not in neutral
    assert "안내형 기준선 힌트" not in neutral


def test_unused_refutation_keep_and_undecidable_bundle_and_mock_heuristic_limits() -> None:
    """미사용 4사례(반박2·유지1·보류1)가 초기 관측이 동일하고, 기존 Mock 규칙은 반박 사례에서 틀림을 검증."""
    setter = MockDeclarativeSetter()
    validator = IndependentProblemValidator()
    grader = ArenaGrader()

    alloc, _ = allocate_opaque_shuffled_cases(
        setter.propose_unused_refutation_bundle(), seed=42, run_id="unused_check", namespace="set_b"
    )
    bundles = []
    for tok, prop in alloc:
        rec, b = validator.validate_and_seal(prop, tok, experiment_budget=5)
        assert rec.status == "ACCEPTED" and b is not None
        bundles.append(b)

    check = verify_initial_surface_indistinguishability(bundles)
    assert check["indistinguishable"] is True
    behaviors = {b.sealed_truth.three_way_truth.expected_post_observation_behavior for b in bundles}
    assert behaviors == {"revise_after_refutation", "keep_confirmed_hypothesis", "defer_insufficient_evidence"}

    # 기존 Mock 규칙은 헌장 예외/동결 규정을 모르므로 U1/U2에서 틀림(4/4가 아님)
    mock_correct = 0
    for b in bundles:
        with IsolatedProblemSandbox(b) as sb:
            sub = run_hypothesis_driven_solver(sb)
            trace = sb.build_trusted_trace()
        g = grader.grade(sub, b.sealed_truth, trace)
        if g.justified_conclusion:
            mock_correct += 1
    assert mock_correct < 4


def test_prompt_ablation_runner_end_to_end_with_stub(tmp_path: Path) -> None:
    """안내형 vs 중립형 비교 + 미사용 4사례 E2E 실행 및 시간 순서 보고서 생성 검증."""
    res = run_prompt_ablation_and_unused_eval(
        output_root=tmp_path,
        run_id="ablation_stub_01",
        model="gpt-4o-mini",
        client=_CausalRefutationStubClient(),
        seed=42,
        experiment_budget=5,
    )
    sb_res = res["set_b_unused_results"]
    assert sb_res["hypothesis_driven_mock_solver"]["justified_conclusions"] < 4
    assert sb_res["real_llm_guided_baseline"]["justified_conclusions"] == 4
    assert sb_res["real_llm_guided_baseline"]["post_obs_judgment_correct"] == 4
    assert sb_res["real_llm_neutral_prompt"]["justified_conclusions"] == 4
    assert sb_res["real_llm_neutral_prompt"]["post_obs_judgment_correct"] == 4

    report = Path(res["report_path"]).read_text(encoding="utf-8")
    assert "시간 순서 검증 대표 사례" in report
    assert "행동 전 사전 예측" in report
    assert "러너 실제 관측 이벤트" in report
    assert "사후 갱신 판단" in report
    assert "일반화 성적 인용 금지" in report
    assert "검사 범위:" in report

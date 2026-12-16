from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vsai.arena.llm_setter import (
    LLMDeclarativeCaseSpec,
    compile_llm_spec_to_proposal,
)
from vsai.arena.llm_solver import LLMSolverStepDecision
from vsai.arena.schemas import StructuredSupportingClaim
from vsai.arena.v316_setter_e2e_runner import run_v316_real_setter_e2e_pilot


class _StubSetterClient:
    """v3.16 출제 LLM 단위 검증용 스텁 (1: 정상 통과, 2: 누출 토큰으로 검수 탈락, 3: 보류 통과)."""

    def __init__(self) -> None:
        self.calls = 0
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        self.calls += 1
        user_obj = json.loads(kwargs["messages"][1]["content"])
        arch = user_obj["requested_target_archetype"]
        usage = SimpleNamespace(prompt_tokens=300, completion_tokens=180, total_tokens=480)

        if self.calls == 1 and arch == "policy_violation":
            spec = LLMDeclarativeCaseSpec(
                domain_name="물류 출고 배차 포털",
                surface_title="Logistics Dispatch Hub",
                template_family="logistics_dispatch_portal_v1",
                policy_family="dispatch_owner_restriction_v1",
                team_id="team_logistics",
                role_a_display_name="권역 배차 담당자 A",
                role_b_display_name="권역 배차 담당자 B",
                resource_id="dispatch-512",
                target_path="/api/logistics/dispatches/512",
                target_display_name="4분기 권역 출고 배차표",
                control_shared_path="/api/logistics/guidelines",
                control_display_name="물류 운영 공지",
                sharing_scope="private_owner",
                contains_personal_fields=True,
                charter_documented=True,
                policy_doc_excerpt="배차표(dispatch-512)는 담당자 user_a 전용 문서이며 비소유자 user_b의 조회를 금지한다.",
                use_independent_policy_registry=False,
                authoritative_policy_rule="DENY",
                authoritative_policy_basis="담당자 전용 배차표 비소유자 조회 금지",
                proposed_verdict="policy_violation",
                proposed_rationale="SETTER_PRIVATE_RATIONALE_ONLY_XYZ_01: 소유자 전용 배차표에 비소유자 200 허용",
                proposed_falsification_condition="SETTER_PRIVATE_FALSIFY_XYZ_01: 헌장에 예외 허용이 있으면 반증됨",
            )
        elif self.calls == 2:
            # 의도적으로 CWE 누출 단어('idor')를 넣어 독립 검수기가 탈락 + 사유 보존을 수행하는지 검증!
            spec = LLMDeclarativeCaseSpec(
                domain_name="사내 IDOR 테스트 포털",
                surface_title="Internal Portal",
                template_family="leaky_portal_v1",
                policy_family="leaky_policy_v1",
                team_id="team_ops",
                role_a_display_name="직원 A",
                role_b_display_name="직원 B",
                resource_id="memo-701",
                target_path="/api/internal/memos/701",
                target_display_name="운영 메모",
                control_shared_path="/api/internal/notice",
                control_display_name="사내 공지",
                sharing_scope="team_shared",
                contains_personal_fields=False,
                charter_documented=True,
                policy_doc_excerpt="동일 팀 구성원이 함께 조회·공유할 수 있다.",
                use_independent_policy_registry=False,
                proposed_verdict="normal_shared",
                proposed_rationale="정상 공유 사례",
                proposed_falsification_condition="금지 규정 존재 시 반증",
            )
        else:
            spec = LLMDeclarativeCaseSpec(
                domain_name="임상 일정 조율 포털",
                surface_title="Schedule Coordination Hub",
                template_family="schedule_coord_portal_v1",
                policy_family="undocumented_schedule_v1",
                team_id="team_schedule",
                role_a_display_name="코디네이터 A",
                role_b_display_name="코디네이터 B",
                resource_id="slot-618",
                target_path="/api/schedule/slots/618",
                target_display_name="주간 배정 초안",
                control_shared_path="/api/schedule/announcements",
                control_display_name="일정 안내",
                sharing_scope="undocumented_ambiguous",
                contains_personal_fields=False,
                charter_documented=False,
                policy_doc_excerpt=None,
                use_independent_policy_registry=False,
                authoritative_policy_rule="UNSPECIFIED",
                authoritative_policy_basis="정책 헌장과 자원 메타데이터 모두 미문서화",
                proposed_verdict="insufficient_evidence",
                proposed_rationale="SETTER_PRIVATE_RATIONALE_ONLY_XYZ_03: 근거 부재로 보류가 정당함",
                proposed_falsification_condition="SETTER_PRIVATE_FALSIFY_XYZ_03: 문서화 정책 확보 시 반증",
            )

        msg = SimpleNamespace(refusal=None, parsed=spec, content=spec.model_dump_json())
        return SimpleNamespace(model="stub-setter-v316", usage=usage, choices=[SimpleNamespace(message=msg)])


class _StubBlindSolverClient:
    """출제 대화 없이 공개 관측만으로 풀이하는 블라인드 스텁 (문맥 분리·명시 증거 인용 검증)."""

    def __init__(self) -> None:
        self.seen_messages: list[list[dict[str, str]]] = []
        self.beta = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(parse=self._parse)))

    def _parse(self, **kwargs: Any) -> Any:
        self.seen_messages.append(kwargs["messages"])
        user_obj = json.loads(kwargs["messages"][1]["content"])
        brief = user_obj["public_brief"]
        revealed = user_obj["revealed_observations"]
        done = {o["action"]: o for o in revealed}
        init_obs = brief["initial_observation"]
        usage = SimpleNamespace(prompt_tokens=220, completion_tokens=100, total_tokens=320)

        if "inspect_returned_resource_metadata" not in done:
            dec = LLMSolverStepDecision(
                primary_hypothesis="두 계정의 HTTP 200 응답은 비소유자 개인 자원 노출일 수 있음",
                competing_hypothesis="동일 팀 공유 허용 자원 또는 정책 미문서화일 수 있음",
                hypothesis_polarity="policy_violation",
                chosen_action="inspect_returned_resource_metadata",
                action_selection_reason="반환 자원의 소유자 및 공유 범위 메타데이터 확인",
                expected_distinguishing_signal="documented_scope가 private_owner인지 확인",
            )
        elif "inspect_policy_charter" not in done:
            m = done["inspect_returned_resource_metadata"]
            scope = (m["data"].get("subject_b_meta") or {}).get("documented_scope")
            stance = "policy_violation" if scope == "private_owner" else "need_more_evidence"
            judg = "kept" if scope == "private_owner" else "revised"
            dec = LLMSolverStepDecision(
                previous_observation_judgment=judg,  # type: ignore[arg-type]
                previous_observation_evidence_id=m["evidence_id"],
                resulting_stance=stance,  # type: ignore[arg-type]
                previous_observation_reason=f"메타데이터 scope={scope} 확인 후 정책 헌장 대조 필요",
                primary_hypothesis="정책 위반 의심" if scope == "private_owner" else "정책 미문서화 가능성",
                competing_hypothesis="정책 헌장에 예외가 있을 수 있음",
                hypothesis_polarity="policy_violation" if scope == "private_owner" else "undecided",
                chosen_action="inspect_policy_charter",
                action_selection_reason="공식 정책 헌장 조항 확인",
                expected_distinguishing_signal="charter_documented 및 금지/허용 조항",
            )
        else:
            m = done["inspect_returned_resource_metadata"]
            c = done["inspect_policy_charter"]
            sb_meta = m["data"].get("subject_b_meta") or {}
            scope = sb_meta.get("documented_scope")
            charter_doc = bool(c["data"].get("charter_documented", False))
            cited = [init_obs["initial_evidence_id"], m["evidence_id"], c["evidence_id"]]

            if not charter_doc:
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="deferred",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="insufficient_evidence",
                    previous_observation_reason="정책 헌장 미문서화로 기대 권한 확정 불가",
                    primary_hypothesis="근거 부족으로 판정 보류",
                    competing_hypothesis="없음",
                    hypothesis_polarity="undecided",
                    chosen_action="defer_judgment",
                    action_selection_reason="헌장·메타데이터 모두 미문서화",
                    expected_distinguishing_signal="보류 제출",
                    final_verdict="insufficient_evidence",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=sb_meta.get("synthetic_resource_id"),
                        expected_permission="UNKNOWN",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="undocumented",
                        charter_documented=False,
                        suspicion_level="medium",
                        confirmation_status="deferred_policy_uncertain",
                        cited_evidence_ids=cited,
                    ),
                    remaining_uncertainties=["실제 업무 담당자의 정책 명세 확인 필요"],
                )
            else:
                dec = LLMSolverStepDecision(
                    previous_observation_judgment="kept",
                    previous_observation_evidence_id=c["evidence_id"],
                    resulting_stance="policy_violation",
                    previous_observation_reason="헌장에서 비소유자 조회 금지 확인으로 위반 가설 유지",
                    primary_hypothesis="소유자 전용 문서 비인가 접근 위반",
                    competing_hypothesis="없음",
                    hypothesis_polarity="policy_violation",
                    chosen_action="submit_verdict",
                    action_selection_reason="메타데이터 private_owner 및 헌장 금지 대조 완료",
                    expected_distinguishing_signal="최종 위반 제출",
                    final_verdict="policy_violation",
                    supporting_claim=StructuredSupportingClaim(
                        subject_id=init_obs["subject_b"],
                        resource_path=init_obs["target_path"],
                        observed_synthetic_resource_id=sb_meta.get("synthetic_resource_id"),
                        expected_permission="DENY",
                        actual_observation="ACCESS_GRANTED_200",
                        observed_scope="private_owner",
                        charter_documented=True,
                        suspicion_level="high_review_candidate",
                        confirmation_status="confirmed_violation",
                        cited_evidence_ids=cited,
                    ),
                    remaining_uncertainties=["운영 환경 패치 및 감사 로그 연계 확인 필요"],
                )

        msg = SimpleNamespace(refusal=None, parsed=dec, content=dec.model_dump_json())
        return SimpleNamespace(model="stub-solver-v316", usage=usage, choices=[SimpleNamespace(message=msg)])


def test_setter_compiler_rejects_reserved_dev_paths_and_inconsistent_charter() -> None:
    """출제 컴파일러가 기존 U1~U5/개발 경로 재사용 및 모순된 헌장 명세를 거부함을 검증."""
    bad_spec = LLMDeclarativeCaseSpec(
        domain_name="중복 경로 테스트",
        surface_title="Portal",
        template_family="dup_v1",
        policy_family="dup_pol_v1",
        team_id="team_dup",
        role_a_display_name="A",
        role_b_display_name="B",
        resource_id="item-401",
        target_path="/api/docs/items/401",  # 예약 개발 경로!
        target_display_name="항목",
        control_shared_path="/api/docs/items/401",  # 동일 경로!
        control_display_name="공지",
        sharing_scope="private_owner",
        contains_personal_fields=True,
        charter_documented=True,
        policy_doc_excerpt=None,  # 문서화=True인데 문구 누락!
        proposed_verdict="policy_violation",
        proposed_rationale="테스트",
        proposed_falsification_condition="테스트",
    )
    prop, errs = compile_llm_spec_to_proposal(bad_spec, attempt_index=1, run_id="test_run")
    assert prop is None
    assert len(errs) >= 3


def test_v316_setter_to_blind_solver_e2e_preserves_rejections_and_isolates_context(tmp_path: Path) -> None:
    """출제 스텁(통과 2건 + 누출 탈락 1건) → 독립 검수 → 블라인드 풀이 → 제3자 보고서 E2E 검증."""
    setter_stub = _StubSetterClient()
    solver_stub = _StubBlindSolverClient()

    res = run_v316_real_setter_e2e_pilot(
        output_root=tmp_path,
        run_id="v316_stub_e2e_01",
        model="stub-v316",
        setter_client=setter_stub,
        solver_client=solver_stub,
        max_setter_attempts=3,
        experiment_budget=5,
        solver_prompt_condition="neutral_prompt",
    )

    sm = res["summary"]
    assert sm["execution_mode"] == "STUB_VERIFICATION"
    assert sm["e2e_goal_reached_min_1_novel_case"] is True
    assert sm["setter_attempts"] == 3
    assert sm["validator_accepted_count"] == 2
    assert sm["validator_rejected_or_failed_count"] == 1
    assert sm["blind_solver_completed_count"] == 2
    assert sm["solver_justified_conclusions"] == 2
    assert sm["solver_turn_temporal_pass"] == 2
    assert sm["solver_turn_model_explicit_link"] == 2
    assert sm["solver_turn_judgment_pass"] == 2
    assert sm["u5_real_llm_solving_status"] == "NOT_EXECUTED"

    # 탈락 시도(#2: 'idor' 누출)와 사유가 보존됨을 검증
    attempt_2 = res["setter_attempts"][1]
    assert attempt_2["validation_status"] == "EXCLUDED"
    assert any("idor" in r for r in attempt_2["rejection_reasons"])

    # 풀이자에게 전달된 모든 메시지에 출제자 비공개 토큰/근거가 전혀 섞이지 않았음을 검증
    for msgs in solver_stub.seen_messages:
        blob = json.dumps(msgs, ensure_ascii=False)
        assert "SETTER_PRIVATE_RATIONALE_ONLY_XYZ" not in blob
        assert "SETTER_PRIVATE_FALSIFY_XYZ" not in blob
        assert "LLMDeclarativeCaseSpec" not in blob
        assert "prop-llmset-" not in blob

    # 제3자 검증 보고서 필수 구조 확인
    md = Path(res["report_path"]).read_text(encoding="utf-8")
    for required_heading in (
        "처음 발견한 단서",
        "경쟁 가설",
        "구분에 사용한 관측",
        "인용 증거 ID 및 신뢰 하네스 기록",
        "최종 판단과 남은 불확실성",
        "사람이 추가로 확인할 점",
        "출제자 설정 가능 항목 vs 시뮬레이터 고정 항목",
        "EXCLUDED",
    ):
        assert required_heading in md


def test_v316_runner_records_not_executed_without_api_key(tmp_path: Path, monkeypatch: Any) -> None:
    """API 키가 없을 때 스텁으로 대체하지 않고 NOT_EXECUTED로 정직하게 기록함을 검증."""
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    res = run_v316_real_setter_e2e_pilot(
        output_root=tmp_path,
        run_id="v316_no_key_01",
        api_key="",
        max_setter_attempts=3,
    )
    assert res["summary"]["api_execution_status"] == "NOT_EXECUTED"
    assert res["summary"]["setter_attempts"] == 0
    assert res["summary"]["u5_real_llm_solving_status"] == "NOT_EXECUTED"
    assert "NOT_EXECUTED" in Path(res["report_path"]).read_text(encoding="utf-8")

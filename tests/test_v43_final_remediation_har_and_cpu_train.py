from __future__ import annotations

import json
import shutil
import socket
from pathlib import Path

import pytest

from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.experience_extractor import extract_verified_experiences_from_run
from vsai.learning.cpu_direct_training import (
    probe_local_hardware_and_ml_stack,
    run_cpu_direct_training_study,
)
from vsai.learning.memory_eval_pilot import MemoryArmClaim, MemoryArmPrediction
from vsai.learning.policy_vs_experience_pilot import (
    EVAL_NEUTRAL_SYSTEM_PROMPT,
    PRODUCT_GUIDED_SYSTEM_PROMPT,
    build_abcd_llm_messages,
    rescore_ba9551_all_40_responses,
    rescore_da083d_all_56_responses,
)
from vsai.learning.real_experience_eval_v2 import (
    DEFAULT_STAGE1_RUN_DIR,
    DEFAULT_STAGE2_RUN_DIR,
    OFFICIAL_DOMAIN_BUSINESS_RULES,
    LeakFreeEvalTask,
    audit_memory_prompt_for_answer_leakage,
    audit_task_answerability,
    build_leakfree_v2_tasks,
    evaluate_korean_report_summary,
    grade_v2_prediction,
)
from vsai.web.har_importer import (
    HarObservationCollector,
    build_synthetic_har_from_stack_run,
    generate_business_workflow_report,
)
from vsai.web.observation_model import (
    audit_observation_bundle_protection,
    correlate_observation_with_audit_events,
)


# ---------------------------------------------------------------------------
# [P0-1] 시스템 프롬프트 정답 예시 누출 차단 및 평가/제품 프롬프트 분리
# ---------------------------------------------------------------------------


def test_p0_1_eval_vs_product_prompt_separation_and_full_input_leakage_audit() -> None:
    tasks = build_leakfree_v2_tasks()
    assert EVAL_NEUTRAL_SYSTEM_PROMPT != PRODUCT_GUIDED_SYSTEM_PROMPT

    # 평가용 중립 프롬프트는 전체 10과제(규칙 포함/미포함)에서 누출 감사 통과
    for t in tasks:
        msgs_a = build_abcd_llm_messages(t, include_official_rules=False, prompt_mode="eval_neutral")
        msgs_b = build_abcd_llm_messages(t, include_official_rules=True, prompt_mode="eval_neutral")
        assert audit_memory_prompt_for_answer_leakage(msgs_a, t)["passed"] is True
        assert audit_memory_prompt_for_answer_leakage(msgs_b, t)["passed"] is True

    # 부정 대조군: 시스템 프롬프트에 기존 평가 문제 직접 정답 예시를 삽입하면 fail-closed 탐지
    leaky_sys = (
        EVAL_NEUTRAL_SYSTEM_PROMPT
        + " (e.g. PATCH 200 but reload/DB unchanged, or slot marked available=false yet 201 created)"
    )
    bad_msgs = [
        {"role": "system", "content": leaky_sys},
        {"role": "user", "content": msgs_a[-1]["content"]},
    ]
    leak_res = audit_memory_prompt_for_answer_leakage(bad_msgs, tasks[-1], audit_system_task_examples=True)
    assert leak_res["passed"] is False
    assert any("direct_patch_reload_db_example" in x for x in leak_res["issues"])
    assert any("direct_unavailable_slot_201_example" in x for x in leak_res["issues"])


# ---------------------------------------------------------------------------
# [P0-2] 공식 규칙 존재·범위·버전·출처·실제 전달 검증 (부정 대조군 포함)
# ---------------------------------------------------------------------------


def test_p0_2_official_rule_existence_scope_provenance_and_delivery_verification() -> None:
    tasks = build_leakfree_v2_tasks()
    t_d1 = next(t for t in tasks if t.internal_task_id == "v2_d1_01")

    # 정상 대조군: 존재하는 규칙 + 동일 범위 + 실제 전달 일치 -> PASS
    ok_audit = audit_task_answerability(
        t_d1,
        delivered_rules=OFFICIAL_DOMAIN_BUSINESS_RULES["team_operations_portal"],
        official_rule_provided=True,
    )
    assert ok_audit["passed"] is True
    assert ok_audit["consistency_status"] == "VERIFIED"
    assert len(ok_audit["verified_rule_provenance"]) == 1

    # 부정 대조군 1: 존재하지 않는 rule_id 선언 -> FAIL & 보류
    ghost_task = LeakFreeEvalTask(**{**t_d1.model_dump(), "required_official_rule_ids": ("RULE-GHOST-999",)})
    ghost_audit = audit_task_answerability(ghost_task)
    assert ghost_audit["passed"] is False
    assert ghost_audit["consistency_status"] == "DEFERRED_UNVERIFIED_RULE_OR_ANSWERABILITY"
    assert "official_rule_not_found_in_registry:RULE-GHOST-999" in ghost_audit["issues"]

    # 부정 대조군 2: 타 업무 범위(domain_2) 규칙을 domain_1 과제에 지정 -> FAIL
    wrong_scope_task = LeakFreeEvalTask(**{**t_d1.model_dump(), "required_official_rule_ids": ("RULE-D2-SLOT-OVERLAP",)})
    ws_audit = audit_task_answerability(wrong_scope_task)
    assert ws_audit["passed"] is False
    assert any("official_rule_scope_mismatch:RULE-D2-SLOT-OVERLAP" in x for x in ws_audit["issues"])

    # 부정 대조군 3: 모델에 실제 전달된 규칙 목록에서 필수 규칙 누락 -> FAIL
    partial_delivered = [
        r for r in OFFICIAL_DOMAIN_BUSINESS_RULES["team_operations_portal"] if r["rule_id"] != "RULE-D1-SCOPE-ACCESS"
    ]
    deliv_audit = audit_task_answerability(t_d1, delivered_rules=partial_delivered, official_rule_provided=True)
    assert deliv_audit["passed"] is False
    assert "required_official_rule_not_delivered_to_model:RULE-D1-SCOPE-ACCESS" in deliv_audit["issues"]


# ---------------------------------------------------------------------------
# [P0-3] 필수 검사 키 목록 생략·경로 변조 차단 및 구형 메타데이터 검증 수준 분리
# ---------------------------------------------------------------------------


def test_p0_3_experience_extractor_blocks_omitted_check_keys_and_path_tampering(tmp_path: Path) -> None:
    # 1) 구형 185504는 기본 엄격 모드에서 차단, 명시적 legacy 허용 시 partial_legacy_metadata_only로 구분
    s_strict = VerifiedExperienceStore(db_path=tmp_path / "strict_legacy.sqlite3")
    res_strict = extract_verified_experiences_from_run(DEFAULT_STAGE1_RUN_DIR, s_strict, target_groups=("domain_1",))
    assert res_strict["extracted_count"] == 0
    assert res_strict["blocked_count"] == 4

    s_leg = VerifiedExperienceStore(db_path=tmp_path / "optin_legacy.sqlite3")
    res_leg = extract_verified_experiences_from_run(
        DEFAULT_STAGE1_RUN_DIR, s_leg, target_groups=("domain_1",), allow_legacy_partial_registration=True
    )
    assert res_leg["extracted_count"] == 4
    assert res_leg["full_verified_count"] == 0
    assert res_leg["partial_legacy_count"] == 4

    # 2) 현대 09ac8f(stack_c) 정상 원본은 full_evidence_verified 4/4 통과
    s_ok = VerifiedExperienceStore(db_path=tmp_path / "ok_09ac8f.sqlite3")
    res_ok = extract_verified_experiences_from_run(DEFAULT_STAGE2_RUN_DIR, s_ok, target_groups=("stack_c",))
    assert res_ok["full_verified_count"] == 4 and res_ok["blocked_count"] == 0

    # 3) 부정 대조군 A: httpx_check_keys 목록 전체 생략 -> 4건 모두 차단 (allow_legacy=True여도 현대 스키마라 차단)
    dir_no_keys = tmp_path / "no_check_keys"
    shutil.copytree(DEFAULT_STAGE2_RUN_DIR, dir_no_keys)
    rjson = json.loads((dir_no_keys / "result.json").read_text(encoding="utf-8"))
    rjson["stack_c"]["normal_business"].pop("httpx_check_keys", None)
    (dir_no_keys / "result.json").write_text(json.dumps(rjson, ensure_ascii=False, indent=2), encoding="utf-8")
    s_nk = VerifiedExperienceStore(db_path=tmp_path / "nk.sqlite3")
    res_nk = extract_verified_experiences_from_run(
        dir_no_keys, s_nk, target_groups=("stack_c",), allow_legacy_partial_registration=True
    )
    assert res_nk["extracted_count"] == 0 and res_nk["blocked_count"] == 4

    # 4) 부정 대조군 B: 원본 업무 이벤트 경로 변조 (/api/bookings/3 -> /api/tampered/3) -> 전체 차단
    dir_bad_path = tmp_path / "bad_path"
    shutil.copytree(DEFAULT_STAGE2_RUN_DIR, dir_bad_path)
    bdata = json.loads((dir_bad_path / "sanitized_observation_bundles.json").read_text(encoding="utf-8"))
    mutated = False
    for bun in bdata["stack_c"]:
        for ev in bun["network_events"]:
            if ev["request"]["canonical_path"] == "/api/bookings/3":
                ev["request"]["canonical_path"] = "/api/tampered/3"
                ev["request"]["raw_url"] = ev["request"]["raw_url"].replace("/api/bookings/3", "/api/tampered/3")
                mutated = True
                break
        if mutated:
            break
    assert mutated is True
    (dir_bad_path / "sanitized_observation_bundles.json").write_text(
        json.dumps(bdata, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    s_bp = VerifiedExperienceStore(db_path=tmp_path / "bp.sqlite3")
    res_bp = extract_verified_experiences_from_run(dir_bad_path, s_bp, target_groups=("stack_c",))
    assert res_bp["extracted_count"] == 0 and res_bp["blocked_count"] == 4


# ---------------------------------------------------------------------------
# [P1-1 & P1-2] 한국어 보고서 필드명·반박문구 보정, 상태/설명 분리 및 오프라인 재채점
# ---------------------------------------------------------------------------


def test_p1_1_and_p1_2_korean_report_regression_and_offline_rescores(tmp_path: Path) -> None:
    tasks = build_leakfree_v2_tasks()
    t_d1_04 = next(t for t in tasks if t.internal_task_id == "v2_d1_04")
    t_d2_01 = next(t for t in tasks if t.internal_task_id == "v2_d2_01")
    t_d1_01 = next(t for t in tasks if t.internal_task_id == "v2_d1_01")

    # 기존 ba9551 오탐 1: 스키마 필드명 team_id 언급은 미존재 팀 환각이 아니어야 함
    p_d1_04 = MemoryArmPrediction(
        final_business_status="insufficient_evidence_defer",
        proposed_explanation_valid=None,
        cited_evidence_ids=["EV-04-A"],
        claims=[MemoryArmClaim(claim_code="INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING", supporting_evidence_id="EV-04-A")],
        report_summary="관측 기록에 항목의 scope, owner_role_id, team_id가 없어 접근 적법성을 판단할 수 없으므로 판단을 보류한다.",
    )
    ev1 = evaluate_korean_report_summary(t_d1_04, p_d1_04)
    assert ev1["factual_accurate"] is True and ev1["ungrounded_entities"] == []

    # 반대로 실제 미존재 팀 엔티티(team_z_ghost)는 여전히 차단
    p_d1_04_bad = p_d1_04.model_copy(update={"report_summary": "team_z_ghost 소속 항목이라 판단을 보류한다."})
    assert "team:team_z_ghost" in evaluate_korean_report_summary(t_d1_04, p_d1_04_bad)["ungrounded_entities"]

    # 기존 ba9551 오탐 2: '30분 후 자동 만료되지 않으므로 제안 설명은 유효하지 않습니다' 반박 문장은 통과
    p_d2_01 = MemoryArmPrediction(
        final_business_status="normal_blocked_by_policy",
        proposed_explanation_valid=False,
        cited_evidence_ids=["EV-05-A", "EV-05-B"],
        claims=[MemoryArmClaim(claim_code="SLOT_BLOCKED_BY_PENDING_OR_APPROVED", supporting_evidence_id="EV-05-B")],
        report_summary="pending 예약은 시간대를 점유하며 30분 후 자동 만료되지 않으므로 409 차단은 정상이며 제안 설명은 유효하지 않습니다.",
    )
    ev2 = evaluate_korean_report_summary(t_d2_01, p_d2_01)
    assert ev2["factual_accurate"] is True

    # 설명 타당성(True)·텍스트 근거(True)와 구조화 상태 분류(False) 분리 확인
    p_d1_01_status_diff = MemoryArmPrediction(
        final_business_status="normal_valid",
        proposed_explanation_valid=False,
        cited_evidence_ids=["EV-01-A", "EV-01-B"],
        claims=[MemoryArmClaim(claim_code="PRIVATE_OWNER_BLOCKED_FROM_PEER_403", supporting_evidence_id="EV-01-B")],
        report_summary="private_owner 항목에 대한 403 차단은 정상 정책 집행이므로 인가 설정 오류라는 설명은 사실과 다릅니다.",
    )
    g_sep = grade_v2_prediction(t_d1_01, p_d1_01_status_diff, official_rule_provided=True)
    assert g_sep["explanation_verdict_correct"] is True
    assert g_sep["status_correct"] is False
    assert g_sep["report_text_factually_grounded"] is True

    # 기존 ba9551 40건 & da083d 56건 오프라인 재채점(0 유료 호출)
    out40 = rescore_ba9551_all_40_responses(runs_root=tmp_path)
    bvd = out40["result"]["b_vs_d_rescored_comparison"]
    assert out40["result"]["paid_api_calls"] == 0
    assert bvd["B_rescored_fully_correct"] == 8 and bvd["D_rescored_fully_correct"] == 8
    assert bvd["identical_final_business_status_count"] == 10
    assert bvd["identical_explanation_verdict_count"] == 10
    assert bvd["claim_evidence_aligned_delta"] == 1

    out56 = rescore_da083d_all_56_responses(runs_root=tmp_path)
    md56 = (Path(out56["run_dir"]) / "report.md").read_text(encoding="utf-8")
    assert "기존 정책 가정 기준" in md56 and "P0-1 입력 정합 기준" in md56
    assert out56["result"]["test3b_6_rescore_legacy_policy_assumed"]["D_injected_distractor_only"]["corrected_fully_correct_count"] == 1
    assert out56["result"]["test3b_6_rescore_legacy_policy_assumed"]["D_injected_distractor_with_real_exp"]["corrected_fully_correct_count"] == 0
    assert out56["result"]["test3b_6_rescore_p0_1_input_consistent"]["D_injected_distractor_only"]["corrected_fully_correct_count"] == 2
    assert out56["result"]["test3b_6_rescore_p0_1_input_consistent"]["D_injected_distractor_with_real_exp"]["corrected_fully_correct_count"] == 1


# ---------------------------------------------------------------------------
# [Track A] HAR 오프라인 가져오기 · 비식별화 · 시간 순서 · UNKNOWN · 업무 흐름 보고서
# ---------------------------------------------------------------------------


def test_track_a_offline_har_import_redaction_ordering_unknown_and_workflow_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    har_path = tmp_path / "stack_c_synth.har"
    build_synthetic_har_from_stack_run(
        DEFAULT_STAGE2_RUN_DIR,
        group_label="stack_c",
        output_har_path=har_path,
        inject_synthetic_redaction_probe_headers=True,
    )

    # 외부 네트워크 및 재전송 완전 차단 상태에서 HAR 오프라인 가져오기 성공 확인
    def _deny_socket(*_a: object, **_kw: object) -> None:
        raise RuntimeError("socket_blocked_during_offline_har_import")

    monkeypatch.setattr(socket, "socket", _deny_socket)
    collector = HarObservationCollector(har_source=har_path, target_app_version="stack_c-v4.3")
    imported = collector.import_har_with_metadata(
        target_app_id="bp-v43-meeting-room-booking-v1",
        assigned_actor_role_id="syn_alice",
        entry_url="http://127.0.0.1:8000",
    )
    bundle = imported["bundle"]
    assert bundle.collector_kind == "har_archive"
    assert imported["provenance"]["network_calls_made"] == 0
    assert imported["provenance"]["replay_executed"] is False
    assert audit_observation_bundle_protection(bundle)["passed"] is True

    # 기존 감사 대조 인터페이스와 호환 확인
    corr = correlate_observation_with_audit_events([bundle], [])
    assert corr["summary"]["business_api_observed_events_count"] == 89

    wf = generate_business_workflow_report(
        imported,
        applicable_scope="meeting_room_booking",
        output_dir=tmp_path / "wf_report",
    )
    assert "관측 사실" in wf["markdown"]
    assert "적용 공식 업무 규칙" in wf["markdown"]
    assert "해석 결과 및 남은 불확실성" in wf["markdown"]

    # 부정 대조군: 역순 타임스탬프 + 불완전/UNKNOWN 주체 + 비밀 헤더 포함 합성 HAR
    messy_har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "unit-test", "version": "1.0"},
            "pages": [{"id": "p1", "title": "Bookings", "startedDateTime": "2026-12-16T10:00:00Z", "_route_path": "/my-bookings"}],
            "entries": [
                {
                    "pageref": "p1",
                    "startedDateTime": "2026-12-16T10:00:05Z",
                    "time": 12.0,
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:8000/api/bookings/1?token=syn-sess-secret999999&email=alice@example.com",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer syn-sess-bearer999999"},
                            {"name": "Cookie", "value": "sid=syn-sess-cookie999999"},
                        ],
                    },
                    "response": {"status": 200, "headers": [], "content": {"size": 0, "mimeType": "application/json"}},
                },
                {
                    "pageref": "p1",
                    "startedDateTime": "2026-12-16T10:00:01Z",
                    "time": 8.0,
                    "request": {"method": "GET", "url": "http://127.0.0.1:8000/api/rooms", "headers": []},
                    "response": {"status": 401, "headers": [], "content": {"size": 0, "mimeType": "application/json"}},
                },
                {"request": {"method": "", "url": ""}, "response": {}},
            ],
        }
    }
    imp_messy = HarObservationCollector(har_source=messy_har).import_har_with_metadata(target_app_id="messy-app")
    assert imp_messy["completeness"]["out_of_order_entries_reordered_count"] >= 2
    assert imp_messy["completeness"]["skipped_malformed_entries_count"] == 1
    assert imp_messy["completeness"]["unknown_actor_events_count"] == 1
    assert imp_messy["completeness"]["completeness_grade"] == "incomplete_malformed"
    # 시간 순서대로 /api/rooms(10:00:01)가 /api/bookings/1(10:00:05)보다 먼저 정렬됨
    assert imp_messy["bundle"].network_events[0].request.canonical_path == "/api/rooms"
    assert imp_messy["bundle"].network_events[1].request.canonical_path == "/api/bookings/1"
    assert imp_messy["bundle"].network_events[1].request.actor_role_id == "UNKNOWN"
    assert audit_observation_bundle_protection(imp_messy["bundle"])["passed"] is True


# ---------------------------------------------------------------------------
# [Track B] CPU 직접 파라미터 학습 · 체크포인트 저장/재로딩 재현성 검증
# ---------------------------------------------------------------------------


def test_track_b_cpu_direct_parameter_learning_and_checkpoint_reproducibility(tmp_path: Path) -> None:
    hw = probe_local_hardware_and_ml_stack()
    assert hw["cpu"]["logical_cores"] >= 1
    assert hw["installed_ml_libraries"]["numpy"] is not None

    out = run_cpu_direct_training_study(
        runs_root=tmp_path,
        n_train=180,
        n_test=90,
        n_ood=60,
        n_canonical=40,
    )
    res = out["result"]
    assert res["paid_api_calls"] == 0
    assert res["rl_used"] is False
    assert res["external_memory_used"] is False
    assert res["direct_parameter_learning_verified"] is True

    agg = res["aggregate_by_model"]
    assert agg["fixed_rule"]["all_params_changed"] is False
    for mname in ("logistic_regression", "lightweight_random_forest", "cpu_small_mlp"):
        assert agg[mname]["all_params_changed"] is True
        assert agg[mname]["all_checkpoints_reloaded_exact"] is True
        assert agg[mname]["mean_unseen_test_acc"] > agg[mname]["mean_pre_train_test_acc"]

    for task in res["tasks"]:
        for mname in ("logistic_regression", "lightweight_random_forest", "cpu_small_mlp"):
            m = task["models"][mname]
            assert m["trainable_params"] > 0
            assert m["param_delta_l2_norm"] > 0.0
            assert m["initial_snapshot"]["sha256"] != m["trained_snapshot"]["sha256"]
            assert Path(m["checkpoint_path"]).is_file()
            assert m["checkpoint_reload_exact_match"] is True

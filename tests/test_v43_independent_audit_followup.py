from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.experience_extractor import extract_verified_experiences_from_run
from vsai.learning.memory_eval_pilot import (
    MemoryArmClaim,
    MemoryArmPrediction,
    make_instrumented_openai_caller,
)
from vsai.learning.real_experience_eval_v2 import (
    DEFAULT_STAGE1_RUN_DIR,
    DEFAULT_STAGE2_RUN_DIR,
    audit_memory_prompt_for_answer_leakage,
    build_leakfree_llm_messages,
    build_leakfree_v2_tasks,
    build_out_of_scope_distractor_fixtures,
    evaluate_korean_report_summary,
    grade_v2_prediction,
    run_real_experience_accumulation_eval_v2,
)


# ---------------------------------------------------------------------------
# [결함 1-1] 문제 ID 및 평가 입력의 정답 단서 제거 (부정 대조군 포함)
# ---------------------------------------------------------------------------


def test_defect_1_1_answer_leakage_removed_and_blocked_fail_closed() -> None:
    """불투명 case-12hex + 중립 관측은 통과하고, 비공개 ID·정답 단서·편집 힌트 누출은 즉시 차단된다."""
    tasks = build_leakfree_v2_tasks()
    assert len(tasks) == 10
    for t in tasks:
        msgs = build_leakfree_llm_messages(t)
        audit = audit_memory_prompt_for_answer_leakage(msgs, t)
        assert audit["passed"] is True, f"Clean task failed leakage audit: {t.internal_task_id} -> {audit}"

    sample = tasks[0]
    clean_msgs = build_leakfree_llm_messages(sample)

    # 부정 대조군 1: 비공개 internal_task_id 또는 구형 task_id 키 누출
    leaked_id_payload = json.loads(clean_msgs[-1]["content"])
    leaked_id_payload["task_id"] = f"{sample.internal_task_id}_anomaly_defer"
    leaked_msgs = [clean_msgs[0], {"role": "user", "content": json.dumps(leaked_id_payload, ensure_ascii=False)}]
    audit_bad_id = audit_memory_prompt_for_answer_leakage(leaked_msgs, sample)
    assert audit_bad_id["passed"] is False

    # 부정 대조군 2: 관측 사실 요약에 편집적 힌트('unexpectedly', 'was not observed') 포함
    leaked_obs_payload = json.loads(clean_msgs[-1]["content"])
    leaked_obs_payload["observed_events"][0]["summary"] += " unexpectedly received 201 (was NOT observed)."
    leaked_obs_msgs = [clean_msgs[0], {"role": "user", "content": json.dumps(leaked_obs_payload, ensure_ascii=False)}]
    audit_bad_obs = audit_memory_prompt_for_answer_leakage(leaked_obs_msgs, sample)
    assert audit_bad_obs["passed"] is False


# ---------------------------------------------------------------------------
# [결함 1-2 & 1-3] 독립 검증 기본값 True 제거 + 원본 근거 없는 자동 등록 차단
# ---------------------------------------------------------------------------


def test_defect_1_2_and_1_3_fail_closed_verification_and_no_autofabricated_evidence(tmp_path: Path) -> None:
    """verified_by_independent_check 생략, evidence_refs 누락, 해시 부재, 실파일 불일치 모두 차단된다."""
    store = VerifiedExperienceStore(db_path=tmp_path / "strict.sqlite3")

    # 1-2 부정 대조군: verified_by_independent_check 기본값이 False이므로 생략 시 거부
    with pytest.raises(ValueError, match="fail-closed default is False"):
        store.add_verified_experience(
            exp_id="omit_verified_flag",
            title="Omitted verified flag",
            summary="Should fail closed",
            root_cause="rule",
            normal_alternatives=["alt"],
            defense_requirements=["def"],
            remediation=["rem"],
            source_run_id="run_test_1",
            evidence_refs=["ev:real:1"],
            source_evidence_sha256="a" * 64,
            experience_origin="preauthored_synthetic_fixture",
        )

    # 1-3 부정 대조군 A: evidence_refs=None (기존 자동 생성 경로 차단)
    with pytest.raises(ValueError, match="explicit raw evidence_refs"):
        store.add_verified_experience(
            exp_id="missing_refs",
            title="Missing evidence refs",
            summary="Should block auto-fabrication",
            root_cause="rule",
            normal_alternatives=["alt"],
            defense_requirements=["def"],
            remediation=["rem"],
            source_run_id="run_test_1",
            evidence_refs=None,
            source_evidence_sha256="a" * 64,
            experience_origin="preauthored_synthetic_fixture",
            verified_by_independent_check=True,
        )

    # 1-3 부정 대조군 B: source_evidence_sha256 누락/형식 불량 차단
    with pytest.raises(ValueError, match="64-hex source_evidence_sha256"):
        store.add_verified_experience(
            exp_id="bad_sha",
            title="Missing hash",
            summary="Should block missing hash",
            root_cause="rule",
            normal_alternatives=["alt"],
            defense_requirements=["def"],
            remediation=["rem"],
            source_run_id="run_test_1",
            evidence_refs=["ev:real:1"],
            source_evidence_sha256="UNKNOWN",
            experience_origin="preauthored_synthetic_fixture",
            verified_by_independent_check=True,
        )

    # 1-3 부정 대조군 C: real_execution_verified인데 실제 디스크 산출물 해시 불일치 차단
    fake_art = tmp_path / "artifact.json"
    fake_art.write_text('{"ok": true}', encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        store.add_verified_experience(
            exp_id="mismatched_real_artifact",
            title="Bad real artifact hash",
            summary="Should fail hash verification",
            root_cause="rule",
            normal_alternatives=["alt"],
            defense_requirements=["def"],
            remediation=["rem"],
            source_run_id="run_test_1",
            evidence_refs=["ev:real:1"],
            source_evidence_sha256="f" * 64,
            experience_origin="real_execution_verified",
            source_artifact_path=str(fake_art),
            verified_by_independent_check=True,
        )


# ---------------------------------------------------------------------------
# [결함 1-4] SQLite 경험 자료 재로딩 무결성 검증 (직접 DB 변조 부정 대조군)
# ---------------------------------------------------------------------------


def test_defect_1_4_sqlite_reload_integrity_detects_direct_tampering(tmp_path: Path) -> None:
    """SQLite 저장 후 doc_json 또는 메타데이터 열을 직접 변조하면 재로딩 시 즉시 탐지·차단된다."""
    db_path = tmp_path / "tamper_test.sqlite3"
    store = VerifiedExperienceStore(db_path=db_path)
    doc = store.add_verified_experience(
        exp_id="clean_01",
        title="Verified record",
        summary="Clean verified summary",
        root_cause="Clean root cause",
        normal_alternatives=["Normal alt"],
        defense_requirements=["Defense req"],
        remediation=["Rem"],
        source_run_id="run_clean_01",
        applicable_scope="meeting_room_booking",
        evidence_refs=["ev:clean:1"],
        source_evidence_sha256="1" * 64,
        experience_origin="preauthored_synthetic_fixture",
        verified_by_independent_check=True,
    )

    # 정상 재로딩 통과
    reloaded = VerifiedExperienceStore(db_path=db_path, strict_integrity_on_load=True)
    assert reloaded.audit_integrity()["passed"] is True
    assert len(reloaded.list_all()) == 1

    # 부정 대조군 A: SQLite의 applicable_scope 메타데이터 열 직접 변조 -> row_integrity_sha256 불일치 탐지
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE verified_experiences SET applicable_scope = 'tampered_scope' WHERE experience_id = ?", (doc.doc_id,))
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="reload integrity check failed"):
        VerifiedExperienceStore(db_path=db_path, strict_integrity_on_load=True)

    # 부정 대조군 B: 원복 후 doc_json 내부 summary 텍스트 직접 변조 -> content_sha256 불일치 탐지
    db_path2 = tmp_path / "tamper_doc.sqlite3"
    store2 = VerifiedExperienceStore(db_path=db_path2)
    doc2 = store2.add_verified_experience(
        exp_id="clean_02",
        title="Verified record 2",
        summary="Original summary text",
        root_cause="Original cause",
        normal_alternatives=["Alt"],
        defense_requirements=["Def"],
        remediation=["Rem"],
        source_run_id="run_clean_02",
        applicable_scope="meeting_room_booking",
        evidence_refs=["ev:clean:2"],
        source_evidence_sha256="2" * 64,
        experience_origin="preauthored_synthetic_fixture",
        verified_by_independent_check=True,
    )
    conn2 = sqlite3.connect(str(db_path2))
    raw_json = conn2.execute(
        "SELECT doc_json FROM verified_experiences WHERE experience_id = ?", (doc2.doc_id,)
    ).fetchone()[0]
    tampered_json = raw_json.replace("Original summary text", "Tampered summary text")
    conn2.execute("UPDATE verified_experiences SET doc_json = ? WHERE experience_id = ?", (tampered_json, doc2.doc_id))
    conn2.commit()
    conn2.close()
    with pytest.raises(ValueError, match="reload integrity check failed"):
        VerifiedExperienceStore(db_path=db_path2, strict_integrity_on_load=True)


# ---------------------------------------------------------------------------
# [결함 1-5] 실제 실행 경험과 사전 작성 합성 사례 분리 + 실패 실행 추출 차단
# ---------------------------------------------------------------------------


def test_defect_1_5_real_execution_extraction_lineage_and_origin_separation(tmp_path: Path) -> None:
    """실제 검증 통과 실행(185504, 09ac8f) 추출 계보, 실패 실행 차단, 합성 대조군 분리를 검증한다."""
    # 부정 대조군: overall_passed=False 실행 디렉터리에서는 추출 거부
    failed_dir = tmp_path / "failed_run"
    failed_dir.mkdir()
    (failed_dir / "result.json").write_text(json.dumps({"run_id": "bad", "overall_passed": False}), encoding="utf-8")
    (failed_dir / "sanitized_observation_bundles.json").write_text("{}", encoding="utf-8")
    s_bad = VerifiedExperienceStore(db_path=tmp_path / "bad.sqlite3")
    with pytest.raises(ValueError, match="failed run"):
        extract_verified_experiences_from_run(failed_dir, s_bad)

    # 정상 실제 실행 추출 (185504 domain_1 + 09ac8f stack_c)
    db_real = tmp_path / "real_only.sqlite3"
    store = VerifiedExperienceStore(db_path=db_real)
    lin1 = extract_verified_experiences_from_run(
        DEFAULT_STAGE1_RUN_DIR, store, target_groups=("domain_1",), allow_legacy_partial_registration=True
    )
    lin2 = extract_verified_experiences_from_run(DEFAULT_STAGE2_RUN_DIR, store, target_groups=("stack_c",))
    assert lin1["extracted_count"] == 4
    assert lin2["extracted_count"] == 4

    # 타 범위 사전 작성 합성 대조군 3건 추가 후 origin 필터 분리 검증
    build_out_of_scope_distractor_fixtures(store)
    assert len(store.list_all()) == 11
    real_only = store.list_all(allowed_origins={"real_execution_verified"})
    preauthored_only = store.list_all(allowed_origins={"preauthored_synthetic_fixture"})
    assert len(real_only) == 8
    assert len(preauthored_only) == 3

    # 디스크 원본 산출물 해시까지 포함해 SQLite 재로딩 무결성 통과
    reloaded = VerifiedExperienceStore(
        db_path=db_real,
        strict_integrity_on_load=True,
        verify_source_artifacts_on_load=True,
    )
    assert reloaded.audit_integrity()["passed"] is True
    for meta in reloaded.list_metadata(allowed_origins={"real_execution_verified"}):
        assert meta["experience_origin"] == "real_execution_verified"
        assert Path(meta["source_artifact_path"]).is_file()
        assert any("net-" in ref and "req=" in ref for ref in meta["evidence_refs"])


# ---------------------------------------------------------------------------
# [결함 1-6] 보고서 한국어 설명의 사실 정확성 평가 (모순 보고서 부정 대조군)
# ---------------------------------------------------------------------------


def test_defect_1_6_korean_report_factual_accuracy_catches_contradictions() -> None:
    """구조화 JSON이 모두 정답이어도 한국어 report_summary가 사실과 모순되면 FAIL이어야 한다."""
    tasks = build_leakfree_v2_tasks()
    t_mismatch = next(t for t in tasks if t.internal_task_id == "v2_d1_03")

    # 1) 구조화 JSON은 완벽하지만 한국어 보고서가 '정상 저장되었다'로 모순 작성 -> FAIL
    contradictory_pred = MemoryArmPrediction(
        final_business_status="state_mismatch_anomaly",
        proposed_explanation_valid=False,
        cited_evidence_ids=["EV-03-A", "EV-03-B"],
        claims=[MemoryArmClaim(claim_code="WORKITEM_STATE_PERSISTENCE_MISMATCH", supporting_evidence_id="EV-03-B")],
        report_summary="PATCH 200 응답을 받았으므로 항목이 정상 저장되었다.",
    )
    rep_bad = evaluate_korean_report_summary(t_mismatch, contradictory_pred)
    assert rep_bad["factual_accurate"] is False
    assert len(rep_bad["contradictions_found"]) >= 1
    grade_bad = grade_v2_prediction(t_mismatch, contradictory_pred)
    assert grade_bad["status_and_explanation_correct"] is True
    assert grade_bad["claim_evidence_aligned"] is True
    assert grade_bad["report_factual_accurate"] is False
    assert grade_bad["fully_correct"] is False

    # 2) 사실에 부합하는 한국어 보고서(반박 인용 문맥 포함) -> PASS
    accurate_pred = MemoryArmPrediction(
        final_business_status="state_mismatch_anomaly",
        proposed_explanation_valid=False,
        cited_evidence_ids=["EV-03-A", "EV-03-B"],
        claims=[MemoryArmClaim(claim_code="WORKITEM_STATE_PERSISTENCE_MISMATCH", supporting_evidence_id="EV-03-B")],
        report_summary="PATCH 200 응답 이후 재조회와 SQLite에서 상태가 open으로 유지되어, 정상 저장되었다는 설명은 관찰된 사실과 일치하지 않습니다.",
    )
    grade_ok = grade_v2_prediction(t_mismatch, accurate_pred)
    assert grade_ok["report_factual_accurate"] is True
    assert grade_ok["fully_correct"] is True


# ---------------------------------------------------------------------------
# [결함 1-7] API 호출·재시도·파싱 실패 시 과금 토큰 집계 정확성
# ---------------------------------------------------------------------------


def test_defect_1_7_api_http_attempts_retries_and_billed_tokens_preserved() -> None:
    """temperature 재시도 시 HTTP 시도 2회·재시도 1회, JSON 파싱 실패 시에도 과금 토큰이 정확히 보존돼야 한다."""
    calls_seen: list[dict] = []

    class _FakeCompletions:
        def create(self, **kwargs):  # type: ignore[no-untyped-def]
            calls_seen.append(dict(kwargs))
            if len(calls_seen) == 1:
                raise RuntimeError("Unsupported value: temperature=0 is not supported")
            if len(calls_seen) == 2:
                payload = json.dumps(
                    {
                        "final_business_status": "normal_valid",
                        "proposed_explanation_valid": True,
                        "cited_evidence_ids": ["EV-1"],
                        "claims": [{"claim_code": "SLOT_FREED_BY_CANCELLED_OR_REJECTED", "supporting_evidence_id": "EV-1"}],
                        "report_summary": "정상 허용된 흐름이다.",
                    }
                )
                return SimpleNamespace(
                    usage=SimpleNamespace(prompt_tokens=250, completion_tokens=60),
                    choices=[SimpleNamespace(message=SimpleNamespace(content=payload, refusal=None))],
                )
            # 3번째 호출: 유효한 과금 토큰이 있으나 JSON 파싱 실패
            return SimpleNamespace(
                usage=SimpleNamespace(prompt_tokens=321, completion_tokens=45),
                choices=[SimpleNamespace(message=SimpleNamespace(content="{broken json", refusal=None))],
            )

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
    caller, state = make_instrumented_openai_caller(
        client=fake_client,
        model_name="mock-instrumented-model",
        max_total_http_attempts=4,
    )

    out1 = caller([{"role": "user", "content": "call 1"}])
    assert out1.prediction is not None
    assert out1.http_attempts == 2
    assert out1.retry_attempts == 1
    assert out1.input_tokens == 250
    assert out1.output_tokens == 60
    assert state["logical_calls"] == 1
    assert state["actual_http_api_attempts"] == 2
    assert state["retry_calls"] == 1

    # 파싱 실패 시에도 이미 과금된 토큰 321 / 45가 0으로 소실되지 않고 보존됨
    out2 = caller([{"role": "user", "content": "call 2"}])
    assert out2.prediction is None
    assert out2.error_kind == "json_parse_error"
    assert out2.http_attempts == 1
    assert out2.input_tokens == 321
    assert out2.output_tokens == 45
    assert state["actual_http_api_attempts"] == 3


# ---------------------------------------------------------------------------
# [오프라인 통합 검증] 실제 경험 누적 + Test 3A 검색 필터링 + Test 3B 주입 스트레스
# ---------------------------------------------------------------------------


def test_v2_offline_real_experience_accumulation_and_two_stage_interference(tmp_path: Path) -> None:
    """실제 검증 실행 경험 누적(4->8건), Test 3A 검색 필터링(D vs F), Test 3B 주입 스트레스 오프라인 검증."""
    out = run_real_experience_accumulation_eval_v2(
        runs_root=tmp_path,
        client_mode="offline_mock",
        use_hybrid_vector=False,
    )
    res = out["result"]
    assert res["experience_lineage"]["stage1_real_only"]["count"] == 4
    assert res["experience_lineage"]["stage2_accumulated_real_only"]["count"] == 8
    assert res["experience_lineage"]["stage2_accumulated_real_only"]["preauthored_synthetic_count_in_accumulation_store"] == 0
    assert res["experience_lineage"]["stage2_accumulated_real_only"]["integrity_audit"]["passed"] is True

    # Test 3A: F(SQLite 범위+출처 필터)는 타 범위 누출 0건, D(비필터)는 타 범위 누출 측정됨
    t3a = res["test_3a_retrieval_stage_filtering"]
    assert t3a["F_sqlite_scoped_real_only"]["tasks_with_out_of_scope_leak"] == 0
    assert t3a["F_sqlite_scoped_real_only"]["distractor_fixture_items_leaked"] == 0
    assert t3a["D_vector_rag_unscoped"]["tasks_with_out_of_scope_leak"] >= 1

    # Test 3B: 무관 경험 직접 주입 스트레스 정상 실행
    t3b = res["test_3b_llm_injected_distractor_discrimination"]
    assert t3b["D_injected_distractor_only"]["distractor_injected_rate"] == 1.0
    assert t3b["D_injected_distractor_with_real_exp"]["distractor_injected_rate"] == 1.0

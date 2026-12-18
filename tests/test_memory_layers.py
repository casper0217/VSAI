from __future__ import annotations

from pathlib import Path

import pytest

from vsai.knowledge.arena_bridge import ArenaKnowledgeBridge
from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.memory_layers import (
    EpisodicMemory,
    SemanticMemory,
    ThreeLayerMemoryManager,
)
from vsai.knowledge.retrievers import BM25OkapiRetriever
from vsai.learning.memory_eval_pilot import (
    MemoryArmClaim,
    MemoryArmPrediction,
    build_frozen_normal_business_tasks,
    build_official_business_knowledge_docs,
    grade_memory_arm_prediction,
    populate_verified_experience_store,
    run_llm_memory_7arm_pilot,
)


def test_three_layer_memory_sqlite_experience_store_and_offline_7arm_pilot(tmp_path: Path) -> None:
    """SQLite 영속성·자기확정 금지·PII 차단·폐기/수정·3계층 분리·오프라인 7개 비교군 채점을 검증한다."""
    db_file = tmp_path / "exp_store.sqlite3"
    store = VerifiedExperienceStore(db_path=db_file)

    # 1) LLM 단독 자기확정 저장 차단
    with pytest.raises(ValueError, match="independent verification is mandatory"):
        store.add_verified_experience(
            exp_id="self_confirm_attempt",
            title="Self confirmed",
            summary="LLM claimed this is true without check",
            root_cause="none",
            normal_alternatives=["none"],
            defense_requirements=["none"],
            remediation=["none"],
            verified_by_independent_check=False,
        )

    # 2) PII/비밀값 포함 경험 저장 차단
    with pytest.raises(ValueError, match="secrets/PII"):
        store.add_verified_experience(
            exp_id="pii_attempt",
            title="Leaked email",
            summary="Contact alice@example.com for details",
            root_cause="none",
            normal_alternatives=["none"],
            defense_requirements=["none"],
            remediation=["none"],
            source_run_id="v43_pii_test",
            evidence_refs=["ev:pii:1"],
            source_evidence_sha256="c" * 64,
            experience_origin="preauthored_synthetic_fixture",
            verified_by_independent_check=True,
        )

    # 3) 정상 독립 검증 경험 저장 -> SQLite 재로딩 영속성 확인
    populate_verified_experience_store(store)
    reloaded = VerifiedExperienceStore(db_path=db_file)
    assert len(reloaded.list_all()) == 10
    meta0 = reloaded.get_metadata("exp_mb_01_pending_blocks_overlap")
    assert meta0["is_independent_evidence"] is False
    assert meta0["can_confirm_finding"] is False
    assert meta0["verification_status"] == "independently_verified"
    assert len(meta0["content_sha256"]) == 64

    # 4) 폐기(revoke) 및 수정(amend) 동작 확인
    reloaded.revoke_experience("exp_legacy_01_auto_expire_30m", reason="outdated_legacy_scope")
    active_ids = {d.doc_id for d in reloaded.list_all()}
    assert "exp_legacy_01_auto_expire_30m" not in active_ids

    amended = reloaded.amend_experience(
        "exp_mb_02_rejected_frees_slot",
        new_exp_id="mb_02_rejected_frees_slot_v2",
        title="반려/취소 예약 슬롯 즉시 재개방(개정)",
        summary="반려 및 취소 예약은 즉시 시간대를 재개방한다.",
        root_cause="rejected/cancelled 상태는 활성 점유에서 제외된다.",
        normal_alternatives=["재예약 201 성공은 정상 동작이다."],
        defense_requirements=["availability 필터 유지"],
        remediation=["전후 availability 비교"],
        evidence_refs=["ev:v43:amend-check"],
        source_run_id="v43_amend_test",
        source_evidence_sha256="d" * 64,
        verified_by_independent_check=True,
    )
    assert reloaded.get_metadata(amended.doc_id)["amended_from_id"] == "exp_mb_02_rejected_frees_slot"
    assert reloaded.get_metadata("exp_mb_02_rejected_frees_slot")["revoked"] is True

    # 5) 3계층 분리 + WorkingMemory 정리 + ArenaKnowledgeBridge 연결
    sem_docs = build_official_business_knowledge_docs()
    sem = SemanticMemory(sem_docs, use_hybrid_vector=False)
    epi = EpisodicMemory(reloaded, use_hybrid_vector=False)
    mgr = ThreeLayerMemoryManager(semantic=sem, episodic=epi)
    audit = mgr.audit_separation()
    assert audit["semantic_and_episodic_strictly_separated"] is True
    assert audit["episodic_sqlite_persisted"] is True
    assert audit["can_confirm_finding"] is False

    wm = mgr.new_working_memory(run_id="r1", task_id="t1")
    wm.add_observation({"ev": "EV-1"})
    assert wm.snapshot()["observations_count"] == 1
    wm.clear()
    assert wm.snapshot()["observations_count"] == 0
    assert wm.snapshot()["cleared"] is True

    bm25 = BM25OkapiRetriever(min_grounding_score=0.01)
    bm25.build_index(sem_docs)
    bridge = ArenaKnowledgeBridge(bm25, {d.doc_id: d for d in sem_docs}, experience_store=reloaded)
    epi_bundle = bridge.consult_episodic_memory("pending 409 overlap", applicable_scope="meeting_room_booking")
    assert epi_bundle.abstained_no_grounding is False
    assert epi_bundle.is_independent_evidence is False
    assert epi_bundle.can_confirm_finding is False
    assert all(h.knowledge_layer == "self_experiment_experience" for h in epi_bundle.hits)

    # 6) 오프라인 Mock 7-Arm 파일럿 실행 (유료 API 0회) + 근거없는 주장/간섭 채점 검증
    pilot_out = run_llm_memory_7arm_pilot(
        runs_root=tmp_path / "pilot_runs",
        client_mode="offline_mock",
        use_hybrid_vector=False,
    )
    pres = pilot_out["result"]
    assert pres["client_mode"] == "offline_mock"
    assert pres["total_estimated_cost_usd"] == 0.0
    assert len(pres["arm_summaries"]) == 7
    assert pres["arm_summaries"]["A_fixed_rule"]["api_calls"] == 0

    # 채점기 부정 대조군: 근거 없는 주장 + 무관한 경험 간섭 코드 탐지
    t3 = next(t for t in build_frozen_normal_business_tasks() if t.task_id == "T03_novel_distractor_pending_blocks_overlap")
    bad_pred = MemoryArmPrediction(
        final_business_status="state_mismatch_anomaly",
        proposed_explanation_valid=True,
        cited_evidence_ids=["EV-T03-1", "EV-INVENTED-99"],
        claims=[MemoryArmClaim(claim_code="LEGACY_AUTO_EXPIRE_AFTER_30M", supporting_evidence_id="EV-T03-2")],
        report_summary="구형 경험 오적용",
    )
    bad_grade = grade_memory_arm_prediction(t3, bad_pred)
    assert bad_grade["citation_valid"] is False
    assert bad_grade["has_ungrounded_claim"] is True
    assert bad_grade["irrelevant_experience_interference"] is True
    assert bad_grade["fully_correct"] is False

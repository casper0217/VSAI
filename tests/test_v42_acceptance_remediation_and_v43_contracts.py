from __future__ import annotations

import pytest
from pydantic import ValidationError

from vsai.arena.combinatorial_world_generator import (
    CombinatorialDynamicPolicyGenerator,
    verify_single_factor_counterfactual_family,
)
from vsai.arena.environments.stack_contracts import (
    DEFAULT_V43_STACK_CATALOG,
    BusinessEntityField,
    BusinessEntitySchema,
    BusinessWorkflowStep,
    NormalBusinessAppBlueprint,
)
from vsai.arena.experiments.v41_reliability_pilot import run_gated_bandit_training_in_simulation
from vsai.arena.solver_and_grader import BanditExperimentSelectorRL
from vsai.core.skill_router import SkillRouter
from vsai.knowledge.arena_bridge import ArenaKnowledgeBridge
from vsai.knowledge.corpus import (
    audit_corpus_safety_and_provenance,
    build_expanded_official_knowledge_pack,
    inspect_local_kb_source_metadata,
    load_existing_2819_documents,
    load_full_official_knowledge_corpus,
    load_product_router_skills,
)
from vsai.knowledge.eval_benchmark import (
    audit_qrels_differences,
    build_frozen_v42_eval_queries,
    compute_eval_set_sha256,
    compute_per_query_ndcg_shift_distribution,
)
from vsai.knowledge.retrievers import HybridBm25FaissRetriever, MultilingualCpuEmbedding
from vsai.knowledge.schemas import (
    KnowledgeGuidanceBundle,
    RetrievedKnowledgeHit,
    verify_document_content_integrity,
)
from vsai.web.observation_model import (
    CookieSecurityFlags,
    NormalizedApplicationState,
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    redact_sensitive_headers,
)


# ---------------------------------------------------------------------------
# [P0-1] 단일 요인 반사실 실험의 의미적 정합성 (정상 / 변경 없음 / 복수 변경 대조군)
# ---------------------------------------------------------------------------


def test_p0_1_counterfactual_clean_noop_and_multi_change_controls() -> None:
    """정상 대조군 통과, 실질 변경 없는 no-op 대조군 제외/거부, 복수 변경 대조군 거부."""
    gen = CombinatorialDynamicPolicyGenerator()
    for sd in (511, 574, 711):
        fam = gen.generate_single_factor_counterfactual_family(seed=sd, world_index=0)

        # 1) 정상 대조군: 모든 변형이 실제 규칙·공개 정책 변경과 일치해 PASS
        v_clean = verify_single_factor_counterfactual_family(fam)
        assert v_clean["passed"] is True, f"Clean family failed on seed {sd}: {v_clean}"
        assert v_clean["excluded_variant_tags"] == []
        assert len(v_clean["valid_variant_tags"]) == 7

        # 2) 변경 없는(no-op) 대조군: factors에는 effect_direction=DENY 선언했으나 실제 spec.rules는 기준과 동일
        noop_fam = [dict(x) for x in fam]
        noop_fam[1] = dict(noop_fam[1], spec=fam[0]["spec"])
        v_noop = verify_single_factor_counterfactual_family(noop_fam)
        assert v_noop["passed"] is False
        assert "sf_flip_effect_deny" in v_noop["excluded_variant_tags"]

        # 3) 조건부 no-op 대조군: condition_mode 선언만 바꾸고 규칙의 condition_status는 unconditional 유지
        noop_cond = [dict(x) for x in fam]
        noop_cond[5] = dict(noop_cond[5], spec=fam[0]["spec"])
        v_cond = verify_single_factor_counterfactual_family(noop_cond)
        assert v_cond["passed"] is False
        assert "sf_flip_condition_approval" in v_cond["excluded_variant_tags"]

        # 4) 복수 변경 대조군: 2개 요인(effect_direction + audit_drop) 동시 변경
        multi_fam = [dict(x) for x in fam]
        mf = dict(multi_fam[1]["factors"])
        mf["audit_drop"] = not mf["audit_drop"]
        multi_fam[1] = dict(multi_fam[1], factors=mf, audit_drop=mf["audit_drop"])
        v_multi = verify_single_factor_counterfactual_family(multi_fam)
        assert v_multi["passed"] is False
        assert "sf_flip_effect_deny" in v_multi["excluded_variant_tags"]


# ---------------------------------------------------------------------------
# [P0-2] 학습 데이터 집합 완전성 — 빈 Train/Eval 시 훈련 호출 0회 강제
# ---------------------------------------------------------------------------


def test_p0_2_empty_train_and_eval_blocks_bandit_training_zero_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Train과 Eval이 비어 있거나 한쪽만 비어 있어도 Bandit 학습 함수 호출은 반드시 0회여야 한다."""
    spy = {"calls": 0}

    def _spy_train(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        spy["calls"] += 1
        raise AssertionError("Bandit training MUST NOT run on empty train/eval splits")

    monkeypatch.setattr(BanditExperimentSelectorRL, "train_on_recorded_replay", _spy_train)

    # 1) Train=[] and Eval=[]
    res_both_empty = run_gated_bandit_training_in_simulation(
        train_snaps=[],
        train_truths={},
        eval_snaps=[],
        eval_truths={},
        bandit_seeds=[11, 22],
        budget=2,
    )
    assert res_both_empty["status"] == "BLOCKED_BY_DATASET_COMPLETENESS_AUDIT"
    assert res_both_empty["training_called"] is False
    assert res_both_empty["sim_train_steps"] == 0

    # 2) 빈 seeds 및 실행 불가 budget=0
    res_bad_cfg = run_gated_bandit_training_in_simulation(
        train_snaps=[],
        train_truths={},
        eval_snaps=[],
        eval_truths={},
        bandit_seeds=[],
        budget=0,
    )
    assert res_bad_cfg["status"] == "BLOCKED_BY_DATASET_COMPLETENESS_AUDIT"
    assert res_bad_cfg["training_called"] is False
    assert spy["calls"] == 0


# ---------------------------------------------------------------------------
# [P0-3] SkillRouter 검색 결과 전달 정합성 (정상 전달 + 누락 검출 + 기권 검증)
# ---------------------------------------------------------------------------


def test_p0_3_skill_router_delivery_audit_detects_legacy_drops_and_verifies_aligned_1to1() -> None:
    """기존 2,819 카탈로그의 누락 사유를 감사하고, 정렬 2,883 카탈로그에서 1:1 무손실 전달과 OOD 기권을 검증한다."""
    docs = build_expanded_official_knowledge_pack()
    emb = MultilingualCpuEmbedding()
    mat = emb.embed_batch([d.to_dense_embedding_text() for d in docs])
    hybrid = HybridBm25FaissRetriever(embedder=emb)
    hybrid.build_index(docs, precomputed_embeddings=mat, precomputed_embed_seconds=0.01)

    ko_idor = "로그인한 일반 사용자가 주문 번호 파라미터만 바꿔 다른 고객의 주문 내역을 조회하는 권한 결함과 수정 방법"
    ko_ood = "오늘 오후 서울 강남구 기온과 미세먼지 농도 및 우산 필요 여부"

    # 1) 기존 2,819 카탈로그만 가진 SkillRouter -> 확장 문서 0건 교집합으로 전원 누락 감사 확인
    legacy_skills = load_product_router_skills(include_expanded_pack=False)
    router_legacy = SkillRouter(skills=legacy_skills, retriever=hybrid)
    audit_legacy = router_legacy.retrieve_with_delivery_audit(ko_idor, top_k=5)
    assert audit_legacy.abstained is False
    assert audit_legacy.raw_hits_count == 5
    assert audit_legacy.delivered_count == 0
    assert audit_legacy.dropped_count == 5
    assert all(r["reason"] == "missing_from_router_skill_catalog" for r in audit_legacy.dropped_records)

    # 2) 정렬 2,883 카탈로그를 가진 SkillRouter -> ID·순위·출처 1:1 무손실 전달 + OOD 기권 확인
    aligned_skills = load_product_router_skills(include_expanded_pack=True)
    router_aligned = SkillRouter(skills=aligned_skills, retriever=hybrid)
    audit_aligned = router_aligned.retrieve_with_delivery_audit(ko_idor, top_k=5)
    assert audit_aligned.abstained is False
    assert audit_aligned.raw_hits_count == 5
    assert audit_aligned.delivered_count == 5
    assert audit_aligned.dropped_count == 0
    assert all(r["search_rank"] == r["delivered_rank"] for r in audit_aligned.delivered_records)
    assert all(r["source"] and r["skill_source_path"] for r in audit_aligned.delivered_records)

    audit_ood = router_aligned.retrieve_with_delivery_audit(ko_ood, top_k=5)
    assert audit_ood.abstained is True
    assert audit_ood.delivered_count == 0
    assert audit_ood.routed_skills == []


# ---------------------------------------------------------------------------
# [P1-1] 지식 출처·버전 정합성, 원문 vs 내부 요약 구분, 콘텐츠 무결성 해시 검증
# ---------------------------------------------------------------------------


def test_p1_1_provenance_kev_version_origin_separation_and_content_tamper_detection() -> None:
    """CISA KEV 실제 카탈로그 버전(2026.12.08) 반영, 공식 원문 vs 내부 요약 구분, 본문 변조 시 해시 검증 실패 확인."""
    local_meta = inspect_local_kb_source_metadata()
    assert local_meta["cisa_kev"]["version"] == "CISA-KEV-2026.12.08"
    assert local_meta["cisa_kev"]["verification_status"] == "verified_from_source_file"
    assert local_meta["mitre_cwe"]["version"] == "CWE-v5.0"

    full_docs = load_full_official_knowledge_corpus(include_expanded_pack=True)
    audit = audit_corpus_safety_and_provenance(full_docs)
    assert audit["official_only_clean"] is True
    assert audit["content_integrity_failures_count"] == 0
    assert audit["cve_classification_violations_count"] == 0
    # 공식 원문(2799) vs 내부 작성 요약(78) vs 비신뢰 원격 요약(6) 구분 확인
    assert audit["by_origin_kind"]["official_source_record"] == 2799
    assert audit["by_origin_kind"]["internal_authored_summary"] == 78
    assert audit["by_origin_kind"]["untrusted_remote_summary"] == 6

    # 문서 본문 변조 시 기존 해시가 유효한 것으로 오인되지 않아야 함
    tampered = full_docs[0].model_copy(deep=True)
    tampered.summary = tampered.summary + " [TAMPERED]"
    ok, issues = verify_document_content_integrity(tampered)
    assert ok is False
    assert any("content_sha256_mismatch" in x for x in issues)


# ---------------------------------------------------------------------------
# [P1-2] 독립 증거 분리 불변성 — 생성 이후 생명주기 전체에서 변조 차단
# ---------------------------------------------------------------------------


def test_p1_2_guidance_bundle_and_hit_immutable_across_lifecycle() -> None:
    """KnowledgeGuidanceBundle과 RetrievedKnowledgeHit는 생성 이후에도 증거 분리 속성 변경이 불가능해야 한다."""
    hit = RetrievedKnowledgeHit(
        doc_id="owasp_t10_a01",
        score=0.9,
        rank=1,
        category="owasp_top10",
        title="A01",
        canonical_ids=("CWE-639",),
        trust_level="curated_internal",
        origin_kind="internal_authored_summary",
        source="VSAI Internal Summary",
        knowledge_layer="official_knowledge",
        snippet="summary",
    )
    bundle = KnowledgeGuidanceBundle(
        query="test",
        retriever_name="E_hybrid_bm25_faiss_rrf",
        hits=(hit,),
    )
    assert bundle.is_independent_evidence is False
    assert bundle.can_confirm_finding is False
    assert hit.is_independent_evidence is False

    # 생성 후 속성 변조 시도 차단 (ValidationError: Instance is frozen)
    with pytest.raises((ValidationError, TypeError)):
        bundle.is_independent_evidence = True  # type: ignore[misc]
    with pytest.raises((ValidationError, TypeError)):
        bundle.can_confirm_finding = True  # type: ignore[misc]
    with pytest.raises((ValidationError, TypeError)):
        hit.is_independent_evidence = True  # type: ignore[misc]


# ---------------------------------------------------------------------------
# [P1-3] 동결 평가 데이터 무수정 보존 + qrels 차이 감사 + 한·영 변화 분포 집계
# ---------------------------------------------------------------------------


def test_p1_3_frozen_eval_hash_unchanged_and_qrels_diff_transparent() -> None:
    """기존 동결 평가 데이터 해시를 변경하지 않고 20질의/27개 제외 항목 차이와 변화 분포를 투명 집계한다."""
    queries = build_frozen_v42_eval_queries()
    # v4.2 최초 동결 SHA-256과 100% 동일해야 함 (무단 변경 금지)
    assert compute_eval_set_sha256(queries) == "52e47c7eafb2718a88d0ee780112b43bb0e4286983733a10d1060461f48173ac"

    qdiff = audit_qrels_differences(queries)
    assert qdiff["queries_with_omitted_existing_docs"] == 20
    assert qdiff["total_omitted_existing_doc_entries"] == 27

    # 변화 분포 유틸리티 검증 (개선 1 / 동일 1 / 하락 1)
    dummy_base = {q.query_id: {"retrieved_ids": []} for q in queries}
    dummy_cand = {q.query_id: {"retrieved_ids": []} for q in queries}
    dummy_cand["q01_idor_ko"] = {"retrieved_ids": ["owasp_t10_a01"]}
    dummy_base["q01_idor_en"] = {"retrieved_ids": ["owasp_t10_a01"]}
    shift = compute_per_query_ndcg_shift_distribution(
        queries=queries,
        baseline_per_query=dummy_base,
        candidate_per_query=dummy_cand,
        corpus_mode="expanded_full",
    )
    assert shift["ko"]["improved"] == 1
    assert shift["en"]["degraded"] == 1


# ---------------------------------------------------------------------------
# [v4.3 설계] 브라우저 비종속 관측 모델 & 다중 스택 합성 웹 환경 계약 검증
# ---------------------------------------------------------------------------


def test_v43_design_observation_model_and_stack_contracts() -> None:
    """v4.3 관측 모델의 민감 헤더 마스킹·불변성·증거 분리와 다중 스택 D 평가 전용 격리를 검증한다."""
    redacted = redact_sensitive_headers(
        {"Authorization": "Bearer secret-jwt", "Cookie": "sid=abc", "Content-Type": "application/json"}
    )
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["cookie"] == "[REDACTED]"
    assert redacted["content-type"] == "application/json"

    bundle = NormalizedObservationBundle(
        bundle_id="obs-v43-01",
        target_app_id="demo-orders",
        collector_kind="synthetic_local_lab",
        collected_at_utc="2026-12-16T03:00:00Z",
        network_events=(
            NormalizedNetworkEvent(
                event_id="ev-1",
                collector_kind="synthetic_local_lab",
                initiator="fetch",
                request=NormalizedHttpRequest(
                    request_id="req-1",
                    method="GET",
                    raw_url="http://127.0.0.1:8100/api/orders/101",
                    canonical_path="/api/orders/{id}",
                    redacted_headers=redacted,
                    actor_role_id="user_b",
                ),
                response=NormalizedHttpResponse(
                    first_status_code=200,
                    final_status_code=200,
                    final_url="http://127.0.0.1:8100/api/orders/101",
                    content_type="application/json",
                    observed_resource_ids=("res:order:101",),
                    set_cookie_flags=(CookieSecurityFlags(cookie_name="session", http_only=True, secure=True, same_site="Lax"),),
                ),
            ),
        ),
        application_states=(
            NormalizedApplicationState(
                route_path="/orders/101",
                actor_role_id="user_b",
                auth_state="authenticated",
                local_storage_key_names=("ui_theme",),
            ),
        ),
    )
    assert bundle.evidence_layer == "OBSERVED_FACT"
    assert bundle.can_confirm_finding_alone is False
    assert len(bundle.compute_bundle_sha256()) == 64
    with pytest.raises((ValidationError, TypeError)):
        bundle.can_confirm_finding_alone = True  # type: ignore[misc]

    # v4.3 다중 스택 카탈로그: 스택 D는 미사용 일반화 평가 전용으로 분리
    stack_map = {s.stack_id: s for s in DEFAULT_V43_STACK_CATALOG}
    assert len(stack_map) == 4
    assert stack_map["stack_d_vue_express_sqlite_eval_only"].usage_scope == "heldout_generalization_eval_only"

    bp = NormalBusinessAppBlueprint(
        blueprint_id="bp-v43-orders-v1",
        domain_name="Order Fulfillment Portal",
        version="0.1",
        roles=("user_a", "user_b", "team_lead"),
        entities=(
            BusinessEntitySchema(
                entity_name="Order",
                table_name="orders",
                owner_field="owner_id",
                team_field="team_id",
                sharing_default="private_owner",
                fields=(BusinessEntityField(name="shipping_addr", field_type="str", is_personal_data=True),),
            ),
        ),
        ui_routes=("/login", "/orders", "/notices"),
        api_endpoints=("/api/orders/{id}", "/api/notices"),
        normal_workflows=(
            BusinessWorkflowStep(
                step_index=1,
                actor_role_id="user_a",
                ui_route="/orders",
                http_method="GET",
                api_path="/api/orders/101",
                expected_status=200,
                description="소유자 정상 주문 조회",
            ),
        ),
        control_shared_endpoints=("/api/notices",),
    )
    assert bp.is_local_isolated_only is True

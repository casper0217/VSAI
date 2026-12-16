from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import resource
import tempfile
import time
import tracemalloc
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from vsai.core.skill_router import SkillRouter
from vsai.knowledge.arena_bridge import ArenaKnowledgeBridge
from vsai.knowledge.corpus import (
    VerifiedExperienceStore,
    inspect_local_kb_source_metadata,
    load_existing_2819_documents,
    load_full_official_knowledge_corpus,
    load_product_router_skills,
    summarize_corpus_manifest,
)
from vsai.knowledge.eval_benchmark import (
    FrozenRagEvalQuery,
    aggregate_retrieval_metrics,
    audit_qrels_differences,
    build_frozen_v42_eval_queries,
    compute_eval_set_sha256,
    compute_per_query_ndcg_shift_distribution,
    ndcg_at_k,
)
from vsai.knowledge.retrievers import (
    DEFAULT_FASTEMBED_CACHE_DIR,
    DEFAULT_MULTILINGUAL_MODEL,
    DEFAULT_RERANKER_MODEL,
    BaseKnowledgeRetriever,
    LightweightCpuReranker,
    MultilingualCpuEmbedding,
    build_retriever_by_name,
)
from vsai.knowledge.schemas import SecurityKnowledgeDocument, compute_content_sha256

ALL_ADAPTER_NAMES: tuple[str, ...] = (
    "A_legacy_hashed_bow_inmemory",
    "B_bm25_okapi",
    "C_multilingual_cpu_inmemory",
    "D_multilingual_cpu_faiss",
    "E_hybrid_bm25_faiss_rrf",
    "F_hybrid_plus_cpu_reranker",
)


def _get_process_rss_mb() -> float:
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        return "MISSING"
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_reproducibility_metadata(
    *,
    kb_index_path: str | Path,
    skills_dir: str | Path,
    eval_sha: str,
) -> dict[str, Any]:
    """실행별 소스 해시·모델 캐시 해시·검색 설정·라이브러리 버전·평가 데이터 해시를 기록한다."""
    libs = (
        "numpy",
        "faiss-cpu",
        "rank-bm25",
        "fastembed",
        "onnxruntime",
        "pydantic",
        "httpx",
        "pytest",
    )
    lib_versions: dict[str, str] = {"python": platform.python_version()}
    for pkg in libs:
        try:
            lib_versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            lib_versions[pkg] = "NOT_INSTALLED"

    skills_root = Path(skills_dir)
    skill_hashes = {
        str(p.relative_to(skills_root)): _sha256_file(p)
        for p in sorted(skills_root.rglob("*.md"))
        if p.is_file()
    }
    skills_tree_sha = compute_content_sha256(json.dumps(skill_hashes, sort_keys=True))

    cache_root = DEFAULT_FASTEMBED_CACHE_DIR
    model_files: dict[str, str] = {}
    if cache_root.exists():
        for p in sorted(cache_root.rglob("*.onnx")):
            if p.is_file():
                model_files[str(p.relative_to(cache_root))] = _sha256_file(p)

    local_kb_meta = inspect_local_kb_source_metadata()
    # [P1-2] 실행한 Python 구현 소스코드 파일별 SHA-256 및 통합 해시 기록
    code_paths = sorted(Path("vsai/knowledge").glob("*.py")) + [
        Path("vsai/core/skill_router.py"),
        Path("vsai/core/vector_store.py"),
        Path("vsai/core/skill_loader.py"),
    ]
    code_hashes = {str(p): _sha256_file(p) for p in code_paths if p.is_file()}
    code_tree_sha = compute_content_sha256(json.dumps(code_hashes, sort_keys=True))

    return {
        "eval_set_sha256": eval_sha,
        "library_versions": lib_versions,
        "implementation_code_hashes": {
            "files_count": len(code_hashes),
            "codebase_tree_sha256": code_tree_sha,
            "per_file_sha256": code_hashes,
        },
        "source_hashes": {
            "kb_index_json": _sha256_file(Path(kb_index_path)),
            "data_kb_kev_json": local_kb_meta["cisa_kev"]["source_file_sha256"],
            "data_kb_cwec_xml": local_kb_meta["mitre_cwe"]["source_file_sha256"],
            "vsai_skills_tree_sha256": skills_tree_sha,
            "vsai_skills_files_count": len(skill_hashes),
        },
        "local_source_verified_metadata": local_kb_meta,
        "model_versions_and_onnx_hashes": {
            "multilingual_embedding_model": DEFAULT_MULTILINGUAL_MODEL,
            "optional_reranker_model": DEFAULT_RERANKER_MODEL,
            "cached_onnx_sha256": model_files,
        },
        "retriever_hyperparameters": {
            "A_legacy_hashed_bow_inmemory": {"dim": 2048, "summary_only": True, "abstention": None},
            "B_bm25_okapi": {"min_grounding_score": 4.0},
            "C_multilingual_cpu_inmemory": {"dim": 384, "min_cosine_grounding": 0.34},
            "D_multilingual_cpu_faiss": {"index": "IndexFlatIP", "dim": 384, "min_cosine_grounding": 0.34},
            "E_hybrid_bm25_faiss_rrf": {
                "rrf_k": 60,
                "dense_weight": 0.55,
                "bm25_weight": 0.45,
                "min_dense_grounding": 0.34,
                "candidate_pool_size": 40,
            },
            "F_hybrid_plus_cpu_reranker": {
                "rerank_top_n": 12,
                "min_rerank_logit": -8.5,
                "min_dense_grounding": 0.34,
            },
        },
    }


def _audit_product_skill_router_delivery(
    *,
    queries: list[FrozenRagEvalQuery],
    retrievers_by_name: dict[str, BaseKnowledgeRetriever],
    legacy_skills_2819: list[Any],
    aligned_skills_2883: list[Any],
    top_k: int = 5,
) -> dict[str, Any]:
    """제품 SkillRouter 연결 정합성 감사: 기존 2,819 카탈로그(누락 재현) vs 정렬 2,883 카탈로그(무손실 전달)."""
    target_adapters = ("B_bm25_okapi", "E_hybrid_bm25_faiss_rrf", "F_hybrid_plus_cpu_reranker")
    out: dict[str, Any] = {}
    for catalog_label, skill_list in (
        ("legacy_2819_catalog_mismatched", legacy_skills_2819),
        ("aligned_2883_catalog_synchronized", aligned_skills_2883),
    ):
        cat_res: dict[str, Any] = {"router_skill_count": len(skill_list), "adapters": {}}
        for aname in target_adapters:
            ret = retrievers_by_name[aname]
            router = SkillRouter(skills=skill_list, retriever=ret)
            groundable_raw = 0
            groundable_delivered = 0
            groundable_dropped = 0
            rank_and_id_preserved_queries = 0
            ood_abstained_count = 0
            ood_total = 0
            sample_drops: list[dict[str, Any]] = []
            sample_deliveries: list[dict[str, Any]] = []

            for q in queries:
                audit = router.retrieve_with_delivery_audit(q.query_text, top_k=top_k)
                if q.expect_abstention:
                    ood_total += 1
                    if audit.abstained and audit.delivered_count == 0:
                        ood_abstained_count += 1
                else:
                    groundable_raw += audit.raw_hits_count
                    groundable_delivered += audit.delivered_count
                    groundable_dropped += audit.dropped_count
                    if audit.dropped_count == 0 and all(
                        rec["search_rank"] == rec["delivered_rank"] for rec in audit.delivered_records
                    ):
                        rank_and_id_preserved_queries += 1
                    if audit.dropped_records and len(sample_drops) < 5:
                        sample_drops.append(
                            {"query_id": q.query_id, "dropped": audit.dropped_records[:2]}
                        )
                    if audit.delivered_records and len(sample_deliveries) < 3:
                        sample_deliveries.append(
                            {"query_id": q.query_id, "delivered": audit.delivered_records[:2]}
                        )

            cat_res["adapters"][aname] = {
                "groundable_raw_hits": groundable_raw,
                "groundable_delivered_hits": groundable_delivered,
                "groundable_dropped_hits": groundable_dropped,
                "delivery_rate": round(groundable_delivered / max(groundable_raw, 1), 4),
                "rank_and_id_1to1_preserved_queries": rank_and_id_preserved_queries,
                "groundable_queries_total": sum(1 for q in queries if not q.expect_abstention),
                "ood_abstained_ratio": f"{ood_abstained_count}/{ood_total}",
                "sample_drops": sample_drops,
                "sample_deliveries": sample_deliveries,
            }
        out[catalog_label] = cat_res
    return out


def _evaluate_suite_for_corpus(
    *,
    corpus_mode: Literal["existing_2819", "expanded_full"],
    documents: list[SecurityKnowledgeDocument],
    queries: list[FrozenRagEvalQuery],
    embedder: MultilingualCpuEmbedding,
    reranker: LightweightCpuReranker,
    adapter_names: tuple[str, ...] = ALL_ADAPTER_NAMES,
    top_k: int = 5,
    legacy_skills_2819: list[Any] | None = None,
    aligned_skills_2883: list[Any] | None = None,
) -> dict[str, Any]:
    doc_cats = {d.doc_id: d.category for d in documents}
    docs_by_id = {d.doc_id: d for d in documents}

    # 실제 색인 입력 해시 기록 (BM25 입력 & Dense 입력)
    bm25_texts = [d.to_indexable_text() for d in documents]
    dense_texts = [d.to_dense_embedding_text() for d in documents]
    bm25_inputs_sha = compute_content_sha256(
        json.dumps(list(zip((d.doc_id for d in documents), bm25_texts)), ensure_ascii=False)
    )
    dense_inputs_sha = compute_content_sha256(
        json.dumps(list(zip((d.doc_id for d in documents), dense_texts)), ensure_ascii=False)
    )

    t_emb0 = time.perf_counter()
    dense_matrix = embedder.embed_batch(dense_texts, batch_size=64)
    dense_embed_seconds = round(time.perf_counter() - t_emb0, 4)

    adapter_results: dict[str, Any] = {}
    built_retrievers: dict[str, BaseKnowledgeRetriever] = {}
    with tempfile.TemporaryDirectory(prefix=f"vsai_v42_{corpus_mode}_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        for aname in adapter_names:
            retriever: BaseKnowledgeRetriever = build_retriever_by_name(
                aname, embedder=embedder, reranker=reranker
            )
            tracemalloc.start()
            build_sec = retriever.build_index(
                documents,
                precomputed_embeddings=dense_matrix,
                precomputed_embed_seconds=dense_embed_seconds,
            )
            disk_mb = retriever.persist_index(tmp_root / aname)
            built_retrievers[aname] = retriever

            per_query: dict[str, dict[str, Any]] = {}
            for q in queries:
                out = retriever.search(q.query_text, top_k=top_k, allow_experience_layer=False)
                per_query[q.query_id] = {
                    "query_text": q.query_text,
                    "split": q.split,
                    "language": q.language,
                    "abstained": out.abstained,
                    "abstention_reason": out.abstention_reason,
                    "top_raw_score": out.top_raw_score,
                    "latency_ms": out.latency_ms,
                    "retrieved_ids": [h.doc_id for h in out.hits],
                    "retrieved_top5": [
                        {
                            "rank": h.rank,
                            "doc_id": h.doc_id,
                            "category": h.category,
                            "origin_kind": h.origin_kind,
                            "title": h.title,
                            "score": h.score,
                        }
                        for h in out.hits
                    ],
                }
            _cur_mem, peak_py_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            agg = aggregate_retrieval_metrics(
                queries=queries,
                per_query_results=per_query,
                corpus_mode=corpus_mode,
                doc_categories_by_id=doc_cats,
                k=top_k,
            )
            # 확장 코퍼스에서는 동일 정답 기준(existing_2819) 및 합집합 보존 기준(union_preserved)도 분리 집계
            extra_qrel_views: dict[str, Any] = {}
            if corpus_mode == "expanded_full":
                extra_qrel_views["same_qrels_existing_2819"] = aggregate_retrieval_metrics(
                    queries=queries,
                    per_query_results=per_query,
                    corpus_mode="existing_2819",
                    doc_categories_by_id=doc_cats,
                    k=top_k,
                )
                extra_qrel_views["union_preserved_qrels"] = aggregate_retrieval_metrics(
                    queries=queries,
                    per_query_results=per_query,
                    corpus_mode="union_preserved",
                    doc_categories_by_id=doc_cats,
                    k=top_k,
                )

            rel_field = "relevant_existing_2819" if corpus_mode == "existing_2819" else "relevant_expanded"
            weak_cases: list[dict[str, Any]] = []
            for q in queries:
                pq = per_query[q.query_id]
                if q.expect_abstention:
                    if not pq["abstained"] and pq["retrieved_ids"]:
                        weak_cases.append(
                            {
                                "query_id": q.query_id,
                                "split": q.split,
                                "language": q.language,
                                "issue": "UNGROUNDED_RECOMMENDATION_ON_OOD",
                                "top1": pq["retrieved_top5"][0] if pq["retrieved_top5"] else None,
                            }
                        )
                else:
                    rel_map = getattr(q, rel_field)
                    nd = round(ndcg_at_k(pq["retrieved_ids"], rel_map, k=top_k), 4)
                    if nd < 0.5:
                        weak_cases.append(
                            {
                                "query_id": q.query_id,
                                "split": q.split,
                                "language": q.language,
                                "issue": f"LOW_NDCG5({nd})",
                                "abstained": pq["abstained"],
                                "top3_ids": pq["retrieved_ids"][:3],
                            }
                        )

            adapter_results[aname] = {
                "adapter_name": aname,
                "index_build_seconds": build_sec,
                "index_disk_mb": disk_mb,
                "python_peak_tracemalloc_mb": round(peak_py_bytes / (1024 * 1024), 2),
                "process_max_rss_mb": _get_process_rss_mb(),
                "metrics": agg,
                **extra_qrel_views,
                "weak_or_failed_cases": weak_cases,
                "per_query": per_query,
            }

            if corpus_mode == "expanded_full" and aname == "E_hybrid_bm25_faiss_rrf":
                exp_store = VerifiedExperienceStore()
                exp_store.add_verified_experience(
                    exp_id="v42_probe_01",
                    title="Isolated App Verified Team Shared Control",
                    summary="Verified normal team_shared control returned 200 to teammates under explicit charter.",
                    root_cause="Normal team-scoped shared policy confirmed by independent charter.",
                    normal_alternatives=["Same-team shared notice HTTP 200 is expected normal behavior."],
                    defense_requirements=["Preserve shared control HTTP 200 after patch."],
                    remediation=["No remediation needed for authorized shared notice."],
                    canonical_ids=["CWE-639"],
                    source_run_id=effective_run_id,
                    evidence_refs=["ev:v42_probe:team_shared_200"],
                    source_evidence_sha256="a" * 64,
                    experience_origin="preauthored_synthetic_fixture",
                    verified_by_independent_check=True,
                )
                bridge = ArenaKnowledgeBridge(retriever, docs_by_id, experience_store=exp_store)
                g_sec = bridge.consult_for_hypothesis(queries[0].query_text, top_k=5)
                g_ood = bridge.consult_for_hypothesis("오늘 서울 강남구 기온과 미세먼지 농도", top_k=5)
                adapter_results[aname]["arena_bridge_check"] = {
                    "boundary": bridge.summarize_v44_extension_boundary(),
                    "security_query_is_independent_evidence": g_sec.is_independent_evidence,
                    "security_query_can_confirm_finding": g_sec.can_confirm_finding,
                    "security_query_root_causes_count": len(g_sec.candidate_root_causes),
                    "security_query_normal_alternatives_count": len(g_sec.normal_operation_alternatives),
                    "security_query_defense_reqs_count": len(g_sec.defense_requirements),
                    "security_query_remediations_count": len(g_sec.remediation_guidance),
                    "ood_query_abstained": g_ood.abstained_no_grounding,
                }

    # Hybrid(E) vs Reranker(F) 전체 질의별 nDCG@5 개선/동일/하락 분포 (한/영 및 분할별)
    e_vs_f_shift = compute_per_query_ndcg_shift_distribution(
        queries=queries,
        baseline_per_query=adapter_results["E_hybrid_bm25_faiss_rrf"]["per_query"],
        candidate_per_query=adapter_results["F_hybrid_plus_cpu_reranker"]["per_query"],
        corpus_mode=corpus_mode,
        k=top_k,
    )

    product_router_delivery: dict[str, Any] | None = None
    if corpus_mode == "expanded_full" and legacy_skills_2819 is not None and aligned_skills_2883 is not None:
        product_router_delivery = _audit_product_skill_router_delivery(
            queries=queries,
            retrievers_by_name=built_retrievers,
            legacy_skills_2819=legacy_skills_2819,
            aligned_skills_2883=aligned_skills_2883,
            top_k=top_k,
        )

    def _ov(name: str) -> dict[str, Any]:
        return adapter_results[name]["metrics"]["overall"]

    effect_decomposition = {
        "embedding_change_A_to_C": {
            "delta_ndcg_at_5": round(_ov("C_multilingual_cpu_inmemory")["ndcg_at_5"] - _ov("A_legacy_hashed_bow_inmemory")["ndcg_at_5"], 4),
            "delta_ko_ndcg_at_5": round(_ov("C_multilingual_cpu_inmemory")["ko_aligned_ndcg_at_5"] - _ov("A_legacy_hashed_bow_inmemory")["ko_aligned_ndcg_at_5"], 4),
            "delta_ungrounded_rate": round(_ov("C_multilingual_cpu_inmemory")["ungrounded_recommendation_rate"] - _ov("A_legacy_hashed_bow_inmemory")["ungrounded_recommendation_rate"], 4),
        },
        "engine_change_C_to_D_faiss": {
            "delta_ndcg_at_5": round(_ov("D_multilingual_cpu_faiss")["ndcg_at_5"] - _ov("C_multilingual_cpu_inmemory")["ndcg_at_5"], 4),
            "c_latency_p50_ms": _ov("C_multilingual_cpu_inmemory")["latency_p50_ms"],
            "d_faiss_latency_p50_ms": _ov("D_multilingual_cpu_faiss")["latency_p50_ms"],
            "c_disk_mb": adapter_results["C_multilingual_cpu_inmemory"]["index_disk_mb"],
            "d_faiss_disk_mb": adapter_results["D_multilingual_cpu_faiss"]["index_disk_mb"],
        },
        "hybrid_fusion_D_to_E": {
            "delta_ndcg_at_5": round(_ov("E_hybrid_bm25_faiss_rrf")["ndcg_at_5"] - _ov("D_multilingual_cpu_faiss")["ndcg_at_5"], 4),
            "delta_recall_at_5": round(_ov("E_hybrid_bm25_faiss_rrf")["recall_at_5"] - _ov("D_multilingual_cpu_faiss")["recall_at_5"], 4),
            "delta_mrr": round(_ov("E_hybrid_bm25_faiss_rrf")["mrr"] - _ov("D_multilingual_cpu_faiss")["mrr"], 4),
        },
        "reranker_E_to_F": {
            "delta_ndcg_at_5": round(_ov("F_hybrid_plus_cpu_reranker")["ndcg_at_5"] - _ov("E_hybrid_bm25_faiss_rrf")["ndcg_at_5"], 4),
            "delta_mrr": round(_ov("F_hybrid_plus_cpu_reranker")["mrr"] - _ov("E_hybrid_bm25_faiss_rrf")["mrr"], 4),
            "e_latency_p50_ms": _ov("E_hybrid_bm25_faiss_rrf")["latency_p50_ms"],
            "f_latency_p50_ms": _ov("F_hybrid_plus_cpu_reranker")["latency_p50_ms"],
        },
    }

    return {
        "corpus_mode": corpus_mode,
        "corpus_manifest": summarize_corpus_manifest(documents),
        "indexed_input_hashes": {
            "bm25_indexed_texts_sha256": bm25_inputs_sha,
            "dense_indexed_texts_sha256": dense_inputs_sha,
        },
        "dense_embedding_batch_seconds": dense_embed_seconds,
        "runtime_configs_from_instances": {
            aname: built_retrievers[aname].get_runtime_config() for aname in adapter_names
        },
        "effect_decomposition": effect_decomposition,
        "hybrid_E_vs_reranker_F_ndcg_distribution": e_vs_f_shift,
        "product_skill_router_delivery": product_router_delivery,
        "adapters": adapter_results,
    }


def run_v42_hybrid_rag_benchmark(
    *,
    run_id: str | None = None,
    output_base_dir: Path | None = None,
    kb_index_path: str | Path = "logs/kb_index.json",
    skills_dir: str | Path = "vsai/skills",
) -> dict[str, Any]:
    """VSAI v4.2 Hybrid RAG 독립 정량 벤치마크 (유료 LLM 호출 0회, CPU 로컬 전용, 제품 전달 감사 포함)."""
    t0 = time.monotonic()
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    actual_run_id = run_id or f"rag_v42_benchmark_{ts}_{uuid.uuid4().hex[:6]}"
    base_dir = output_base_dir or Path("reports/runs")
    run_dir = base_dir / actual_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing v4.2 RAG run directory: {run_dir}")

    queries = build_frozen_v42_eval_queries()
    eval_sha = compute_eval_set_sha256(queries)
    qrels_diff = audit_qrels_differences(queries)
    repro_meta = _collect_reproducibility_metadata(
        kb_index_path=kb_index_path, skills_dir=skills_dir, eval_sha=eval_sha
    )

    docs_2819 = load_existing_2819_documents(kb_index_path=kb_index_path, skills_dir=skills_dir)
    docs_expanded = load_full_official_knowledge_corpus(
        kb_index_path=kb_index_path, skills_dir=skills_dir, include_expanded_pack=True
    )
    legacy_skills_2819 = load_product_router_skills(
        kb_index_path=kb_index_path, skills_dir=skills_dir, include_expanded_pack=False
    )
    aligned_skills_2883 = load_product_router_skills(
        kb_index_path=kb_index_path, skills_dir=skills_dir, include_expanded_pack=True
    )

    embedder = MultilingualCpuEmbedding()
    reranker = LightweightCpuReranker()

    eval_existing = _evaluate_suite_for_corpus(
        corpus_mode="existing_2819",
        documents=docs_2819,
        queries=queries,
        embedder=embedder,
        reranker=reranker,
    )
    eval_expanded = _evaluate_suite_for_corpus(
        corpus_mode="expanded_full",
        documents=docs_expanded,
        queries=queries,
        embedder=embedder,
        reranker=reranker,
        legacy_skills_2819=legacy_skills_2819,
        aligned_skills_2883=aligned_skills_2883,
    )

    showcase_ids = ("q01_idor_ko", "q01_idor_en", "q04_ssrf_ko", "q04_ssrf_en", "u02_deser_ko", "u02_deser_en", "q13_ood_weather_ko")
    side_by_side: list[dict[str, Any]] = []
    for qid in showcase_ids:
        side_by_side.append(
            {
                "query_id": qid,
                "query_text": eval_expanded["adapters"]["A_legacy_hashed_bow_inmemory"]["per_query"][qid]["query_text"],
                "existing_2819_A_legacy_top3": eval_existing["adapters"]["A_legacy_hashed_bow_inmemory"]["per_query"][qid]["retrieved_top5"][:3],
                "expanded_E_hybrid_top3": eval_expanded["adapters"]["E_hybrid_bm25_faiss_rrf"]["per_query"][qid]["retrieved_top5"][:3],
                "expanded_E_abstained": eval_expanded["adapters"]["E_hybrid_bm25_faiss_rrf"]["per_query"][qid]["abstained"],
                "expanded_F_reranker_top3": eval_expanded["adapters"]["F_hybrid_plus_cpu_reranker"]["per_query"][qid]["retrieved_top5"][:3],
                "expanded_F_abstained": eval_expanded["adapters"]["F_hybrid_plus_cpu_reranker"]["per_query"][qid]["abstained"],
            }
        )

    config_consistency_verified = (
        eval_existing["runtime_configs_from_instances"] == repro_meta["retriever_hyperparameters"]
        and eval_expanded["runtime_configs_from_instances"] == repro_meta["retriever_hyperparameters"]
    )
    repro_meta["runtime_config_consistency_verified"] = config_consistency_verified
    assert config_consistency_verified, (
        "Runtime retriever config diverged from recorded hyperparameters in reproducibility metadata!"
    )

    elapsed_sec = round(time.monotonic() - t0, 2)
    payload: dict[str, Any] = {
        "run_id": actual_run_id,
        "version": "v4.2",
        "paid_llm_api_calls": 0,
        "elapsed_seconds": elapsed_sec,
        "reproducibility_metadata": repro_meta,
        "qrels_diff_audit": qrels_diff,
        "models": {
            "multilingual_cpu_embedding": DEFAULT_MULTILINGUAL_MODEL,
            "optional_cpu_reranker": DEFAULT_RERANKER_MODEL,
            "vector_index_engine": "faiss-cpu IndexFlatIP",
            "lexical_engine": "rank_bm25.BM25Okapi",
        },
        "frozen_eval_set": {
            "total_queries": len(queries),
            "dev_diag_queries": sum(1 for q in queries if q.split == "dev_diag"),
            "eval_unseen_queries": sum(1 for q in queries if q.split == "eval_unseen"),
            "ood_queries": sum(1 for q in queries if q.expect_abstention),
            "multi_evidence_queries": sum(1 for q in queries if q.requires_multi_evidence),
            "eval_set_sha256": eval_sha,
        },
        "corpora": {
            "existing_2819": eval_existing,
            "expanded_full": eval_expanded,
        },
        "side_by_side_examples": side_by_side,
    }

    manifest = {
        "run_id": actual_run_id,
        "version": "v4.2",
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "paid_llm_api_calls": 0,
        "eval_set_sha256": eval_sha,
        "existing_corpus_sha256": eval_existing["corpus_manifest"]["corpus_manifest_sha256"],
        "expanded_corpus_sha256": eval_expanded["corpus_manifest"]["corpus_manifest_sha256"],
        "existing_indexed_input_hashes": eval_existing["indexed_input_hashes"],
        "expanded_indexed_input_hashes": eval_expanded["indexed_input_hashes"],
        "reproducibility_metadata": repro_meta,
    }

    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "result.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "report.md").write_text(_render_v42_report_md(payload), encoding="utf-8")

    payload["output_dir"] = str(run_dir)
    return payload


def _render_v42_report_md(payload: dict[str, Any]) -> str:
    qd = payload["qrels_diff_audit"]
    lines = [
        "# VSAI / ACIP v4.2 Hybrid RAG 독립 정량·제품 전달 평가 보고서",
        "",
        f"- **run_id:** `{payload['run_id']}`",
        f"- **유료 LLM API 호출:** `{payload['paid_llm_api_calls']}`회 / **실행 시간:** `{payload['elapsed_seconds']}s`",
        f"- **동결 평가 세트:** 총 `{payload['frozen_eval_set']['total_queries']}`건 (`dev_diag={payload['frozen_eval_set']['dev_diag_queries']}`, `eval_unseen={payload['frozen_eval_set']['eval_unseen_queries']}`, `ood={payload['frozen_eval_set']['ood_queries']}`, `sha256={payload['frozen_eval_set']['eval_set_sha256'][:16]}...`)",
        f"- **정답 기준 차이 감사:** 기존 2,819 정답 대비 확장 정답에서 `{qd['queries_with_omitted_existing_docs']}`개 질의, `{qd['total_omitted_existing_doc_entries']}`개 보조 항목 제외 — 동일 정답(`existing_2819`)·합집합(`union_preserved`)·확장(`expanded_full`) 3종을 모두 분리 보고",
        "",
    ]

    for ck, label in (("existing_2819", "기존 2,819건 코퍼스 단독"), ("expanded_full", "확장 2,883건 코퍼스 (확장 정답 기준)")):
        c = payload["corpora"][ck]
        lines += [
            f"## {label} (`{c['corpus_manifest']['total_documents']}`건) — A~F 정량 비교",
            "",
            "| 어댑터 | Recall@5 | Precision@5 | MRR | nDCG@5 (Unseen) | KO nDCG@5 | EN nDCG@5 | KO-EN 차 | 근거없음 추천율 | p50 / p95 (ms) | 색인(s) / 디스크(MB) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for aname in ALL_ADAPTER_NAMES:
            ad = c["adapters"][aname]
            ov = ad["metrics"]["overall"]
            un = ad["metrics"]["eval_unseen"]
            lines.append(
                f"| `{aname}` | {ov['recall_at_5']:.3f} | {ov['precision_at_5']:.3f} | {ov['mrr']:.3f} | "
                f"{ov['ndcg_at_5']:.3f} ({un['ndcg_at_5']:.3f}) | {ov['ko_aligned_ndcg_at_5']:.3f} | "
                f"{ov['en_aligned_ndcg_at_5']:.3f} | {ov['ko_minus_en_ndcg_gap']:+.3f} | "
                f"{ov['ungrounded_recommendation_rate']*100:.1f}% | {ov['latency_p50_ms']:.1f} / {ov['latency_p95_ms']:.1f} | "
                f"{ad['index_build_seconds']:.2f}s / {ad['index_disk_mb']:.2f} |"
            )
        sh = c["hybrid_E_vs_reranker_F_ndcg_distribution"]
        lines += [
            "",
            f"- **Hybrid(E) 대비 Reranker(F) 질의별 nDCG@5 변화 분포:** "
            f"한국어 `{sh['ko']['total_groundable']}`건 중 개선 `{sh['ko']['improved']}` / 동일 `{sh['ko']['unchanged']}` / 하락 `{sh['ko']['degraded']}` (평균 `{sh['ko']['mean_delta']:+.4f}`) · "
            f"영어 `{sh['en']['total_groundable']}`건 중 개선 `{sh['en']['improved']}` / 동일 `{sh['en']['unchanged']}` / 하락 `{sh['en']['degraded']}` (평균 `{sh['en']['mean_delta']:+.4f}`)",
            "",
        ]

    # 동일 정답 기준 비교표 (확장 2,883건 코퍼스를 기존 2,819 정답 및 합집합 정답으로 채점)
    exp_c = payload["corpora"]["expanded_full"]
    lines += [
        "## 확장 2,883건 코퍼스의 동일 정답(`existing_2819`) vs 합집합 보존(`union_preserved`) vs 확장 정답 비교",
        "",
        "| 어댑터 | 동일 정답(2819) nDCG@5 | 합집합 보존 nDCG@5 | 확장 정답 nDCG@5 |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for aname in ALL_ADAPTER_NAMES:
        ad = exp_c["adapters"][aname]
        lines.append(
            f"| `{aname}` | {ad['same_qrels_existing_2819']['overall']['ndcg_at_5']:.3f} | "
            f"{ad['union_preserved_qrels']['overall']['ndcg_at_5']:.3f} | "
            f"{ad['metrics']['overall']['ndcg_at_5']:.3f} |"
        )
    lines.append("")

    # 제품 SkillRouter 전달 정합성 비교표
    prd = exp_c.get("product_skill_router_delivery") or {}
    if prd:
        lines += [
            "## 제품 `SkillRouter` 검색-전달 정합성 비교 (벤치마크 성능 vs 제품 연결 전달률 분리)",
            "",
            "| 카탈로그 구성 | 어댑터 | 검색 Raw Hits | 최종 전달 Hits | 누락 Hits | 전달률 | ID·순위 1:1 일치 질의 | OOD 기권 |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for cat_lbl, cat_data in prd.items():
            for aname, st in cat_data["adapters"].items():
                lines.append(
                    f"| `{cat_lbl}` ({cat_data['router_skill_count']}건) | `{aname}` | {st['groundable_raw_hits']} | "
                    f"{st['groundable_delivered_hits']} | {st['groundable_dropped_hits']} | "
                    f"{st['delivery_rate']*100:.1f}% | {st['rank_and_id_1to1_preserved_queries']}/{st['groundable_queries_total']} | "
                    f"{st['ood_abstained_ratio']} |"
                )
        lines.append("")

    return "\n".join(lines)


if __name__ == "__main__":
    res = run_v42_hybrid_rag_benchmark()
    exp_c = res["corpora"]["expanded_full"]
    print(
        json.dumps(
            {
                "run_id": res["run_id"],
                "output_dir": res["output_dir"],
                "elapsed_seconds": res["elapsed_seconds"],
                "qrels_diff_summary": {
                    "queries": res["qrels_diff_audit"]["queries_with_omitted_existing_docs"],
                    "omitted_entries": res["qrels_diff_audit"]["total_omitted_existing_doc_entries"],
                },
                "expanded_E_vs_F_shift": {
                    "ko": {k: v for k, v in exp_c["hybrid_E_vs_reranker_F_ndcg_distribution"]["ko"].items() if k != "details"},
                    "en": {k: v for k, v in exp_c["hybrid_E_vs_reranker_F_ndcg_distribution"]["en"].items() if k != "details"},
                },
                "product_router_delivery_summary": {
                    cat: {
                        a: {
                            "delivered": f"{st['groundable_delivered_hits']}/{st['groundable_raw_hits']}",
                            "dropped": st["groundable_dropped_hits"],
                            "ood": st["ood_abstained_ratio"],
                        }
                        for a, st in data["adapters"].items()
                    }
                    for cat, data in (exp_c.get("product_skill_router_delivery") or {}).items()
                },
            },
            ensure_ascii=False,
            indent=2,
        )
    )

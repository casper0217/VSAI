"""VSAI v4.3 3계층 메모리 아키텍처 — Semantic Memory / Episodic Memory / Working Memory 엄격 분리.

설계 원칙:
1. Semantic Memory (`official_knowledge`): 공식 보안·업무 지식 RAG 인덱스 (읽기 전용 참조).
2. Episodic Memory (`self_experiment_experience`): 독립 검증을 통과한 과거 수행 경험만 SQLite 영속 저장.
   - Semantic Memory와 물리적·인덱스 수준에서 완전 분리한다.
   - 벡터 검색 사용 시에도 기존 CPU 다국어 임베더(`MultilingualCpuEmbedding`)를 공유해
     모델 가중치 중복 적재를 방지하고, 별도 분리된 벡터 인덱스만 유지한다.
   - 단독으로 독립 증거(`Evidence`)나 취약점 확정(`CONFIRMED`)을 대체하지 않는다.
3. Working Memory: 현재 실행 턴·과제 범위의 임시 문맥 저장소.
   - 실행 종료 시 `clear()`로 명시 정리하며, 검증 없이 Episodic/Semantic Memory로 자동 승격하지 않는다.
"""
from __future__ import annotations

import time
from typing import Any

from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.retrievers import (
    BM25OkapiRetriever,
    BaseKnowledgeRetriever,
    HybridBm25FaissRetriever,
    MultilingualCpuEmbedding,
    RetrievalSearchOutput,
)
from vsai.knowledge.schemas import SecurityKnowledgeDocument


class SemanticMemory:
    """의미 기억(Semantic Memory) — 공식 지식 및 도메인 업무 규칙 전용 RAG 계층."""

    def __init__(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        retriever: BaseKnowledgeRetriever | None = None,
        embedder: MultilingualCpuEmbedding | None = None,
        use_hybrid_vector: bool = True,
        min_dense_grounding: float = 0.15,
    ) -> None:
        for d in documents:
            if d.provenance.knowledge_layer != "official_knowledge":
                raise ValueError(
                    f"SemanticMemory accepts only official_knowledge docs; got {d.doc_id} ({d.provenance.knowledge_layer})"
                )
        self.documents = list(documents)
        self.documents_by_id = {d.doc_id: d for d in self.documents}
        self.embedder = embedder
        if retriever is not None:
            self.retriever: BaseKnowledgeRetriever = retriever
        elif use_hybrid_vector and embedder is not None:
            self.retriever = HybridBm25FaissRetriever(
                embedder=embedder,
                min_dense_grounding=min_dense_grounding,
            )
            self.retriever.build_index(self.documents)
        else:
            self.retriever = BM25OkapiRetriever(min_grounding_score=0.01)
            self.retriever.build_index(self.documents)

    def retrieve(self, query: str, *, top_k: int = 3) -> tuple[RetrievalSearchOutput, float]:
        t0 = time.perf_counter()
        out = self.retriever.search(query, top_k=top_k, allow_experience_layer=False)
        ms = (time.perf_counter() - t0) * 1000.0
        return out, round(ms, 3)


class EpisodicMemory:
    """일화 기억(Episodic Memory) — 독립 검증된 과거 수행 경험 전용 계층(SQLite + 선택적 분리 RAG)."""

    def __init__(
        self,
        store: VerifiedExperienceStore,
        *,
        embedder: MultilingualCpuEmbedding | None = None,
        use_hybrid_vector: bool = True,
        min_dense_grounding: float = 0.15,
        allowed_origins: set[str] | None = None,
    ) -> None:
        self.store = store
        self.embedder = embedder
        self.use_hybrid_vector = use_hybrid_vector
        self.min_dense_grounding = min_dense_grounding
        self.allowed_origins = set(allowed_origins) if allowed_origins is not None else None
        self._retriever: BaseKnowledgeRetriever | None = None
        self._indexed_doc_ids: tuple[str, ...] = ()
        self.refresh_index()

    def refresh_index(self, *, now_utc: str | None = None) -> int:
        """활성(비폐기·비만료·허용 출처) 검증 경험만으로 별도 분리된 검색 인덱스를 재구축한다."""
        active_docs = self.store.list_all(
            include_revoked=False,
            include_expired=False,
            allowed_origins=self.allowed_origins,
            now_utc=now_utc,
        )
        self._indexed_doc_ids = tuple(d.doc_id for d in active_docs)
        if not active_docs:
            self._retriever = None
            return 0
        if self.use_hybrid_vector and self.embedder is not None:
            ret = HybridBm25FaissRetriever(
                embedder=self.embedder,
                min_dense_grounding=self.min_dense_grounding,
            )
            ret.build_index(active_docs)
            self._retriever = ret
        else:
            ret_bm = BM25OkapiRetriever(min_grounding_score=0.01)
            ret_bm.build_index(active_docs)
            self._retriever = ret_bm
        return len(active_docs)

    def retrieve_rag(
        self,
        query: str,
        *,
        top_k: int = 3,
        applicable_scope: str | None = None,
    ) -> tuple[list[dict[str, Any]], float]:
        """별도 분리된 경험 인덱스에서 유사 경험을 검색한다(P0-3: applicable_scope 지정 시 동일 업무 범위만 반환)."""
        t0 = time.perf_counter()
        active_docs = self.store.list_all(
            include_revoked=False,
            include_expired=False,
            allowed_origins=self.allowed_origins,
        )
        active_ids = tuple(d.doc_id for d in active_docs)
        if active_ids != self._indexed_doc_ids:
            self.refresh_index()
        if self._retriever is None:
            return [], round((time.perf_counter() - t0) * 1000.0, 3)
        # 범위 필터가 지정되면 전체 후보 풀을 검색한 뒤 동일 applicable_scope만 top_k로 추려 F와 공정 조건 통일
        search_k = len(active_docs) if applicable_scope is not None else top_k
        out = self._retriever.search(query, top_k=max(top_k, search_k), allow_experience_layer=True)
        docs_by_id = {d.doc_id: d for d in active_docs}
        results: list[dict[str, Any]] = []
        for hit in out.hits:
            doc = docs_by_id.get(hit.doc_id)
            if doc is None:
                continue
            meta = self.store.get_metadata(doc.doc_id)
            if applicable_scope is not None and meta.get("applicable_scope") != applicable_scope:
                continue
            results.append(
                {
                    "experience_id": doc.doc_id,
                    "score": round(float(hit.score), 4),
                    "title": doc.title,
                    "summary": doc.summary,
                    "root_cause": doc.root_cause,
                    "normal_alternatives": list(doc.normal_operation_alternatives),
                    "defense_requirements": list(doc.defense_requirements),
                    "remediation": list(doc.remediation),
                    "metadata": meta,
                }
            )
            if len(results) >= top_k:
                break
        ms = (time.perf_counter() - t0) * 1000.0
        return results, round(ms, 3)

    def retrieve_structured(
        self,
        *,
        task_type: str | None = None,
        applicable_scope: str | None = None,
        keywords: list[str] | None = None,
        top_k: int = 3,
    ) -> tuple[list[dict[str, Any]], float]:
        """벡터 검색 없이 SQLite/구조화 조건으로 검증 경험을 조회한다(Arm F)."""
        t0 = time.perf_counter()
        rows = self.store.query_structured(
            task_type=task_type,
            applicable_scope=applicable_scope,
            allowed_origins=self.allowed_origins,
            keywords=keywords,
            top_k=top_k,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        return rows, round(ms, 3)

    def export_lessons_summary(
        self,
        *,
        task_type: str | None = None,
        applicable_scope: str | None = None,
        max_items: int = 8,
    ) -> tuple[str, float]:
        """검증 경험 교훈 요약을 반환한다(Arm G)."""
        t0 = time.perf_counter()
        txt = self.store.export_verified_lessons_summary(
            task_type=task_type,
            applicable_scope=applicable_scope,
            max_items=max_items,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        return txt, round(ms, 3)


class WorkingMemory:
    """작업 기억(Working Memory) — 현재 실행 과제 전용 임시 문맥 및 명시적 수명주기 정리."""

    def __init__(self, *, run_id: str, task_id: str, max_items: int = 64) -> None:
        self.run_id = run_id
        self.task_id = task_id
        self.max_items = max_items
        self._observations: list[dict[str, Any]] = []
        self._hypotheses: list[dict[str, Any]] = []
        self._retrieved_refs: list[dict[str, Any]] = []
        self._cleared: bool = False

    def add_observation(self, obs: dict[str, Any]) -> None:
        self._cleared = False
        self._observations.append(dict(obs))
        if len(self._observations) > self.max_items:
            self._observations = self._observations[-self.max_items :]

    def add_hypothesis(self, hyp: dict[str, Any]) -> None:
        self._cleared = False
        self._hypotheses.append(dict(hyp))
        if len(self._hypotheses) > self.max_items:
            self._hypotheses = self._hypotheses[-self.max_items :]

    def add_retrieved_ref(self, ref: dict[str, Any]) -> None:
        self._cleared = False
        self._retrieved_refs.append(dict(ref))
        if len(self._retrieved_refs) > self.max_items:
            self._retrieved_refs = self._retrieved_refs[-self.max_items :]

    def snapshot(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "task_id": self.task_id,
            "observations_count": len(self._observations),
            "hypotheses_count": len(self._hypotheses),
            "retrieved_refs_count": len(self._retrieved_refs),
            "cleared": self._cleared,
        }

    def clear(self) -> None:
        """과제 종료 시 작업 기억을 즉시 비워 타 과제 오염을 차단한다."""
        self._observations.clear()
        self._hypotheses.clear()
        self._retrieved_refs.clear()
        self._cleared = True


class ThreeLayerMemoryManager:
    """Semantic / Episodic / Working 3계층 메모리 통합 관리자 (물리·역할·증거 경계 분리 감사)."""

    def __init__(
        self,
        *,
        semantic: SemanticMemory,
        episodic: EpisodicMemory,
    ) -> None:
        self.semantic = semantic
        self.episodic = episodic

    def new_working_memory(self, *, run_id: str, task_id: str) -> WorkingMemory:
        return WorkingMemory(run_id=run_id, task_id=task_id)

    def audit_separation(self) -> dict[str, Any]:
        sem_ids = set(self.semantic.documents_by_id.keys())
        epi_ids = {d.doc_id for d in self.episodic.store.list_all(include_revoked=True, include_expired=True)}
        overlap = sorted(sem_ids & epi_ids)
        return {
            "semantic_docs_count": len(sem_ids),
            "episodic_active_docs_count": len(self.episodic.store.list_all(include_revoked=False, include_expired=False)),
            "episodic_total_docs_count": len(epi_ids),
            "index_id_overlap_count": len(overlap),
            "semantic_and_episodic_strictly_separated": (
                len(overlap) == 0 and (self.semantic.retriever is not self.episodic._retriever)
            ),
            "shared_embedding_provider": (
                self.semantic.embedder is not None and self.semantic.embedder is self.episodic.embedder
            ),
            "episodic_sqlite_persisted": self.episodic.store.db_path is not None,
            "is_independent_evidence": False,
            "can_confirm_finding": False,
        }

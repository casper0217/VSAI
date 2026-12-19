from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vsai.core.ingestor import PageSnapshot
from vsai.core.skill_loader import Skill
from vsai.core.vector_store import (
    ChromaVectorStore,
    EmbeddingProvider,
    HashedBoWEmbedding,
    InMemoryVectorStore,
    VectorStore,
)


@dataclass
class RoutedSkill:
    """시맨틱 라우팅 결과 (선택된 Skill과 유사도 점수)."""

    skill: Skill
    score: float


@dataclass
class SkillDeliveryAuditResult:
    """검색 결과와 제품 SkillRouter 최종 전달 결과 간의 1:1 정합성 감사 결과."""

    query: str
    abstained: bool
    abstention_reason: str | None
    raw_hits_count: int
    delivered_count: int
    dropped_count: int
    routed_skills: list[RoutedSkill]
    delivered_records: list[dict[str, Any]]
    dropped_records: list[dict[str, Any]]


class SkillRouter:
    """2단계 계층적 RAG / 시맨틱 라우터 (EmbeddingProvider + VectorStore 어댑터 기반).

    - ChromaDB가 설치되어 있고 `use_chroma=True`면 ChromaVectorStore를 자동 사용
    - 미설치 환경에서는 InMemoryVectorStore로 안전하게 폴백
    - 추후 FAISS 백엔드(FaissVectorStore)를 추가해도 인터페이스 변경 없이 교체 가능
    """

    def __init__(
        self,
        skills: list[Skill],
        embedder: EmbeddingProvider | None = None,
        store: VectorStore | None = None,
        use_chroma: bool = False,
        retriever: Any | None = None,
    ) -> None:
        self.skills_by_id: dict[str, Skill] = {s.id: s for s in skills}
        self.retriever = retriever
        self.embedder: EmbeddingProvider = embedder or HashedBoWEmbedding()

        if store is not None:
            self.store: VectorStore = store
        elif use_chroma:
            try:
                self.store = ChromaVectorStore()
            except RuntimeError:
                self.store = InMemoryVectorStore()
        else:
            self.store = InMemoryVectorStore()

        # 선택적 교체 검색 어댑터(BM25/Hybrid/Reranker)가 주어지면 별도 벡터 업서트를 건너뛴다
        if self.retriever is None:
            for skill in skills:
                summary = self._build_collection_summary(skill)
                vec = self.embedder.embed(summary)
                self.store.upsert(
                    doc_id=skill.id,
                    vector=vec,
                    metadata={
                        "owasp": skill.owasp,
                        "access_level": skill.access_level,
                    },
                )

    @staticmethod
    def _build_collection_summary(skill: Skill) -> str:
        return " ".join([skill.id, skill.owasp, skill.title, " ".join(skill.keywords)])

    def retrieve_with_delivery_audit(
        self,
        query: str,
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> SkillDeliveryAuditResult:
        """검색 결과(raw hits)와 제품 최종 전달 결과의 ID·순위·출처·누락 수·사유를 1:1 대조 반환."""
        if self.retriever is not None:
            out = self.retriever.search(
                query,
                top_k=top_k,
                allowed_access_levels=allowed_access_levels,
            )
            if out.abstained:
                return SkillDeliveryAuditResult(
                    query=query,
                    abstained=True,
                    abstention_reason=out.abstention_reason,
                    raw_hits_count=0,
                    delivered_count=0,
                    dropped_count=0,
                    routed_skills=[],
                    delivered_records=[],
                    dropped_records=[],
                )
            routed: list[RoutedSkill] = []
            delivered_recs: list[dict[str, Any]] = []
            dropped_recs: list[dict[str, Any]] = []
            for h in out.hits:
                if h.doc_id in self.skills_by_id:
                    sk = self.skills_by_id[h.doc_id]
                    routed.append(RoutedSkill(skill=sk, score=h.score))
                    delivered_recs.append(
                        {
                            "doc_id": h.doc_id,
                            "search_rank": h.rank,
                            "delivered_rank": len(routed),
                            "score": h.score,
                            "source": h.source,
                            "skill_source_path": sk.source_path,
                            "origin_kind": h.origin_kind,
                        }
                    )
                else:
                    dropped_recs.append(
                        {
                            "doc_id": h.doc_id,
                            "search_rank": h.rank,
                            "score": h.score,
                            "category": h.category,
                            "source": h.source,
                            "reason": "missing_from_router_skill_catalog",
                        }
                    )
            return SkillDeliveryAuditResult(
                query=query,
                abstained=False,
                abstention_reason=None,
                raw_hits_count=len(out.hits),
                delivered_count=len(routed),
                dropped_count=len(dropped_recs),
                routed_skills=routed,
                delivered_records=delivered_recs,
                dropped_records=dropped_recs,
            )

        query_vec = self.embedder.embed(query)
        hits = self.store.search(
            query_vector=query_vec,
            top_k=top_k,
            allowed_access_levels=allowed_access_levels,
        )
        routed = []
        delivered_recs = []
        dropped_recs = []
        for idx, (doc_id, score) in enumerate(hits, start=1):
            if doc_id in self.skills_by_id:
                sk = self.skills_by_id[doc_id]
                routed.append(RoutedSkill(skill=sk, score=score))
                delivered_recs.append(
                    {
                        "doc_id": doc_id,
                        "search_rank": idx,
                        "delivered_rank": len(routed),
                        "score": score,
                        "source": sk.source_path,
                        "skill_source_path": sk.source_path,
                        "origin_kind": "vector_store_direct",
                    }
                )
            else:
                dropped_recs.append(
                    {
                        "doc_id": doc_id,
                        "search_rank": idx,
                        "score": score,
                        "reason": "missing_from_router_skill_catalog",
                    }
                )
        return SkillDeliveryAuditResult(
            query=query,
            abstained=False,
            abstention_reason=None,
            raw_hits_count=len(hits),
            delivered_count=len(routed),
            dropped_count=len(dropped_recs),
            routed_skills=routed,
            delivered_records=delivered_recs,
            dropped_records=dropped_recs,
        )

    def retrieve(
        self,
        query: str,
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> list[RoutedSkill]:
        """코드 레벨 Pre-filtering(접근 권한) 후 유사도가 높은 상위 K개 Skill을 반환."""
        return self.retrieve_with_delivery_audit(
            query=query,
            top_k=top_k,
            allowed_access_levels=allowed_access_levels,
        ).routed_skills

    def retrieve_for_snapshot(
        self,
        snapshot: PageSnapshot,
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> list[RoutedSkill]:
        return self.audit_for_snapshot(snapshot, top_k, allowed_access_levels).routed_skills

    def audit_for_snapshot(
        self,
        snapshot: PageSnapshot,
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> SkillDeliveryAuditResult:
        """Route once and keep the distinction between raw candidates and selected skills."""
        query_parts = [
            snapshot.url,
            snapshot.title,
            " ".join(snapshot.missing_security_headers),
            " ".join(snapshot.headers.keys()),
            " ".join(f.get("action", "") for f in snapshot.forms),
        ]
        if any("cookie" in k for k in snapshot.headers):
            query_parts.append("cookie session auth login")
        if any(seg in snapshot.url.lower() for seg in ("/user", "/admin", "/api", "/rest")):
            query_parts.append("access control authorization role api idor")
        if snapshot.missing_security_headers:
            query_parts.append("security headers misconfiguration csp hsts")
        if snapshot.forms:
            query_parts.append("injection form input parameter sql xss ssti template")
        if any(seg in snapshot.url.lower() for seg in ("basket", "cart", "order", "membership", "chatbot")):
            query_parts.append("design business logic workflow basket membership")
        if snapshot.status_code >= 300:
            query_parts.append("exception error redirect unhandled")

        return self.retrieve_with_delivery_audit(
            query=" ".join(query_parts),
            top_k=top_k,
            allowed_access_levels=allowed_access_levels,
        )

    def auto_classify_text(self, document_text: str) -> str | None:
        """새 문서 입력 시 1단계 라우터와 비교해 가장 유사한 Skill 컬렉션 ID를 자동 추천."""
        results = self.retrieve(
            document_text,
            top_k=1,
            allowed_access_levels={"standard", "restricted"},
        )
        if not results or results[0].score <= 0.0:
            return None
        return results[0].skill.id

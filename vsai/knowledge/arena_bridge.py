from __future__ import annotations

from typing import Any

from vsai.knowledge.corpus import VerifiedExperienceStore
from vsai.knowledge.retrievers import BaseKnowledgeRetriever
from vsai.knowledge.schemas import KnowledgeGuidanceBundle, SecurityKnowledgeDocument


class ArenaKnowledgeBridge:
    """보안 지식 검색 결과를 독립 Evidence와 엄격 분리해 판단·Arena 계층에 연결하는 어댑터.

    핵심 불변식:
    - 반환되는 `KnowledgeGuidanceBundle`은 `is_independent_evidence=False`, `can_confirm_finding=False`를
      스키마 수준(`Literal[False]`)에서 강제한다.
    - 공식 지식(`official_knowledge`)과 자체 실험 경험(`self_experiment_experience`)을 분리 유지하며,
      향후 v4.4 검증 경험 메모리 및 SIMULATION 학습 정책 결합 시 확장 훅(`attach_experience_store`)을 제공한다.
    - 이번 단계에서 PPO와 Fine-tuning은 보류한다.
    """

    def __init__(
        self,
        retriever: BaseKnowledgeRetriever,
        documents_by_id: dict[str, SecurityKnowledgeDocument],
        experience_store: VerifiedExperienceStore | None = None,
    ) -> None:
        self.retriever = retriever
        self.documents_by_id = documents_by_id
        self.experience_store = experience_store

    def consult_for_hypothesis(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> KnowledgeGuidanceBundle:
        """관측 요약·가설 질의에 대해 원인·정상 대안·방어 요구사항·수정 권고를 구조화해 반환한다."""
        search_out = self.retriever.search(
            query,
            top_k=top_k,
            allowed_access_levels=allowed_access_levels,
            allow_experience_layer=allow_experience_layer,
        )
        if search_out.abstained or not search_out.hits:
            return KnowledgeGuidanceBundle(
                query=query,
                retriever_name=search_out.retriever_name,
                abstained_no_grounding=True,
                abstention_reason=search_out.abstention_reason or "관련 보안 지식 근거가 부족해 추천을 보류함",
                hits=(),
                candidate_root_causes=(),
                normal_operation_alternatives=(),
                defense_requirements=(),
                remediation_guidance=(),
                provenance_summary=(),
            )

        root_causes: list[str] = []
        normal_alts: list[str] = []
        defense_reqs: list[str] = []
        remediations: list[str] = []
        prov_summary: list[dict[str, Any]] = []

        for hit in search_out.hits:
            doc = self.documents_by_id.get(hit.doc_id)
            if doc is None:
                continue
            if doc.root_cause and doc.root_cause not in root_causes:
                root_causes.append(doc.root_cause)
            for alt in doc.normal_operation_alternatives:
                if alt and alt not in normal_alts:
                    normal_alts.append(alt)
            for req in doc.defense_requirements:
                if req and req not in defense_reqs:
                    defense_reqs.append(req)
            for rem in doc.remediation:
                if rem and rem not in remediations:
                    remediations.append(rem)
            prov_summary.append(
                {
                    "doc_id": doc.doc_id,
                    "source": doc.provenance.source,
                    "origin_kind": doc.provenance.origin_kind,
                    "version": doc.provenance.version,
                    "metadata_verification_status": doc.provenance.metadata_verification_status,
                    "trust_level": doc.provenance.trust_level,
                    "knowledge_layer": doc.provenance.knowledge_layer,
                    "content_sha256": doc.provenance.content_sha256[:16],
                    "is_untrusted_remote": doc.provenance.is_untrusted_remote,
                }
            )

        return KnowledgeGuidanceBundle(
            query=query,
            retriever_name=search_out.retriever_name,
            abstained_no_grounding=False,
            abstention_reason=None,
            hits=tuple(search_out.hits),
            candidate_root_causes=tuple(root_causes[:5]),
            normal_operation_alternatives=tuple(normal_alts[:5]),
            defense_requirements=tuple(defense_reqs[:6]),
            remediation_guidance=tuple(remediations[:6]),
            provenance_summary=tuple(prov_summary),
        )

    def consult_episodic_memory(
        self,
        query: str,
        *,
        task_type: str | None = None,
        applicable_scope: str | None = None,
        top_k: int = 3,
    ) -> KnowledgeGuidanceBundle:
        """연결된 `VerifiedExperienceStore`에서 활성 검증 경험을 조회해 참고 권고로 반환한다.

        반환 `KnowledgeGuidanceBundle`은 항상 `is_independent_evidence=False`, `can_confirm_finding=False`를 유지하며
        공식 지식(`SemanticMemory`)과 별도 경로로 조회된다.
        """
        if self.experience_store is None:
            return KnowledgeGuidanceBundle(
                query=query,
                retriever_name="episodic_store_unattached",
                abstained_no_grounding=True,
                abstention_reason="VerifiedExperienceStore가 연결되지 않음",
                hits=(),
                candidate_root_causes=(),
                normal_operation_alternatives=(),
                defense_requirements=(),
                remediation_guidance=(),
                provenance_summary=(),
            )
        tokens = [t.strip() for t in query.split() if len(t.strip()) >= 2]
        rows = self.experience_store.query_structured(
            task_type=task_type,
            applicable_scope=applicable_scope,
            keywords=tokens,
            top_k=top_k,
        )
        if not rows:
            return KnowledgeGuidanceBundle(
                query=query,
                retriever_name="episodic_sqlite_structured",
                abstained_no_grounding=True,
                abstention_reason="조건에 일치하는 활성 검증 경험이 없음",
                hits=(),
                candidate_root_causes=(),
                normal_operation_alternatives=(),
                defense_requirements=(),
                remediation_guidance=(),
                provenance_summary=(),
            )
        from vsai.knowledge.schemas import RetrievedKnowledgeHit

        hits = tuple(
            RetrievedKnowledgeHit(
                doc_id=r["experience_id"],
                score=float(r["score"]),
                rank=idx,
                category="verified_experience",
                title=r["title"],
                canonical_ids=(),
                trust_level="verified_experience",
                origin_kind="internal_authored_summary",
                source=f"VSAI Verified Experience ({r['metadata']['source_run_id']})",
                knowledge_layer="self_experiment_experience",
                snippet=r["summary"][:240],
            )
            for idx, r in enumerate(rows, start=1)
        )
        root_causes = tuple(dict.fromkeys(r["root_cause"] for r in rows if r["root_cause"]))[:5]
        normal_alts = tuple(dict.fromkeys(a for r in rows for a in r["normal_alternatives"] if a))[:5]
        defense_reqs = tuple(dict.fromkeys(d for r in rows for d in r["defense_requirements"] if d))[:6]
        remediations = tuple(dict.fromkeys(m for r in rows for m in r["remediation"] if m))[:6]
        prov_summary = tuple(
            {
                "doc_id": r["experience_id"],
                "source": f"VSAI Verified Experience ({r['metadata']['source_run_id']})",
                "origin_kind": "internal_authored_summary",
                "version": r["metadata"]["data_version"],
                "verification_status": r["metadata"]["verification_status"],
                "trust_level": "verified_experience",
                "knowledge_layer": "self_experiment_experience",
                "content_sha256": r["metadata"]["content_sha256"][:16],
                "evidence_refs": list(r["metadata"]["evidence_refs"]),
                "applicable_scope": r["metadata"]["applicable_scope"],
                "is_untrusted_remote": False,
            }
            for r in rows
        )
        return KnowledgeGuidanceBundle(
            query=query,
            retriever_name="episodic_sqlite_structured",
            abstained_no_grounding=False,
            abstention_reason=None,
            hits=hits,
            candidate_root_causes=root_causes,
            normal_operation_alternatives=normal_alts,
            defense_requirements=defense_reqs,
            remediation_guidance=remediations,
            provenance_summary=prov_summary,
        )

    def summarize_v44_extension_boundary(self) -> dict[str, Any]:
        """검증 경험 메모리 + SIMULATION 정책 연결 경계(PPO/Fine-tuning 보류 명시)."""
        return {
            "official_knowledge_docs_indexed": len(self.documents_by_id),
            "verified_experience_attached": self.experience_store is not None,
            "verified_experience_count": len(self.experience_store.list_all()) if self.experience_store else 0,
            "verified_experience_sqlite_persisted": bool(
                self.experience_store is not None and self.experience_store.db_path is not None
            ),
            "independent_evidence_separation": True,
            "can_confirm_finding_from_rag_alone": False,
            "ppo_status": "DEFERRED",
            "finetuning_status": "DEFERRED",
        }

from __future__ import annotations

import json
import math
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import faiss
import numpy as np
from rank_bm25 import BM25Okapi

from vsai.core.vector_store import EmbeddingProvider, HashedBoWEmbedding, InMemoryVectorStore, VectorStore
from vsai.knowledge.schemas import RetrievedKnowledgeHit, SecurityKnowledgeDocument

DEFAULT_FASTEMBED_CACHE_DIR = Path("data/models/fastembed_cache")
DEFAULT_MULTILINGUAL_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
DEFAULT_RERANKER_MODEL = "BAAI/bge-reranker-v2-m3-int8"

_ASCII_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.:/-]{1,}")
_HANGUL_WORD_RE = re.compile(r"[가-힣]{2,}")
_EN_FUNCTION_STOPWORDS: frozenset[str] = frozenset(
    {
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
        "in", "on", "at", "to", "of", "for", "with", "by", "from", "as",
        "that", "this", "these", "those", "it", "its", "or", "and", "but",
        "if", "into", "than", "then", "can", "could", "may", "might",
        "should", "would", "will", "not", "no", "via", "how", "what",
        "when", "where", "which", "who", "whom", "whose", "such", "their",
        "they", "them", "we", "our", "you", "your", "have", "has", "had",
        "do", "does", "did", "using", "used", "use", "without", "only",
    }
)

_EMBED_MODEL_SINGLETON: dict[tuple[str, str], Any] = {}
_RERANK_MODEL_SINGLETON: dict[tuple[str, str], Any] = {}


def tokenize_multilingual_for_bm25(text: str) -> list[str]:
    """일반적인 한·영 BM25 토크나이저 (특정 질의·CWE·도메인 사전 하드코딩 없음).

    - 영문/숫자 토큰 소문자 추출 (일반 영문 기능어 불용어 제거)
    - 한글 어절 추출 + 교착어 조사 대응을 위한 일반 2-gram 문자 분할 병행
    """
    low = text.lower()
    tokens: list[str] = []
    for m in _ASCII_WORD_RE.findall(low):
        if m not in _EN_FUNCTION_STOPWORDS:
            tokens.append(m)
        if "-" in m or "_" in m or ":" in m or "/" in m:
            for part in re.split(r"[-_:/\.]+", m):
                if len(part) >= 2 and part != m and part not in _EN_FUNCTION_STOPWORDS:
                    tokens.append(part)
    for hw in _HANGUL_WORD_RE.findall(text):
        tokens.append(hw)
        if len(hw) >= 3:
            for i in range(len(hw) - 1):
                tokens.append(hw[i : i + 2])
    return tokens


class MultilingualCpuEmbedding(EmbeddingProvider):
    """노트북 CPU ONNX 기반 다국어 의미 임베딩 (기존 EmbeddingProvider 인터페이스 100% 호환)."""

    def __init__(
        self,
        model_name: str = DEFAULT_MULTILINGUAL_MODEL,
        cache_dir: str | Path = DEFAULT_FASTEMBED_CACHE_DIR,
        local_files_only: bool = True,
    ) -> None:
        self.model_name = model_name
        self.cache_dir = Path(cache_dir)
        self.local_files_only = local_files_only
        key = (model_name, str(self.cache_dir.resolve()))
        if key not in _EMBED_MODEL_SINGLETON:
            from fastembed import TextEmbedding

            _EMBED_MODEL_SINGLETON[key] = TextEmbedding(
                model_name=model_name,
                cache_dir=str(self.cache_dir),
                local_files_only=local_files_only,
            )
        self._model = _EMBED_MODEL_SINGLETON[key]
        self.dim = 384

    def embed(self, text: str) -> list[float]:
        vec = next(self._model.embed([text[:2000]]))
        arr = np.asarray(vec, dtype=np.float32)
        norm = float(np.linalg.norm(arr))
        if norm > 0.0:
            arr = arr / norm
        return arr.tolist()

    def embed_batch(self, texts: list[str], batch_size: int = 64) -> np.ndarray:
        cleaned = [t[:2000] if t else "" for t in texts]
        vecs = list(self._model.embed(cleaned, batch_size=batch_size))
        mat = np.asarray(vecs, dtype=np.float32)
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms = np.where(norms > 0.0, norms, 1.0)
        return (mat / norms).astype(np.float32)


class LightweightCpuReranker:
    """선택적 노트북 CPU ONNX 다국어 Cross-Encoder 리랭커 (BAAI/bge-reranker-v2-m3-int8)."""

    def __init__(
        self,
        model_name: str = DEFAULT_RERANKER_MODEL,
        cache_dir: str | Path = DEFAULT_FASTEMBED_CACHE_DIR,
        local_files_only: bool = True,
    ) -> None:
        self.model_name = model_name
        self.cache_dir = Path(cache_dir)
        key = (model_name, str(self.cache_dir.resolve()))
        if key not in _RERANK_MODEL_SINGLETON:
            from fastembed.rerank.cross_encoder import TextCrossEncoder

            _RERANK_MODEL_SINGLETON[key] = TextCrossEncoder(
                model_name=model_name,
                cache_dir=str(self.cache_dir),
                local_files_only=local_files_only,
            )
        self._model = _RERANK_MODEL_SINGLETON[key]

    def score_pairs(self, query: str, documents: list[str]) -> list[float]:
        if not documents:
            return []
        trimmed = [d[:1200] for d in documents]
        return [float(s) for s in self._model.rerank(query[:600], trimmed)]


class FaissCpuVectorStore(VectorStore):
    """FAISS CPU(IndexFlatIP) 벡터 저장소 — 기존 VectorStore 인터페이스와 무중단 교체 가능."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim
        self._index: faiss.IndexFlatIP = faiss.IndexFlatIP(dim)
        self._doc_ids: list[str] = []
        self._id_to_pos: dict[str, int] = {}
        self._metadata: dict[str, dict[str, str]] = {}
        self._vectors: list[np.ndarray] = []

    def upsert(self, doc_id: str, vector: list[float], metadata: dict[str, str]) -> None:
        arr = np.asarray(vector, dtype=np.float32)
        if arr.shape != (self.dim,):
            raise ValueError(f"Expected vector dim {self.dim}, got {arr.shape}")
        norm = float(np.linalg.norm(arr))
        if norm > 0.0:
            arr = arr / norm
        self._metadata[doc_id] = dict(metadata)
        if doc_id in self._id_to_pos:
            pos = self._id_to_pos[doc_id]
            self._vectors[pos] = arr
            self._rebuild_index()
        else:
            pos = len(self._doc_ids)
            self._doc_ids.append(doc_id)
            self._id_to_pos[doc_id] = pos
            self._vectors.append(arr)
            self._index.add(arr.reshape(1, self.dim))

    def add_batch(
        self,
        doc_ids: list[str],
        matrix: np.ndarray,
        metadatas: list[dict[str, str]],
    ) -> None:
        if matrix.ndim != 2 or matrix.shape[1] != self.dim:
            raise ValueError(f"Expected matrix shape (N, {self.dim}), got {matrix.shape}")
        mat = np.ascontiguousarray(matrix, dtype=np.float32)
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms = np.where(norms > 0.0, norms, 1.0)
        mat = mat / norms
        self._doc_ids = list(doc_ids)
        self._id_to_pos = {did: i for i, did in enumerate(self._doc_ids)}
        self._metadata = {did: dict(m) for did, m in zip(doc_ids, metadatas)}
        self._vectors = [mat[i] for i in range(mat.shape[0])]
        self._index = faiss.IndexFlatIP(self.dim)
        self._index.add(mat)

    def _rebuild_index(self) -> None:
        self._index = faiss.IndexFlatIP(self.dim)
        if self._vectors:
            mat = np.ascontiguousarray(np.vstack(self._vectors), dtype=np.float32)
            self._index.add(mat)

    def search(
        self,
        query_vector: list[float],
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
    ) -> list[tuple[str, float]]:
        if not self._doc_ids:
            return []
        allowed = allowed_access_levels or {"standard"}
        q = np.asarray(query_vector, dtype=np.float32).reshape(1, self.dim)
        q_norm = float(np.linalg.norm(q))
        if q_norm > 0.0:
            q = q / q_norm
        fetch_k = min(len(self._doc_ids), max(top_k * 4, 32))
        scores, indices = self._index.search(q, fetch_k)
        out: list[tuple[str, float]] = []
        for idx, sc in zip(indices[0].tolist(), scores[0].tolist()):
            if idx < 0 or idx >= len(self._doc_ids):
                continue
            did = self._doc_ids[idx]
            meta = self._metadata.get(did, {})
            if meta.get("access_level", "standard") not in allowed:
                continue
            out.append((did, round(float(sc), 4)))
            if len(out) >= top_k:
                break
        return out

    def save(self, directory: str | Path) -> float:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        idx_path = d / "index.faiss"
        meta_path = d / "meta.json"
        faiss.write_index(self._index, str(idx_path))
        meta_path.write_text(
            json.dumps({"dim": self.dim, "doc_ids": self._doc_ids, "metadata": self._metadata}, ensure_ascii=False),
            encoding="utf-8",
        )
        total_bytes = idx_path.stat().st_size + meta_path.stat().st_size
        return round(total_bytes / (1024 * 1024), 4)

    @classmethod
    def load(cls, directory: str | Path) -> FaissCpuVectorStore:
        d = Path(directory)
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        store = cls(dim=int(meta["dim"]))
        store._index = faiss.read_index(str(d / "index.faiss"))
        store._doc_ids = list(meta["doc_ids"])
        store._id_to_pos = {did: i for i, did in enumerate(store._doc_ids)}
        store._metadata = dict(meta["metadata"])
        return store


@dataclass
class RetrievalSearchOutput:
    retriever_name: str
    hits: list[RetrievedKnowledgeHit]
    abstained: bool
    abstention_reason: str | None
    top_raw_score: float
    latency_ms: float


def _doc_to_hit(doc: SecurityKnowledgeDocument, score: float, rank: int) -> RetrievedKnowledgeHit:
    return RetrievedKnowledgeHit(
        doc_id=doc.doc_id,
        score=round(float(score), 4),
        rank=rank,
        category=doc.category,
        title=doc.title,
        canonical_ids=tuple(doc.canonical_ids),
        trust_level=doc.provenance.trust_level,
        origin_kind=doc.provenance.origin_kind,
        source=doc.provenance.source,
        knowledge_layer=doc.provenance.knowledge_layer,
        snippet=doc.summary[:240],
    )


class BaseKnowledgeRetriever(ABC):
    """교체 가능한 검색 어댑터 공통 인터페이스 (A~F 동일 계약)."""

    name: str = "base"

    def __init__(self) -> None:
        self._docs_by_id: dict[str, SecurityKnowledgeDocument] = {}
        self._doc_order: list[SecurityKnowledgeDocument] = []
        self.index_build_seconds: float = 0.0

    @abstractmethod
    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        """문서 집합 색인을 구축하고 소요 시간(초)을 반환."""

    @abstractmethod
    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        """질의에 대한 상위 K개 검색 결과 및 근거 부재 기권 여부를 반환."""

    @abstractmethod
    def persist_index(self, directory: str | Path) -> float:
        """색인을 디스크에 직렬화하고 총 디스크 사용량(MB)을 반환."""

    def get_runtime_config(self) -> dict[str, Any]:
        """실제 인스턴스의 런타임 하이퍼파라미터를 반환(재현성 메타데이터 일치 검증용)."""
        return {"adapter_name": self.name}

    def _filter_allowed_docs(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        allow_experience_layer: bool,
    ) -> list[SecurityKnowledgeDocument]:
        if allow_experience_layer:
            return list(documents)
        return [d for d in documents if d.provenance.knowledge_layer == "official_knowledge"]


class LegacyHashedBoWRetriever(BaseKnowledgeRetriever):
    """A. 기존 기준선: HashedBoWEmbedding(2048) + InMemoryVectorStore (기존 SkillRouter 요약 방식 그대로)."""

    name = "A_legacy_hashed_bow_inmemory"

    def __init__(self, dim: int = 2048) -> None:
        super().__init__()
        self.dim = dim
        self.embedder = HashedBoWEmbedding(dim=dim)
        self.store = InMemoryVectorStore()

    def get_runtime_config(self) -> dict[str, Any]:
        return {"dim": self.dim, "summary_only": True, "abstention": None}

    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        t0 = time.perf_counter()
        self._doc_order = list(documents)
        self._docs_by_id = {d.doc_id: d for d in documents}
        self.store = InMemoryVectorStore()
        for d in documents:
            vec = self.embedder.embed(d.to_indexable_text(legacy_summary_only=True))
            self.store.upsert(
                d.doc_id,
                vec,
                {
                    "access_level": d.access_level,
                    "knowledge_layer": d.provenance.knowledge_layer,
                },
            )
        self.index_build_seconds = round(time.perf_counter() - t0, 4)
        return self.index_build_seconds

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        t0 = time.perf_counter()
        qvec = self.embedder.embed(query)
        raw_hits = self.store.search(qvec, top_k=top_k * 2, allowed_access_levels=allowed_access_levels)
        hits: list[RetrievedKnowledgeHit] = []
        for did, sc in raw_hits:
            doc = self._docs_by_id.get(did)
            if doc is None:
                continue
            if not allow_experience_layer and doc.provenance.knowledge_layer != "official_knowledge":
                continue
            hits.append(_doc_to_hit(doc, sc, len(hits) + 1))
            if len(hits) >= top_k:
                break
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        top_sc = hits[0].score if hits else 0.0
        # 기존 기준선은 기권(abstention) 임계치가 없어 0.0 점수라도 상위 문서를 반환하는 한계를 그대로 재현한다.
        return RetrievalSearchOutput(
            retriever_name=self.name,
            hits=hits,
            abstained=False,
            abstention_reason=None,
            top_raw_score=top_sc,
            latency_ms=lat_ms,
        )

    def persist_index(self, directory: str | Path) -> float:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        p = d / "hashed_bow_vectors.json"
        # float32 바이너리 배열 + id 목록 저장으로 디스크 사용량 공정 측정
        mat = np.asarray([self.store._vectors[doc.doc_id] for doc in self._doc_order], dtype=np.float32)
        np.save(d / "hashed_bow_vectors.npy", mat)
        p.write_text(json.dumps([doc.doc_id for doc in self._doc_order]), encoding="utf-8")
        sz = (d / "hashed_bow_vectors.npy").stat().st_size + p.stat().st_size
        return round(sz / (1024 * 1024), 4)


class BM25OkapiRetriever(BaseKnowledgeRetriever):
    """B. BM25 (rank_bm25.BM25Okapi + 일반 한·영 토크나이저)."""

    name = "B_bm25_okapi"

    def __init__(self, min_grounding_score: float = 4.0) -> None:
        super().__init__()
        self.min_grounding_score = min_grounding_score
        self._bm25: BM25Okapi | None = None
        self._tokenized_corpus: list[list[str]] = []

    def get_runtime_config(self) -> dict[str, Any]:
        return {"min_grounding_score": self.min_grounding_score}

    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        t0 = time.perf_counter()
        self._doc_order = list(documents)
        self._docs_by_id = {d.doc_id: d for d in documents}
        self._tokenized_corpus = [tokenize_multilingual_for_bm25(d.to_indexable_text()) for d in documents]
        self._bm25 = BM25Okapi(self._tokenized_corpus)
        self.index_build_seconds = round(time.perf_counter() - t0, 4)
        return self.index_build_seconds

    def raw_scores(self, query: str) -> np.ndarray:
        assert self._bm25 is not None
        q_toks = tokenize_multilingual_for_bm25(query)
        if not q_toks:
            return np.zeros(len(self._doc_order), dtype=np.float32)
        return np.asarray(self._bm25.get_scores(q_toks), dtype=np.float32)

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        t0 = time.perf_counter()
        allowed = allowed_access_levels or {"standard"}
        scores = self.raw_scores(query)
        order = np.argsort(-scores)
        hits: list[RetrievedKnowledgeHit] = []
        for idx in order.tolist():
            doc = self._doc_order[idx]
            if doc.access_level not in allowed:
                continue
            if not allow_experience_layer and doc.provenance.knowledge_layer != "official_knowledge":
                continue
            sc = float(scores[idx])
            if sc <= 0.0:
                break
            hits.append(_doc_to_hit(doc, sc, len(hits) + 1))
            if len(hits) >= top_k:
                break
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        top_sc = hits[0].score if hits else 0.0
        abstained = top_sc < self.min_grounding_score
        if abstained:
            return RetrievalSearchOutput(
                retriever_name=self.name,
                hits=[],
                abstained=True,
                abstention_reason=f"BM25 최고 점수({top_sc:.2f})가 근거 임계치({self.min_grounding_score:.2f}) 미만",
                top_raw_score=top_sc,
                latency_ms=lat_ms,
            )
        return RetrievalSearchOutput(
            retriever_name=self.name,
            hits=hits,
            abstained=False,
            abstention_reason=None,
            top_raw_score=top_sc,
            latency_ms=lat_ms,
        )

    def persist_index(self, directory: str | Path) -> float:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        p = d / "bm25_tokens.json"
        p.write_text(
            json.dumps(
                {"doc_ids": [doc.doc_id for doc in self._doc_order], "tokens": self._tokenized_corpus},
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        return round(p.stat().st_size / (1024 * 1024), 4)


class MultilingualDenseInMemoryRetriever(BaseKnowledgeRetriever):
    """C. CPU 다국어 의미 임베딩 + 기존 InMemoryVectorStore (임베딩 변경 효과만 단독 분리)."""

    name = "C_multilingual_cpu_inmemory"

    def __init__(
        self,
        embedder: MultilingualCpuEmbedding | None = None,
        min_cosine_grounding: float = 0.34,
    ) -> None:
        super().__init__()
        self.embedder = embedder or MultilingualCpuEmbedding()
        self.min_cosine_grounding = min_cosine_grounding
        self.store = InMemoryVectorStore()

    def get_runtime_config(self) -> dict[str, Any]:
        return {"dim": self.embedder.dim, "min_cosine_grounding": self.min_cosine_grounding}

    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        t0 = time.perf_counter()
        self._doc_order = list(documents)
        self._docs_by_id = {d.doc_id: d for d in documents}
        if precomputed_embeddings is None:
            mat = self.embedder.embed_batch([d.to_dense_embedding_text() for d in documents])
            embed_elapsed = 0.0
        else:
            mat = precomputed_embeddings
            embed_elapsed = precomputed_embed_seconds
        self.store = InMemoryVectorStore()
        for doc, vec in zip(documents, mat):
            self.store.upsert(
                doc.doc_id,
                vec.tolist(),
                {"access_level": doc.access_level, "knowledge_layer": doc.provenance.knowledge_layer},
            )
        self.index_build_seconds = round(embed_elapsed + (time.perf_counter() - t0), 4)
        return self.index_build_seconds

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        t0 = time.perf_counter()
        qvec = self.embedder.embed(query)
        raw_hits = self.store.search(qvec, top_k=top_k * 2, allowed_access_levels=allowed_access_levels)
        hits: list[RetrievedKnowledgeHit] = []
        for did, sc in raw_hits:
            doc = self._docs_by_id.get(did)
            if doc is None:
                continue
            if not allow_experience_layer and doc.provenance.knowledge_layer != "official_knowledge":
                continue
            hits.append(_doc_to_hit(doc, sc, len(hits) + 1))
            if len(hits) >= top_k:
                break
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        top_sc = hits[0].score if hits else 0.0
        abstained = top_sc < self.min_cosine_grounding
        if abstained:
            return RetrievalSearchOutput(
                retriever_name=self.name,
                hits=[],
                abstained=True,
                abstention_reason=f"다국어 의미 유사도({top_sc:.3f})가 근거 임계치({self.min_cosine_grounding:.2f}) 미만",
                top_raw_score=top_sc,
                latency_ms=lat_ms,
            )
        return RetrievalSearchOutput(
            retriever_name=self.name,
            hits=hits,
            abstained=False,
            abstention_reason=None,
            top_raw_score=top_sc,
            latency_ms=lat_ms,
        )

    def persist_index(self, directory: str | Path) -> float:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        mat = np.asarray([self.store._vectors[doc.doc_id] for doc in self._doc_order], dtype=np.float32)
        np.save(d / "dense_inmemory.npy", mat)
        p = d / "meta.json"
        p.write_text(json.dumps([doc.doc_id for doc in self._doc_order]), encoding="utf-8")
        sz = (d / "dense_inmemory.npy").stat().st_size + p.stat().st_size
        return round(sz / (1024 * 1024), 4)


class MultilingualFaissCpuRetriever(BaseKnowledgeRetriever):
    """D. FAISS CPU (IndexFlatIP) + 동일 CPU 다국어 의미 임베딩 (검색 엔진 변경 효과 분리)."""

    name = "D_multilingual_cpu_faiss"

    def __init__(
        self,
        embedder: MultilingualCpuEmbedding | None = None,
        min_cosine_grounding: float = 0.34,
    ) -> None:
        super().__init__()
        self.embedder = embedder or MultilingualCpuEmbedding()
        self.min_cosine_grounding = min_cosine_grounding
        self.store = FaissCpuVectorStore(dim=self.embedder.dim)

    def get_runtime_config(self) -> dict[str, Any]:
        return {"index": "IndexFlatIP", "dim": self.embedder.dim, "min_cosine_grounding": self.min_cosine_grounding}

    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        t0 = time.perf_counter()
        self._doc_order = list(documents)
        self._docs_by_id = {d.doc_id: d for d in documents}
        if precomputed_embeddings is None:
            mat = self.embedder.embed_batch([d.to_dense_embedding_text() for d in documents])
            embed_elapsed = 0.0
        else:
            mat = precomputed_embeddings
            embed_elapsed = precomputed_embed_seconds
        self.store = FaissCpuVectorStore(dim=self.embedder.dim)
        self.store.add_batch(
            doc_ids=[d.doc_id for d in documents],
            matrix=mat,
            metadatas=[
                {"access_level": d.access_level, "knowledge_layer": d.provenance.knowledge_layer}
                for d in documents
            ],
        )
        self.index_build_seconds = round(embed_elapsed + (time.perf_counter() - t0), 4)
        return self.index_build_seconds

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        t0 = time.perf_counter()
        qvec = self.embedder.embed(query)
        raw_hits = self.store.search(qvec, top_k=top_k * 2, allowed_access_levels=allowed_access_levels)
        hits: list[RetrievedKnowledgeHit] = []
        for did, sc in raw_hits:
            doc = self._docs_by_id.get(did)
            if doc is None:
                continue
            if not allow_experience_layer and doc.provenance.knowledge_layer != "official_knowledge":
                continue
            hits.append(_doc_to_hit(doc, sc, len(hits) + 1))
            if len(hits) >= top_k:
                break
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        top_sc = hits[0].score if hits else 0.0
        abstained = top_sc < self.min_cosine_grounding
        if abstained:
            return RetrievalSearchOutput(
                retriever_name=self.name,
                hits=[],
                abstained=True,
                abstention_reason=f"FAISS 다국어 코사인 유사도({top_sc:.3f})가 근거 임계치({self.min_cosine_grounding:.2f}) 미만",
                top_raw_score=top_sc,
                latency_ms=lat_ms,
            )
        return RetrievalSearchOutput(
            retriever_name=self.name,
            hits=hits,
            abstained=False,
            abstention_reason=None,
            top_raw_score=top_sc,
            latency_ms=lat_ms,
        )

    def persist_index(self, directory: str | Path) -> float:
        return self.store.save(directory)


class HybridBm25FaissRetriever(BaseKnowledgeRetriever):
    """E. Hybrid Retrieval: BM25Okapi + FAISS CPU Reciprocal Rank Fusion (RRF) + 의미 근거 기권 게이트."""

    name = "E_hybrid_bm25_faiss_rrf"

    def __init__(
        self,
        embedder: MultilingualCpuEmbedding | None = None,
        rrf_k: int = 60,
        dense_weight: float = 0.55,
        bm25_weight: float = 0.45,
        min_dense_grounding: float = 0.34,
        candidate_pool_size: int = 40,
    ) -> None:
        super().__init__()
        self.embedder = embedder or MultilingualCpuEmbedding()
        self.rrf_k = rrf_k
        self.dense_weight = dense_weight
        self.bm25_weight = bm25_weight
        self.min_dense_grounding = min_dense_grounding
        self.candidate_pool_size = candidate_pool_size
        self.bm25_retriever = BM25OkapiRetriever(min_grounding_score=0.0)
        self.faiss_retriever = MultilingualFaissCpuRetriever(
            embedder=self.embedder, min_cosine_grounding=0.0
        )

    def get_runtime_config(self) -> dict[str, Any]:
        return {
            "rrf_k": self.rrf_k,
            "dense_weight": self.dense_weight,
            "bm25_weight": self.bm25_weight,
            "min_dense_grounding": self.min_dense_grounding,
            "candidate_pool_size": self.candidate_pool_size,
        }

    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        t0 = time.perf_counter()
        self._doc_order = list(documents)
        self._docs_by_id = {d.doc_id: d for d in documents}
        bm25_t = self.bm25_retriever.build_index(documents)
        faiss_t = self.faiss_retriever.build_index(
            documents,
            precomputed_embeddings=precomputed_embeddings,
            precomputed_embed_seconds=precomputed_embed_seconds,
        )
        # bm25_t + faiss_t가 전체 구축 시간 (중복 측정 방지)
        self.index_build_seconds = round(bm25_t + faiss_t, 4)
        return self.index_build_seconds

    def retrieve_fused_candidates(
        self,
        query: str,
        *,
        pool_k: int,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> tuple[list[tuple[SecurityKnowledgeDocument, float]], float]:
        dense_out = self.faiss_retriever.search(
            query,
            top_k=pool_k,
            allowed_access_levels=allowed_access_levels,
            allow_experience_layer=allow_experience_layer,
        )
        bm25_out = self.bm25_retriever.search(
            query,
            top_k=pool_k,
            allowed_access_levels=allowed_access_levels,
            allow_experience_layer=allow_experience_layer,
        )
        best_dense = dense_out.top_raw_score

        fused: dict[str, float] = {}
        for h in dense_out.hits:
            fused[h.doc_id] = fused.get(h.doc_id, 0.0) + self.dense_weight / (self.rrf_k + h.rank)
        for h in bm25_out.hits:
            fused[h.doc_id] = fused.get(h.doc_id, 0.0) + self.bm25_weight / (self.rrf_k + h.rank)

        ranked = sorted(fused.items(), key=lambda kv: (-kv[1], kv[0]))[:pool_k]
        docs_and_scores = [(self._docs_by_id[did], sc) for did, sc in ranked if did in self._docs_by_id]
        return docs_and_scores, best_dense

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        t0 = time.perf_counter()
        pool_k = max(self.candidate_pool_size, top_k * 4)
        cands, best_dense = self.retrieve_fused_candidates(
            query,
            pool_k=pool_k,
            allowed_access_levels=allowed_access_levels,
            allow_experience_layer=allow_experience_layer,
        )
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if best_dense < self.min_dense_grounding or not cands:
            return RetrievalSearchOutput(
                retriever_name=self.name,
                hits=[],
                abstained=True,
                abstention_reason=f"Hybrid 의미 근거(dense={best_dense:.3f})가 임계치({self.min_dense_grounding:.2f}) 미만 — 근거 없는 추천 차단",
                top_raw_score=best_dense,
                latency_ms=lat_ms,
            )
        hits = [_doc_to_hit(doc, sc, i + 1) for i, (doc, sc) in enumerate(cands[:top_k])]
        return RetrievalSearchOutput(
            retriever_name=self.name,
            hits=hits,
            abstained=False,
            abstention_reason=None,
            top_raw_score=best_dense,
            latency_ms=lat_ms,
        )

    def persist_index(self, directory: str | Path) -> float:
        d = Path(directory)
        sz_b = self.bm25_retriever.persist_index(d / "bm25")
        sz_f = self.faiss_retriever.persist_index(d / "faiss")
        return round(sz_b + sz_f, 4)


class HybridWithCpuRerankerRetriever(BaseKnowledgeRetriever):
    """F. Hybrid (BM25 + FAISS CPU) + 선택적 경량 CPU 다국어 Cross-Encoder Reranker."""

    name = "F_hybrid_plus_cpu_reranker"

    def __init__(
        self,
        embedder: MultilingualCpuEmbedding | None = None,
        reranker: LightweightCpuReranker | None = None,
        rerank_top_n: int = 12,
        min_rerank_logit: float = -8.5,
        min_dense_grounding: float = 0.34,
    ) -> None:
        super().__init__()
        self.hybrid = HybridBm25FaissRetriever(
            embedder=embedder, min_dense_grounding=min_dense_grounding
        )
        self.reranker = reranker or LightweightCpuReranker()
        self.rerank_top_n = rerank_top_n
        self.min_rerank_logit = min_rerank_logit
        self.min_dense_grounding = min_dense_grounding

    def get_runtime_config(self) -> dict[str, Any]:
        return {
            "rerank_top_n": self.rerank_top_n,
            "min_rerank_logit": self.min_rerank_logit,
            "min_dense_grounding": self.min_dense_grounding,
        }

    def build_index(
        self,
        documents: list[SecurityKnowledgeDocument],
        *,
        precomputed_embeddings: np.ndarray | None = None,
        precomputed_embed_seconds: float = 0.0,
    ) -> float:
        self._doc_order = list(documents)
        self._docs_by_id = {d.doc_id: d for d in documents}
        self.index_build_seconds = self.hybrid.build_index(
            documents,
            precomputed_embeddings=precomputed_embeddings,
            precomputed_embed_seconds=precomputed_embed_seconds,
        )
        return self.index_build_seconds

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_access_levels: set[str] | None = None,
        allow_experience_layer: bool = False,
    ) -> RetrievalSearchOutput:
        t0 = time.perf_counter()
        pool_k = max(self.rerank_top_n, top_k * 2)
        cands, best_dense = self.hybrid.retrieve_fused_candidates(
            query,
            pool_k=pool_k,
            allowed_access_levels=allowed_access_levels,
            allow_experience_layer=allow_experience_layer,
        )
        if best_dense < self.min_dense_grounding or not cands:
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return RetrievalSearchOutput(
                retriever_name=self.name,
                hits=[],
                abstained=True,
                abstention_reason=f"1차 의미 근거({best_dense:.3f})가 임계치({self.min_dense_grounding:.2f}) 미만 — 리랭킹 생략 후 기권",
                top_raw_score=best_dense,
                latency_ms=lat_ms,
            )

        cand_docs = [doc for doc, _ in cands[: self.rerank_top_n]]
        cand_texts = [doc.to_dense_embedding_text() for doc in cand_docs]
        logits = self.reranker.score_pairs(query, cand_texts)
        paired = sorted(zip(cand_docs, logits), key=lambda x: (-x[1], x[0].doc_id))
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        best_logit = paired[0][1] if paired else -99.0

        if best_logit < self.min_rerank_logit:
            return RetrievalSearchOutput(
                retriever_name=self.name,
                hits=[],
                abstained=True,
                abstention_reason=f"Cross-Encoder 최고 로짓({best_logit:.2f})이 임계치({self.min_rerank_logit:.2f}) 미만 — 근거 없는 추천 차단",
                top_raw_score=round(best_logit, 4),
                latency_ms=lat_ms,
            )

        hits = [_doc_to_hit(doc, logit, i + 1) for i, (doc, logit) in enumerate(paired[:top_k])]
        return RetrievalSearchOutput(
            retriever_name=self.name,
            hits=hits,
            abstained=False,
            abstention_reason=None,
            top_raw_score=round(best_logit, 4),
            latency_ms=lat_ms,
        )

    def persist_index(self, directory: str | Path) -> float:
        return self.hybrid.persist_index(directory)


def build_retriever_by_name(
    adapter_name: str,
    *,
    embedder: MultilingualCpuEmbedding | None = None,
    reranker: LightweightCpuReranker | None = None,
) -> BaseKnowledgeRetriever:
    """선택적 교체 가능 검색 어댑터 팩토리 (A~F)."""
    registry: dict[str, Any] = {
        "A_legacy_hashed_bow_inmemory": lambda: LegacyHashedBoWRetriever(),
        "B_bm25_okapi": lambda: BM25OkapiRetriever(),
        "C_multilingual_cpu_inmemory": lambda: MultilingualDenseInMemoryRetriever(embedder=embedder),
        "D_multilingual_cpu_faiss": lambda: MultilingualFaissCpuRetriever(embedder=embedder),
        "E_hybrid_bm25_faiss_rrf": lambda: HybridBm25FaissRetriever(embedder=embedder),
        "F_hybrid_plus_cpu_reranker": lambda: HybridWithCpuRerankerRetriever(
            embedder=embedder, reranker=reranker
        ),
    }
    if adapter_name not in registry:
        raise ValueError(f"Unknown retriever adapter '{adapter_name}'. Valid: {sorted(registry.keys())}")
    return registry[adapter_name]()

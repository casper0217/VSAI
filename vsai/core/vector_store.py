from __future__ import annotations

import hashlib
import math
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


TOKEN_RE = re.compile(r"[a-zA-Z0-9가-힣_-]+")


class EmbeddingProvider(ABC):
    """텍스트를 고정 길이 벡터로 변환하는 추상 인터페이스.

    ChromaDB, FAISS 등 어떤 벡터 DB를 쓰더라도 동일한 벡터를 입력할 수 있도록
    임베딩 계층을 DB 밖으로 분리함.
    """

    @abstractmethod
    def embed(self, text: str) -> list[float]:
        """입력 텍스트를 정규화된 float 벡터로 변환."""


class HashedBoWEmbedding(EmbeddingProvider):
    """CPU/오프라인 환경에서 외부 모델 없이 동작하는 2048차원 부호 해싱(Signed Feature Hashing) 임베딩.

    - 2,800+건 규모(MITRE CWE + CISA KEV)에서도 해시 충돌을 대폭 줄이기 위해 2048차원 + 부호 해싱(+1/-1) 적용
    - 추후 OpenAIEmbedding 또는 로컬 임베딩으로 1줄 교체 가능
    """

    def __init__(self, dim: int = 2048) -> None:
        self.dim = dim

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        tokens = [t.lower() for t in TOKEN_RE.findall(text) if len(t) >= 2]
        if not tokens:
            return vec

        for tok in tokens:
            digest = hashlib.sha256(tok.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign

        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [v / norm for v in vec]
        return vec


class OpenAIEmbedding(EmbeddingProvider):
    """선택적 OpenAI 의미 임베딩 어댑터 (예: text-embedding-3-small, 한국어↔영어 의미 검색 강화)."""

    def __init__(self, api_key: str, model: str = "text-embedding-3-small", client: Any | None = None) -> None:
        self.model = model
        if client is not None:
            self.client = client
        else:
            from openai import OpenAI

            self.client = OpenAI(api_key=api_key)

    def embed(self, text: str) -> list[float]:
        resp = self.client.embeddings.create(model=self.model, input=text[:8000])
        return list(resp.data[0].embedding)


class VectorStore(ABC):
    """ChromaDB ↔ FAISS 무중단 교체를 위한 공통 VectorStore 인터페이스."""

    @abstractmethod
    def upsert(self, doc_id: str, vector: list[float], metadata: dict[str, str]) -> None:
        """문서 ID, 벡터, 메타데이터(access_level 포함)를 저장/갱신."""

    @abstractmethod
    def search(
        self,
        query_vector: list[float],
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> list[tuple[str, float]]:
        """Pre-filtering(권한 필터) 적용 후 코사인 유사도 상위 K개 (doc_id, score) 반환."""


class InMemoryVectorStore(VectorStore):
    """외부 DB 설치 전에도 즉시 동작하는 경량 인메모리 벡터 저장소."""

    def __init__(self) -> None:
        self._vectors: dict[str, list[float]] = {}
        self._metadata: dict[str, dict[str, str]] = {}

    def upsert(self, doc_id: str, vector: list[float], metadata: dict[str, str]) -> None:
        self._vectors[doc_id] = vector
        self._metadata[doc_id] = metadata

    def search(
        self,
        query_vector: list[float],
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> list[tuple[str, float]]:
        allowed = allowed_access_levels or {"standard"}
        scored: list[tuple[str, float]] = []

        for doc_id, vec in self._vectors.items():
            meta = self._metadata.get(doc_id, {})
            if meta.get("access_level", "standard") not in allowed:
                continue
            score = sum(a * b for a, b in zip(query_vector, vec))
            scored.append((doc_id, round(score, 4)))

        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]


class ChromaVectorStore(VectorStore):
    """ChromaDB 영속 벡터 저장소 (로컬 파일 기반 + 네이티브 메타데이터 Pre-filtering)."""

    def __init__(
        self,
        persist_dir: str | Path = "logs/chroma_db",
        collection_name: str = "vsai_skill_router",
    ) -> None:
        try:
            import chromadb
        except ImportError as exc:
            raise RuntimeError(
                "chromadb가 설치되어 있지 않습니다. `pip install chromadb` 실행 후 사용해 주세요."
            ) from exc

        persist_path = Path(persist_dir)
        persist_path.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(path=str(persist_path))
        self._collection = self._client.get_or_create_collection(
            name=collection_name,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert(self, doc_id: str, vector: list[float], metadata: dict[str, str]) -> None:
        self._collection.upsert(
            ids=[doc_id],
            embeddings=[vector],
            metadatas=[metadata],
        )

    def search(
        self,
        query_vector: list[float],
        top_k: int = 2,
        allowed_access_levels: set[str] | None = None,
    ) -> list[tuple[str, float]]:
        allowed = sorted(allowed_access_levels or {"standard"})
        result = self._collection.query(
            query_embeddings=[query_vector],
            n_results=top_k,
            where={"access_level": {"$in": allowed}},
        )
        ids = result.get("ids", [[]])[0]
        distances = result.get("distances", [[]])[0]
        return [(doc_id, round(1.0 - float(dist), 4)) for doc_id, dist in zip(ids, distances)]

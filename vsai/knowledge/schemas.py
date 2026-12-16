from __future__ import annotations

import hashlib
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TrustLevel = Literal[
    "official_standard",
    "vendor_advisory",
    "curated_internal",
    "untrusted_public_analysis",
    "verified_experience",
]
OriginKind = Literal[
    "official_source_record",
    "internal_authored_summary",
    "untrusted_remote_summary",
    "verified_experiment_record",
]
MetadataVerificationStatus = Literal[
    "verified_from_source_file",
    "curated_internal_authored",
    "unverified_unknown",
]
KnowledgeLayer = Literal["official_knowledge", "self_experiment_experience"]
KnowledgeCategory = Literal[
    "mitre_cwe",
    "cisa_kev",
    "nvd_cve",
    "owasp_top10",
    "owasp_asvs",
    "owasp_cheatsheet",
    "owasp_wstg",
    "vendor_advisory",
    "public_analysis_digest",
    "curated_skill",
    "verified_experience",
]

# 비실행형 보안 지식 원칙: 원격·공개 분석 자료에 실행 가능한 익스플로잇 명령/페이로드가 섞이지 않도록 차단한다.
EXECUTABLE_PAYLOAD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_reverse_pipe", re.compile(r"(?:bash\s+-i|/dev/tcp/|nc\s+-[el]|curl\s+[^\n]*\|\s*(?:ba)?sh)", re.IGNORECASE)),
    ("destructive_shell", re.compile(r"\brm\s+-rf\s+/", re.IGNORECASE)),
    ("inline_script_tag", re.compile(r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)),
    ("sql_tautology_payload", re.compile(r"'\s*or\s+1\s*=\s*1\b|union\s+all\s+select\b", re.IGNORECASE)),
    ("path_traversal_etc_passwd", re.compile(r"\.\./\.\./etc/passwd", re.IGNORECASE)),
    ("python_exec_shell", re.compile(r"\b(?:os\.system|subprocess\.Popen)\s*\(", re.IGNORECASE)),
)


def compute_content_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def detect_executable_payload_hits(text: str) -> list[str]:
    """지식 문서에 실행 가능한 공격 코드·페이로드가 포함돼 있는지 검사한다."""
    hits: list[str] = []
    for name, pat in EXECUTABLE_PAYLOAD_PATTERNS:
        if pat.search(text):
            hits.append(name)
    return hits


class KnowledgeProvenance(BaseModel):
    """모든 보안 지식 문서의 출처·원문/요약 구분·버전·라이선스·4대 시점 분리·무결성 해시·파생 계보 메타데이터.

    - 원본 배포 시점(`source_released_at_utc`), 실제 수집 시점(`collected_at_utc`),
      색인 시점(`indexed_at_utc`), 무결성 검증 시점(`verified_at_utc`)을 분리한다.
    - 확인 불가능한 정보는 추정하지 않고 명시적으로 'UNKNOWN'으로 유지한다.
    """

    source: str
    origin_kind: OriginKind
    version: str
    license: str
    source_released_at_utc: str = "UNKNOWN"
    collected_at_utc: str = "UNKNOWN"
    indexed_at_utc: str = "UNKNOWN"
    verified_at_utc: str = "UNKNOWN"
    metadata_verification_status: MetadataVerificationStatus
    content_sha256: str
    source_record_sha256: str = "UNKNOWN"
    derived_summary_sha256: str = ""
    indexable_text_sha256: str = ""
    dense_text_sha256: str = ""
    trust_level: TrustLevel
    knowledge_layer: KnowledgeLayer = "official_knowledge"
    is_untrusted_remote: bool = False
    executable_payload_stripped: bool = True


class SecurityKnowledgeDocument(BaseModel):
    """정규화된 비실행형 보안 지식 문서 (공식 원문 vs 내부 요약 vs 자체 실험 경험 분리)."""

    doc_id: str
    category: KnowledgeCategory
    canonical_ids: list[str] = Field(default_factory=list)
    title: str
    summary: str
    root_cause: str = ""
    impact: str = ""
    normal_operation_alternatives: list[str] = Field(default_factory=list)
    defense_requirements: list[str] = Field(default_factory=list)
    remediation: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    access_level: Literal["standard", "restricted"] = "standard"
    provenance: KnowledgeProvenance
    body_text: str = ""

    def compute_canonical_content_sha256(self) -> str:
        """문서 내용 변경 시 해시 불일치를 즉시 검출할 수 있도록 정규 본문 기준 해시를 계산한다."""
        payload = "|".join(
            [
                self.doc_id,
                self.category,
                self.title,
                self.summary,
                self.root_cause,
                self.impact,
                ";".join(self.normal_operation_alternatives),
                ";".join(self.defense_requirements),
                ";".join(self.remediation),
                self.body_text,
            ]
        )
        return compute_content_sha256(payload)

    def to_dense_embedding_text(self) -> str:
        """경량 CPU 다국어 임베딩(128~512 토큰 창) 및 리랭커에 최적화된 간결 핵심 텍스트."""
        parts = [
            self.title,
            " ".join(self.canonical_ids),
            self.summary,
            self.root_cause,
            " ".join(self.remediation[:2]),
            " ".join(self.normal_operation_alternatives[:1]),
            " ".join(self.keywords[:12]),
        ]
        joined = " | ".join(p.strip() for p in parts if p and p.strip())
        if len(joined) < 200 and self.body_text:
            joined = f"{joined} | {self.body_text[:450]}"
        return joined[:750]

    def to_indexable_text(self, *, legacy_summary_only: bool = False) -> str:
        """검색 색인용 텍스트 생성 (기존 SkillRouter 요약 모드와 전체 구조화 텍스트 모드 분리)."""
        if legacy_summary_only:
            return " ".join(
                [
                    self.doc_id,
                    " ".join(self.canonical_ids),
                    self.title,
                    " ".join(self.keywords),
                ]
            ).strip()
        parts = [
            self.title,
            " ".join(self.canonical_ids),
            self.summary,
            self.root_cause,
            self.impact,
            " ".join(self.normal_operation_alternatives),
            " ".join(self.defense_requirements),
            " ".join(self.remediation),
            " ".join(self.keywords),
        ]
        if self.body_text:
            parts.append(self.body_text[:1500])
        return "\n".join(p.strip() for p in parts if p and p.strip())


def seal_document_lineage_hashes(doc: SecurityKnowledgeDocument) -> SecurityKnowledgeDocument:
    """원본 내용·파생 요약·BM25 색인 텍스트·Dense 색인 텍스트 해시 계보를 문서 provenance에 기록한다."""
    doc.provenance.content_sha256 = doc.compute_canonical_content_sha256()
    doc.provenance.derived_summary_sha256 = compute_content_sha256(f"{doc.title}|{doc.summary}")
    doc.provenance.indexable_text_sha256 = compute_content_sha256(doc.to_indexable_text())
    doc.provenance.dense_text_sha256 = compute_content_sha256(doc.to_dense_embedding_text())
    return doc


def verify_document_content_integrity(
    doc: SecurityKnowledgeDocument,
    *,
    raw_source_text: str | None = None,
) -> tuple[bool, list[str]]:
    """문서 본문·요약·색인·원본 레코드(source_record_sha256) 전 계보 해시를 재계산·대조한다."""
    issues: list[str] = []
    expected_content = doc.compute_canonical_content_sha256()
    if doc.provenance.content_sha256 != expected_content:
        issues.append(
            f"content_sha256_mismatch(stored={doc.provenance.content_sha256[:12]} != actual={expected_content[:12]})"
        )
    # source_record_sha256 무결성 검증
    src_hash = doc.provenance.source_record_sha256
    if doc.provenance.origin_kind == "official_source_record":
        if len(src_hash) != 64 or any(c not in "0123456789abcdef" for c in src_hash):
            issues.append(f"invalid_source_record_sha256_format(stored={src_hash!r})")
        else:
            ref_raw = raw_source_text if raw_source_text is not None else doc.body_text
            expected_src = compute_content_sha256(f"{doc.doc_id}|{ref_raw}")
            if src_hash != expected_src:
                issues.append(
                    f"source_record_sha256_mismatch(stored={src_hash[:12]} != actual={expected_src[:12]})"
                )
    elif raw_source_text is not None:
        expected_src = compute_content_sha256(f"{doc.doc_id}|{raw_source_text}")
        if src_hash != expected_src:
            issues.append(
                f"source_record_sha256_mismatch(stored={src_hash[:12]} != actual={expected_src[:12]})"
            )
    elif src_hash != "UNKNOWN" and (len(src_hash) != 64 or any(c not in "0123456789abcdef" for c in src_hash)):
        issues.append(f"invalid_source_record_sha256_format(stored={src_hash!r})")

    expected_summary = compute_content_sha256(f"{doc.title}|{doc.summary}")
    if doc.provenance.derived_summary_sha256 != expected_summary:
        issues.append("derived_summary_sha256_mismatch")
    expected_idx = compute_content_sha256(doc.to_indexable_text())
    if doc.provenance.indexable_text_sha256 != expected_idx:
        issues.append("indexable_text_sha256_mismatch")
    expected_dense = compute_content_sha256(doc.to_dense_embedding_text())
    if doc.provenance.dense_text_sha256 != expected_dense:
        issues.append("dense_text_sha256_mismatch")
    return len(issues) == 0, issues


class RetrievedKnowledgeHit(BaseModel):
    """단일 검색 결과 항목 — 생명주기 전체에서 불변(frozen)이며 독립 Evidence가 아님을 강제."""

    model_config = ConfigDict(frozen=True)

    doc_id: str
    score: float
    rank: int
    category: KnowledgeCategory
    title: str
    canonical_ids: tuple[str, ...] = ()
    trust_level: TrustLevel
    origin_kind: OriginKind = "official_source_record"
    source: str = "UNKNOWN"
    knowledge_layer: KnowledgeLayer
    snippet: str
    is_independent_evidence: Literal[False] = False


class KnowledgeGuidanceBundle(BaseModel):
    """Arena 및 제품 추론 계층과 연결되는 불변(frozen) 구조화 보안 지식 참고 패키지.

    AGENTS.md 신뢰 경계 불변식 (생성 시 + 생성 이후 생명주기 전체 유지):
    - `model_config = ConfigDict(frozen=True)` 및 tuple 필드로 생성 후 속성 변조를 원천 차단한다.
    - `is_independent_evidence`와 `can_confirm_finding`은 항상 `False`다.
    """

    model_config = ConfigDict(frozen=True)

    query: str
    retriever_name: str
    abstained_no_grounding: bool = False
    abstention_reason: str | None = None
    is_independent_evidence: Literal[False] = False
    can_confirm_finding: Literal[False] = False
    hits: tuple[RetrievedKnowledgeHit, ...] = ()
    candidate_root_causes: tuple[str, ...] = ()
    normal_operation_alternatives: tuple[str, ...] = ()
    defense_requirements: tuple[str, ...] = ()
    remediation_guidance: tuple[str, ...] = ()
    provenance_summary: tuple[dict[str, Any], ...] = ()

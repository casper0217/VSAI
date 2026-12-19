from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from vsai.acip.kb_sync import cwe_skills_from_root, kev_skills_from_catalog, load_synced_kb, read_catalog_json
from vsai.core.skill_loader import Skill, SkillLoader
from vsai.knowledge.schemas import (
    KnowledgeCategory,
    KnowledgeLayer,
    KnowledgeProvenance,
    MetadataVerificationStatus,
    OriginKind,
    SecurityKnowledgeDocument,
    TrustLevel,
    compute_content_sha256,
    detect_executable_payload_hits,
    seal_document_lineage_hashes,
    verify_document_content_integrity,
)

CWE_ID_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
OWASP_ID_RE = re.compile(r"\bA\d{2}(?::\d{4})?\b", re.IGNORECASE)


@dataclass(frozen=True)
class SourceCheck:
    status: Literal["missing", "unreadable", "invalid", "not_indexed", "mismatch", "partial", "matched"]
    metadata: dict[str, str]
    source_count: int | None
    matched_count: int

    @property
    def indexed_metadata(self) -> dict[str, str]:
        if self.status in {"matched", "partial"}:
            return self.metadata
        return {**self.metadata, "version": "UNKNOWN", "source_released_at_utc": "UNKNOWN",
                "verification_status": "unverified_unknown"}


def _check_source(kind: str, path: Path, indexed: list[Skill]) -> SourceCheck:
    """Hash, parse and compare the same bytes. Never open a path supplied by an index row."""
    kev = kind == "cisa_kev"
    meta = {
        "version": "UNKNOWN", "source_released_at_utc": "UNKNOWN", "collected_at_utc": "UNKNOWN",
        "license": "US Public Domain (CISA)" if kev else "MITRE CWE Terms of Use",
        "verification_status": "unverified_unknown", "source_file_sha256": "UNKNOWN",
    }
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return SourceCheck("missing", meta, None, 0)
    except OSError:
        return SourceCheck("unreadable", meta, None, 0)
    meta["source_file_sha256"] = hashlib.sha256(data).hexdigest()
    try:
        if kev:
            catalog = read_catalog_json(data)
            version = catalog.get("catalogVersion")
            released = catalog.get("dateReleased")
            records = kev_skills_from_catalog(catalog, path)
            if len(records) != len(catalog["vulnerabilities"]):
                raise ValueError("incomplete catalog")
        else:
            root = ET.fromstring(data)
            if root.tag.rsplit("}", 1)[-1] != "Weakness_Catalog":
                raise ValueError("invalid catalog")
            version = root.get("Version")
            released = root.get("Date")
            records = cwe_skills_from_root(root, path)
            if len(records) != sum(e.tag.rsplit("}", 1)[-1] == "Weakness" for e in root.iter()):
                raise ValueError("incomplete catalog")
        by_id = {s.id: s for s in records}
        if not records or len(by_id) != len(records):
            raise ValueError("empty or duplicate source")
    except (ValueError, TypeError, AttributeError, ET.ParseError, LookupError, RecursionError):
        return SourceCheck("invalid", meta, None, 0)

    if isinstance(version, str) and re.fullmatch(r"[0-9]+(?:[.][0-9]+)*", version):
        meta["version"] = ("CISA-KEV-" if kev else "CWE-v") + version
        meta["verification_status"] = "verified_from_source_file"
    if isinstance(released, str) and released.strip():
        meta["source_released_at_utc"] = released if kev else f"{released}T00:00:00Z"
    # Relocating the raw files should not invalidate the derived record.
    matched = sum(s.id in by_id and s.model_copy(update={"source_path": str(path)}) == by_id[s.id]
                  for s in indexed)
    if not indexed:
        status = "not_indexed"
    elif matched < len(indexed):
        status = "mismatch"
    elif matched < len(records):
        status = "partial"
    else:
        status = "matched"
    return SourceCheck(status, meta, len(records), matched)


def check_index_sources(
    skills: list[Skill], *,
    kev_json_path: str | Path = "data/kb/kev.json",
    cwe_xml_path: str | Path = "data/kb/cwec_v5.0.xml",
) -> dict[str, SourceCheck]:
    return {kind: _check_source(kind, Path(path), [s for s in skills if s.id.startswith(kind + "_")])
            for kind, path in (("cisa_kev", kev_json_path), ("mitre_cwe", cwe_xml_path))}


def inspect_local_kb_source_metadata(
    *,
    kev_json_path: str | Path = "data/kb/kev.json",
    cwe_xml_path: str | Path = "data/kb/cwec_v5.0.xml",
) -> dict[str, dict[str, str]]:
    """Inspect current source files without attributing their versions to unrelated index rows."""
    checks = check_index_sources([], kev_json_path=kev_json_path, cwe_xml_path=cwe_xml_path)
    return {kind: check.metadata for kind, check in checks.items()}


def _extract_canonical_ids(text: str, extra: str = "") -> list[str]:
    merged = f"{extra} {text}"
    found: list[str] = []
    for pat in (CWE_ID_RE, CVE_ID_RE, OWASP_ID_RE):
        for m in pat.findall(merged):
            up = m.upper()
            if up not in found:
                found.append(up)
    return found


def skill_to_knowledge_document(
    skill: Skill,
    *,
    local_source_meta: dict[str, dict[str, str]] | None = None,
) -> SecurityKnowledgeDocument:
    """기존 Skill 객체(MITRE CWE 984 / CISA KEV 1815 / 자체 Skill 20)를 provenance·무결성 해시 포함 문서로 변환."""
    src_meta = local_source_meta or {}
    if not src_meta and skill.id.startswith(("mitre_cwe_", "cisa_kev_")):
        src_meta = {k: v.indexed_metadata for k, v in check_index_sources([skill]).items()}
    sid = skill.id
    if sid.startswith("mitre_cwe_"):
        cat: KnowledgeCategory = "mitre_cwe"
        m = src_meta["mitre_cwe"]
        source = "MITRE CWE Official Dictionary (Local XML)"
        origin_kind: OriginKind = "official_source_record"
        version = m["version"]
        lic = m["license"]
        source_released_at = m["source_released_at_utc"]
        collected_at = m["collected_at_utc"]
        ver_status: MetadataVerificationStatus = m["verification_status"]  # type: ignore[assignment]
        trust: TrustLevel = "official_standard"
        is_remote = False
    elif sid.startswith("cisa_kev_"):
        cat = "cisa_kev"
        m = src_meta["cisa_kev"]
        source = "CISA Known Exploited Vulnerabilities Catalog (Local JSON)"
        origin_kind = "official_source_record"
        version = m["version"]
        lic = m["license"]
        source_released_at = m["source_released_at_utc"]
        collected_at = m["collected_at_utc"]
        ver_status = m["verification_status"]  # type: ignore[assignment]
        trust = "official_standard"
        is_remote = False
    else:
        cat = "curated_skill"
        source = "VSAI Curated Web Security Skills (Internal Authored)"
        origin_kind = "internal_authored_summary"
        version = "vsai-skills-v1"
        lic = "VSAI Project Internal"
        source_released_at = "UNKNOWN"
        collected_at = "UNKNOWN"
        ver_status = "curated_internal_authored"
        trust = "curated_internal"
        is_remote = False

    canonical = _extract_canonical_ids(f"{skill.title} {skill.body[:400]}", extra=skill.owasp)
    # Markdown YAML 프론트매터(--- ... ---)와 표지 헤더 기호를 제거해 실제 본문 요약을 추출
    raw_body = skill.body
    if raw_body.lstrip().startswith("---"):
        parts = raw_body.split("---", 2)
        if len(parts) == 3:
            raw_body = parts[2]
    summary_lines = [
        ln.strip().lstrip("-* ").strip()
        for ln in raw_body.splitlines()
        if ln.strip() and not ln.strip().startswith("#") and ln.strip() != "---"
    ]
    summary = " ".join(summary_lines[:4])[:420] if summary_lines else skill.title
    source_record_hash = (
        compute_content_sha256(f"{skill.id}|{skill.body}")
        if origin_kind == "official_source_record"
        else "UNKNOWN"
    )

    prov = KnowledgeProvenance(
        source=source,
        origin_kind=origin_kind,
        version=version,
        license=lic,
        source_released_at_utc=source_released_at,
        collected_at_utc=collected_at,
        indexed_at_utc="UNKNOWN",
        verified_at_utc="UNKNOWN",
        metadata_verification_status=ver_status,
        content_sha256="",
        source_record_sha256=source_record_hash,
        trust_level=trust,
        knowledge_layer="official_knowledge",
        is_untrusted_remote=is_remote,
        executable_payload_stripped=True,
    )
    doc = SecurityKnowledgeDocument(
        doc_id=skill.id,
        category=cat,
        canonical_ids=canonical,
        title=skill.title,
        summary=summary,
        keywords=list(skill.keywords),
        access_level=skill.access_level if skill.access_level in ("standard", "restricted") else "standard",
        provenance=prov,
        body_text=skill.body,
    )
    return seal_document_lineage_hashes(doc)


def load_existing_2819_documents(
    *,
    kb_index_path: str | Path = "logs/kb_index.json",
    skills_dir: str | Path = "vsai/skills",
) -> list[SecurityKnowledgeDocument]:
    """기존 지식 베이스(MITRE CWE 984 + CISA KEV 1815 + 자체 Skill 20 = 2819건)를 무수정 로드."""
    docs: list[SecurityKnowledgeDocument] = []
    seen: set[str] = set()

    synced = load_synced_kb(kb_index_path)
    metadata = {k: v.indexed_metadata for k, v in check_index_sources(synced).items()} if synced else {}
    for sk in synced:
        if sk.id not in seen:
            seen.add(sk.id)
            docs.append(skill_to_knowledge_document(sk, local_source_meta=metadata))

    loader = SkillLoader(skills_dir)
    for sk in loader.load_all():
        if sk.id not in seen:
            seen.add(sk.id)
            docs.append(skill_to_knowledge_document(sk, local_source_meta=metadata))

    return docs


def _make_structured_doc(
    *,
    doc_id: str,
    category: KnowledgeCategory,
    canonical_ids: list[str],
    title: str,
    summary: str,
    root_cause: str,
    impact: str,
    normal_alternatives: list[str],
    defense_requirements: list[str],
    remediation: list[str],
    keywords: list[str],
    source: str,
    version: str,
    license_name: str,
    trust_level: TrustLevel,
    origin_kind: OriginKind = "internal_authored_summary",
    metadata_verification_status: MetadataVerificationStatus = "curated_internal_authored",
    is_untrusted_remote: bool = False,
    knowledge_layer: KnowledgeLayer = "official_knowledge",
    collected_at_utc: str = "UNKNOWN",
) -> SecurityKnowledgeDocument:
    if category == "nvd_cve" and not any(CVE_ID_RE.search(cid) for cid in canonical_ids):
        raise ValueError(
            f"Document '{doc_id}' classified as 'nvd_cve' must contain at least one CVE-YYYY-NNNN identifier"
        )
    body = (
        f"# {title}\n"
        f"Canonical IDs: {', '.join(canonical_ids)}\n"
        f"Summary: {summary}\n"
        f"Root Cause: {root_cause}\n"
        f"Impact: {impact}\n"
        f"Normal Operation Alternatives: {'; '.join(normal_alternatives)}\n"
        f"Defense Requirements: {'; '.join(defense_requirements)}\n"
        f"Remediation: {'; '.join(remediation)}\n"
    )
    hits = detect_executable_payload_hits(body)
    if hits:
        raise ValueError(f"Executable payload detected in non-executable knowledge doc '{doc_id}': {hits}")

    prov = KnowledgeProvenance(
        source=source,
        origin_kind=origin_kind,
        version=version,
        license=license_name,
        collected_at_utc=collected_at_utc,
        metadata_verification_status=metadata_verification_status,
        content_sha256="",
        source_record_sha256="UNKNOWN" if origin_kind != "official_source_record" else compute_content_sha256(body),
        trust_level=trust_level,
        knowledge_layer=knowledge_layer,
        is_untrusted_remote=is_untrusted_remote,
        executable_payload_stripped=True,
    )
    doc = SecurityKnowledgeDocument(
        doc_id=doc_id,
        category=category,
        canonical_ids=canonical_ids,
        title=title,
        summary=summary,
        root_cause=root_cause,
        impact=impact,
        normal_operation_alternatives=normal_alternatives,
        defense_requirements=defense_requirements,
        remediation=remediation,
        keywords=keywords,
        access_level="standard",
        provenance=prov,
        body_text=body,
    )
    return seal_document_lineage_hashes(doc)


def build_expanded_official_knowledge_pack() -> list[SecurityKnowledgeDocument]:
    """OWASP Top10 / ASVS / CheatSheet / WSTG / NVD CVE / Vendor Advisories / 비실행형 분석 요약 확장팩."""
    docs: list[SecurityKnowledgeDocument] = []

    # 1. OWASP Top 10 (2021) — 10건
    owasp_t10 = [
        (
            "owasp_t10_a01", ["OWASP-A01:2021", "CWE-639", "CWE-284", "CWE-862"],
            "OWASP Top 10 A01:2021 Broken Access Control (취약한 접근통제)",
            "서버 측 객체 소유권·역할 인가 검증 누락으로 비인가 사용자가 타인 자원이나 관리자 기능에 접근할 수 있는 범주.",
            "클라이언트 전달 식별자(ID/경로/파라미터)에 대해 서버에서 주체·소유권·정책 규칙을 검증하지 않음.",
            "타 사용자 개인정보·주문·문서 무단 열람 및 변조, 수직·수평 권한 상승.",
            ["동일 팀 또는 전사 공용 자원(공지·공유 게시판)은 정책상 다수 사용자에게 200 반환이 정상 동작임."],
            ["모든 API와 객체 조회에서 기본 거부(Deny by default) 적용", "소유자·팀·역할 기반 서버 측 인가 및 감사 로깅"],
            ["컨트롤러·서비스 계층에서 세션 주체와 자원 소유권/권한 정책을 강제 대조", "권한 변경·회수 시 즉시 무효화 및 접근통제 단위 테스트 추가"],
            ["owasp", "a01", "broken access control", "idor", "bola", "접근통제", "권한상승", "소유권"],
        ),
        (
            "owasp_t10_a02", ["OWASP-A02:2021", "CWE-327", "CWE-319", "CWE-916"],
            "OWASP Top 10 A02:2021 Cryptographic Failures (암호화 오류)",
            "전송·저장 민감 데이터의 평문 노출, 약한 해시·암호 알고리즘 사용, 인증서·TLS 설정 부실.",
            "비밀번호에 솔트 없는 MD5/SHA1 사용, HTTPS/HSTS 미적용, 하드코딩된 대칭 키 또는 약한 난수 생성기 사용.",
            "자격증명·결제·개인정보 복호화 및 네트워크 중간자 탈취.",
            ["공개 정적 자산이나 비민감 캐시 데이터는 암호화 대상이 아닐 수 있음."],
            ["전송 구간 TLS 1.2+/1.3 및 HSTS 강제", "비밀번호는 Argon2id/scrypt/bcrypt 등 적응형 키 유도 함수 적용"],
            ["취약 해시 및 구형 TLS 프로토콜 제거", "비밀키를 코드 밖 KMS/환경 비밀 저장소로 분리하고 주기적 로테이션 적용"],
            ["owasp", "a02", "cryptographic failures", "tls", "hsts", "argon2", "bcrypt", "암호화", "비밀번호 해시"],
        ),
        (
            "owasp_t10_a03", ["OWASP-A03:2021", "CWE-89", "CWE-79", "CWE-78", "CWE-1336"],
            "OWASP Top 10 A03:2021 Injection (인젝션: SQL, XSS, OS 명령, 템플릿)",
            "신뢰할 수 없는 사용자 입력이 검증·분리 없이 인터프리터(SQL, HTML/JS, 템플릿, 셸) 명령으로 해석되는 취약점.",
            "문자열 연결로 동적 SQL/명령/템플릿을 구성하거나 컨텍스트에 맞지 않는 출력 인코딩을 사용.",
            "데이터베이스 전체 유출·변조, 클라이언트 세션 탈취(XSS), 서버 측 원격 코드 실행.",
            ["검색 필터나 정적 템플릿 변수가 바인드 파라미터와 자동 이스케이프로 안전하게 처리되는 경우 정상 동작임."],
            ["모든 데이터 계층 쿼리에 매개변수화 쿼리(Prepared Statement) 강제", "출력 컨텍스트별 자동 이스케이프 및 엄격한 입력 허용목록 검증"],
            ["문자열 접합 SQL을 ORM 바인딩 또는 파라미터 바인딩으로 교체", "HTML/속성/JS 컨텍스트별 인코딩과 CSP 적용"],
            ["owasp", "a03", "injection", "sqli", "xss", "ssti", "인젝션", "매개변수화 쿼리", "입력검증"],
        ),
        (
            "owasp_t10_a04", ["OWASP-A04:2021", "CWE-209", "CWE-840", "CWE-434"],
            "OWASP Top 10 A04:2021 Insecure Design (안전하지 않은 설계)",
            "구현 버그가 아니라 위협 모델링·업무 규칙·비즈니스 로직 경계 설계 자체의 결함.",
            "가격·수량·쿠폰·단계 건너뛰기 검증을 클라이언트에 위임하거나 다단계 업무 상태 전이를 서버에서 강제하지 않음.",
            "금전적 손실, 업무 프로세스 우회, 무제한 자원 남용.",
            ["할인·프로모션 규칙이 의도된 정책 범위 내에서 적용되는 경우 정상 업무 흐름임."],
            ["설계 단계 위협 모델링 및 업무 불변식(Invariant) 명세", "서버 측 상태 머신 및 호출 빈도 제한(Rate Limiting)"],
            ["가격·권한·상태 전이 검증을 서버 측 도메인 계층에 집중", "남용 시나리오 단위·통합 회귀 테스트 도입"],
            ["owasp", "a04", "insecure design", "business logic", "위협모델링", "비즈니스로직", "설계결함"],
        ),
        (
            "owasp_t10_a05", ["OWASP-A05:2021", "CWE-16", "CWE-942", "CWE-209", "CWE-611"],
            "OWASP Top 10 A05:2021 Security Misconfiguration (보안 설정 오류)",
            "디버그 모드 활성화, 과도한 CORS 허용, 불필요한 HTTP 메서드·기본 계정·보안 헤더 누락 및 상세 스택 트레이스 노출.",
            "개발용 설정이 운영에 잔존하거나 허용 출처 검증 없이 CORS Credentials를 반사하고 오류 처리기를 통합하지 않음.",
            "내부 프레임워크·경로 정보 유출, 타 도메인 인증 요청 허용(CORS), 관리 콘솔 무단 노출.",
            ["내부 개발 전용 격리 환경이나 명시적 공개 API의 제한적 CORS 허용은 운영 정책에 따라 의도된 설정일 수 있음."],
            ["보안 헤더(CSP, HSTS, X-Content-Type-Options, X-Frame-Options) 기본 적용", "운영 환경 디버그 비활성화 및 일관된 일반 오류 응답"],
            ["CORS Origin을 정적 화이트리스트로 제한하고 Credentials와 임의 Origin 반사 금지", "환경별 설정 자동 검증 파이프라인 구성"],
            ["owasp", "a05", "misconfiguration", "cors", "headers", "stack trace", "보안설정", "오류노출"],
        ),
        (
            "owasp_t10_a06", ["OWASP-A06:2021", "CWE-1104", "CWE-1035"],
            "OWASP Top 10 A06:2021 Vulnerable and Outdated Components (취약하고 오래된 구성요소)",
            "알려진 보안 취약점(CVE)이 존재하거나 지원 종료(EOL)된 서드파티 라이브러리·프레임워크·런타임 사용.",
            "의존성 버전 잠금·SBOM 관리 및 정기 취약점 스캔 부재로 패치되지 않은 패키지가 운영에 잔존.",
            "공개된 취약점을 통한 원격 코드 실행, 인증 우회, XSS, 서비스 거부.",
            ["벤더가 백포트 보안 패치를 제공하는 LTS 배포판 패키지는 버전 번호만으로 취약하다고 단정할 수 없음."],
            ["SBOM 생성 및 의존성 취약점 자동 점검(SCA)", "지원 종료(EOL) 컴포넌트 제거 및 보안 패치 SLA 준수"],
            ["패키지 매니저 잠금 파일 기반 정기 업데이트", "미사용 라이브러리 제거 및 보안 권고문 모니터링 자동화"],
            ["owasp", "a06", "outdated components", "sbom", "sca", "cve", "구버전 라이브러리", "공급망"],
        ),
        (
            "owasp_t10_a07", ["OWASP-A07:2021", "CWE-287", "CWE-384", "CWE-347", "CWE-613"],
            "OWASP Top 10 A07:2021 Identification and Authentication Failures (식별 및 인증 오류)",
            "취약한 비밀번호 정책, 무차별 대입 방어 부재, 세션 고정·만료 미처리, JWT 서명·만료 검증 결함.",
            "로그인 후 세션 ID 미재발급, JWT alg 검증 누락, 인증 쿠키 HttpOnly/Secure/SameSite 플래그 누락.",
            "계정 탈취, 세션 하이재킹, 만료 토큰 재사용, 인증 우회.",
            ["API 전용 무상태 토큰 인증에서는 세션 쿠키 대신 Authorization 헤더를 사용하는 것이 정상 설계임."],
            ["로그인 시 세션 식별자 재발급 및 로그아웃 시 서버 측 폐기", "MFA·로그인 시도 제한·강력한 토큰 서명 및 만료(exp) 검증"],
            ["인증 쿠키에 HttpOnly, Secure, SameSite 설정 강제", "JWT 검증 시 알고리즘 화이트리스트·iss/aud/exp 클레임 필수 확인"],
            ["owasp", "a07", "authentication", "session", "jwt", "cookie", "인증", "세션고정", "토큰검증"],
        ),
        (
            "owasp_t10_a08", ["OWASP-A08:2021", "CWE-502", "CWE-829", "CWE-345"],
            "OWASP Top 10 A08:2021 Software and Data Integrity Failures (소프트웨어 및 데이터 무결성 오류)",
            "신뢰할 수 없는 데이터의 안전하지 않은 역직렬화, 서명 검증 없는 업데이트·CI/CD 파이프라인·외부 스크립트 로드.",
            "사용자 제어 바이너리/직렬화 객체(pickle, Java ObjectInputStream 등)를 검증 없이 역직렬화하거나 SRI 없이 외부 CDN 스크립트 실행.",
            "원격 코드 실행, 데이터 변조, 공급망 악성 코드 주입.",
            ["JSON 스키마로 엄격히 타입이 제한된 단순 데이터 파싱은 임의 객체 역직렬화와 다름."],
            ["신뢰 경계 외부 데이터에 네이티브 직렬화 금지(JSON 등 안전 포맷 + 스키마 검증)", "아티팩트 디지털 서명 및 외부 스크립트 SRI 검증"],
            ["역직렬화 로직을 스키마 기반 JSON 파서로 전환", "CI/CD 배포 파이프라인 서명 검증 및 변경 승인 통제 적용"],
            ["owasp", "a08", "integrity", "deserialization", "sri", "역직렬화", "무결성", "직렬화"],
        ),
        (
            "owasp_t10_a09", ["OWASP-A09:2021", "CWE-778", "CWE-223", "CWE-532"],
            "OWASP Top 10 A09:2021 Security Logging and Monitoring Failures (보안 로깅 및 모니터링 실패)",
            "인증 실패·권한 거부·주요 데이터 변경 이벤트 미기록, 요청 상관 ID 누락, 로그 내 민감정보 평문 기록.",
            "보안 이벤트를 일관된 감사 스키마로 남기지 않거나 경보 임계치·중앙 수집 파이프라인이 부재함.",
            "침해 사고 탐지 지연, 원인 추적 불가, 감사 증적 공백, 로그 유출 시 토큰·비밀번호 노출.",
            ["헬스체크나 공개 정적 파일 조회는 경보 대상이 아닌 일반 접근 로그로 분리하는 것이 정상임."],
            ["인증·인가 거부·권한 변경에 요청 ID·주체·대상·결과·정책 버전 기록", "로그 내 자격증명·토큰 마스킹 및 변조 방지 저장"],
            ["구조화 감사 로그(JSON)와 X-Request-Id 전파 도입", "고위험 보안 이벤트 경보 규칙 및 정기 로그 무결성 점검"],
            ["owasp", "a09", "logging", "monitoring", "audit", "로깅", "감사로그", "모니터링", "탐지공백"],
        ),
        (
            "owasp_t10_a10", ["OWASP-A10:2021", "CWE-918"],
            "OWASP Top 10 A10:2021 Server-Side Request Forgery (SSRF, 서버 측 요청 위조)",
            "서버가 사용자 제공 URL을 충분히 검증하지 않고 외부·내부 네트워크로 요청을 전송하는 취약점.",
            "URL 스킴·호스트·DNS 해석 결과(사설 IP/루프백/클라우드 메타데이터 대역) 및 리다이렉트 대상을 검증하지 않음.",
            "내부 관리 API 접근, 클라우드 인스턴스 메타데이터·자격증명 노출, 내부 포트 스캔.",
            ["사전 허용된 공개 이미지 CDN 도메인으로만 서버가 프록시 조회를 수행하는 경우 정상 기능임."],
            ["허용 도메인·스킴(https) 화이트리스트 및 DNS 해석 후 사설·링크로컬 IP 대역 차단", "HTTP 리다이렉트 자동 추적 비활성화 및 네트워크 이그레스 분리"],
            ["사용자 입력 URL을 직접 요청하지 말고 내부 식별자 매핑 테이블로 대체", "소켓 연결 시점에 최종 해석 IP를 검증해 DNS Rebinding 방지"],
            ["owasp", "a10", "ssrf", "metadata", "internal ip", "서버측 요청 위조", "내부망 접근"],
        ),
    ]
    for tup in owasp_t10:
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category="owasp_top10", canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source="VSAI Internal Summary (References OWASP Top 10 2021)",
                version="summary-ref-OWASP-Top10-2021",
                license_name="VSAI Internal Summary (Source Ref: CC BY-SA 4.0)",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                collected_at_utc="UNKNOWN",
            )
        )

    # 2. OWASP ASVS (v4.0.3 / v5.0 핵심 검증 요구사항) — 12건
    owasp_asvs = [
        (
            "owasp_asvs_v4_access_control", ["OWASP-ASVS-V4", "CWE-639", "CWE-862", "CWE-863"],
            "OWASP ASVS V4 Access Control Verification Requirements (접근통제 검증 요구사항)",
            "신뢰된 서비스 계층에서 모든 요청에 대해 객체 수준 소유권과 기능 수준 역할 인가를 일관되게 강제하는 기준.",
            "UI 숨김이나 클라이언트 파라미터에 의존하고 서버 측 객체·기능별 접근통제 정책 엔진이 누락됨.",
            "수평 권한 상승(IDOR/BOLA) 및 수직 권한 상승(일반 계정의 관리자 API 실행).",
            ["명시된 공유 정책(팀 공유·전사 공지)에 따라 다수 계정이 동일 문서를 읽는 것은 정상 동작임."],
            ["V4.1.1 신뢰 서비스 계층에서만 접근통제 강제", "V4.2.1 객체 수준 권한 검증으로 IDOR 방지", "V4.1.3 최소 권한 원칙 및 기본 거부"],
            ["중앙 정책 판정 미들웨어 또는 도메인 서비스에서 주체·행위·자원 소유권을 검증", "역할 변경·탈퇴 시 즉시 권한 회수 반영"],
            ["asvs", "v4", "access control", "idor", "bola", "authorization", "접근통제", "객체권한", "인가"],
        ),
        (
            "owasp_asvs_v2_authentication", ["OWASP-ASVS-V2", "CWE-287", "CWE-307", "CWE-521"],
            "OWASP ASVS V2 Authentication Verification Requirements (인증 검증 요구사항)",
            "비밀번호 강도·적응형 해싱·무차별 대입 방어·다중 인증(MFA) 및 자격증명 복구 보안 요구사항.",
            "로그인 실패 횟수 제한 부재, 평문/약한 해시 저장, 계정 존재 여부를 드러내는 오류 메시지 차이.",
            "크리덴셜 스터핑, 무차별 대입 계정 탈취, 비밀번호 재설정 흐름 악용.",
            ["회원가입 시 중복 이메일 안내는 UX 정책으로 선택될 수 있으나 로그인 오류는 일반화가 권장됨."],
            ["V2.2.1 무차별 대입 및 크리덴셜 스터핑 방어", "V2.4.1 Argon2id/scrypt/bcrypt/PBKDF2 솔트 해싱", "V2.1 비밀번호 길이 및 유출 목록 검증"],
            ["로그인 실패 지연·잠금 및 이상 탐지 적용", "일관된 인증 실패 응답 및 안전한 비밀번호 재설정 토큰(단기 만료·1회용) 도입"],
            ["asvs", "v2", "authentication", "mfa", "brute force", "password", "인증", "무차별대입", "비밀번호"],
        ),
        (
            "owasp_asvs_v3_session", ["OWASP-ASVS-V3", "CWE-384", "CWE-614", "CWE-1004", "CWE-352"],
            "OWASP ASVS V3 Session Management Verification Requirements (세션·쿠키·CSRF 검증 요구사항)",
            "세션 식별자 엔트로피, 로그인 시 재발급, 유휴/절대 만료, 쿠키 보안 속성 및 상태 변경 요청 CSRF 방어.",
            "인증 전 세션 토큰 재사용, HttpOnly/Secure/SameSite 누락, 상태 변경 엔드포인트의 CSRF 토큰 검증 생략.",
            "세션 고정·하이재킹, XSS를 통한 세션 쿠키 탈취, 피해자 권한의 비인가 상태 변경(CSRF).",
            ["읽기 전용 GET 요청이나 브라우저 자동 전송 쿠키를 쓰지 않는 순수 Authorization Bearer API는 CSRF 위험 양상이 다름."],
            ["V3.2.1 로그인 시 새 세션 토큰 생성", "V3.4 쿠키 Secure/HttpOnly/SameSite 속성 강제", "V4.2.2/V3.5 상태 변경 요청 CSRF 방어"],
            ["프레임워크 표준 세션 관리자 사용 및 로그아웃 시 서버 세션 무효화", "Synchronizer Token 또는 Double Submit + SameSite=Lax/Strict 적용"],
            ["asvs", "v3", "session", "cookie", "httponly", "samesite", "csrf", "세션관리", "쿠키보안"],
        ),
        (
            "owasp_asvs_v5_validation", ["OWASP-ASVS-V5", "CWE-89", "CWE-79", "CWE-20", "CWE-22"],
            "OWASP ASVS V5 Validation, Sanitization and Encoding Requirements (입력 검증·인코딩 요구사항)",
            "신뢰 경계 입력의 구조화 검증, 매개변수화 쿼리, 컨텍스트별 출력 인코딩, 경로 정규화 검증 기준.",
            "블랙리스트 치환에 의존하거나 ORM/SQL 원시 쿼리에 입력을 직접 결합하고 HTML/경로 정규화를 누락함.",
            "SQL 인젝션, DOM/반사형/저장형 XSS, 경로 탐색(Path Traversal)을 통한 임의 파일 열람.",
            ["허용된 정적 마크다운 요소만 화이트리스트 기반 새니타이저로 렌더링하는 것은 정상 기능임."],
            ["V5.1 입력 화이트리스트 스키마 검증", "V5.3.4 매개변수화 SQL 쿼리 강제", "V5.3.3 컨텍스트별 출력 인코딩"],
            ["Pydantic/JSON Schema 등으로 타입·길이·형식 검증", "Prepared Statement 및 프레임워크 자동 이스케이프 활성화"],
            ["asvs", "v5", "validation", "sanitization", "encoding", "sqli", "xss", "입력검증", "인코딩"],
        ),
        (
            "owasp_asvs_v6_crypto", ["OWASP-ASVS-V6", "CWE-327", "CWE-330", "CWE-321"],
            "OWASP ASVS V6 Stored Cryptography Verification Requirements (저장 암호화 검증 요구사항)",
            "검증된 현대 암호 알고리즘(AES-GCM, ChaCha20-Poly1305), 안전한 난수(CSPRNG), 키 관리 분리 기준.",
            "ECB 모드·고정 IV·취약 해시·소스코드 하드코딩 비밀키·비암호학적 난수(Math.random/random) 사용.",
            "암호문 해독, 토큰 예측 가능성, 비밀키 유출 시 전체 암호화 데이터 노출.",
            ["비보안 UI 정렬이나 시뮬레이션 재현용 고정 시드는 CSPRNG 대상이 아님."],
            ["V6.2 검증된 인증 암호화(AEAD) 알고리즘 사용", "V6.3 암호학적 난수 생성기(secrets/CSPRNG)", "V6.4 키 저장소 분리 및 로테이션"],
            ["취약 암호·고정 키를 KMS/HSM 관리 키와 AEAD 모드로 교체", "세션·토큰 생성에 CSPRNG 강제"],
            ["asvs", "v6", "cryptography", "csprng", "kms", "aes-gcm", "암호화", "키관리", "난수"],
        ),
        (
            "owasp_asvs_v7_error_logging", ["OWASP-ASVS-V7", "CWE-209", "CWE-532", "CWE-778"],
            "OWASP ASVS V7 Error Handling and Logging Verification Requirements (오류 처리 및 로깅 요구사항)",
            "상세 스택 트레이스·SQL 오류의 외부 비노출, 보안 이벤트 감사 로깅, 로그 내 민감정보 제거 기준.",
            "전역 예외 처리기 부재로 프레임워크 디버그 페이지가 응답에 반환되거나 인증/인가 실패 로그가 누락됨.",
            "내부 파일 경로·DB 스키마·라이브러리 버전 노출 및 침해 탐지·포렌식 추적 실패.",
            ["로컬 개발 테스트 환경에서만 개발자에게 표시되는 디버그 로그는 운영 설정과 분리 관리되어야 함."],
            ["V7.4.1 일반화된 오류 메시지와 상관 ID만 클라이언트에 반환", "V7.1.1 로그에 비밀번호·세션토큰·개인정보 기록 금지", "V7.2 보안 이벤트 기록"],
            ["중앙 예외 핸들러에서 내부 상세 오류는 서버 로그로만 적재하고 클라이언트에는 표준 오류 코드+요청 ID 반환"],
            ["asvs", "v7", "error handling", "logging", "stack trace", "오류처리", "스택트레이스", "감사로그"],
        ),
        (
            "owasp_asvs_v9_communications", ["OWASP-ASVS-V9", "CWE-319", "CWE-295", "CWE-523"],
            "OWASP ASVS V9 Communication Security Requirements (전송 구간 TLS 및 인증서 검증 요구사항)",
            "모든 외부·내부 통신의 TLS 1.2+/1.3 강제, 서버 인증서 검증 활성화, HSTS 적용 요구사항.",
            "HTTP 평문 허용, TLS 인증서 검증 비활성화(verify=False), 취약한 암호 스위트·구형 TLS 1.0/1.1 허용.",
            "네트워크 도청, 세션 쿠키·JWT 탈취, 중간자(MITM) 변조.",
            ["로컬 루프백(127.0.0.1) 격리 테스트 앱은 개발 편의상 HTTP를 사용할 수 있으나 운영 배포는 TLS 필수임."],
            ["V9.1.1 모든 연결에 TLS 강제 및 HSTS 설정", "V9.2 백엔드 간 통신에서도 인증서·호스트명 검증 활성화"],
            ["리버스 프록시에서 HTTPS 리다이렉트·HSTS·최신 TLS 스위트 구성", "HTTP 클라이언트에서 인증서 검증 생략 옵션 제거"],
            ["asvs", "v9", "tls", "https", "hsts", "certificate", "전송보안", "인증서검증"],
        ),
        (
            "owasp_asvs_v12_file_upload", ["OWASP-ASVS-V12", "CWE-434", "CWE-22", "CWE-400"],
            "OWASP ASVS V12 Files and Resources Verification Requirements (파일 업로드 및 경로 보안 요구사항)",
            "업로드 파일 크기·확장자·매직바이트 검증, 실행 불가능한 외부 스토리지 저장, 경로 탐색(Path Traversal) 차단.",
            "클라이언트 Content-Type이나 확장자 문자열만 검사하고 웹 루트 내에 원본 파일명으로 저장함.",
            "웹셸 업로드·원격 코드 실행, 저장형 XSS(SVG/HTML), 상위 디렉터리 임의 파일 읽기·덮어쓰기.",
            ["허용된 이미지 포맷을 서버에서 재인코딩해 무작위 UUID 파일명으로 비실행 객체 스토리지에 저장하는 경우 안전함."],
            ["V12.1 파일 크기 제한 및 압축 폭탄 방지", "V12.2 확장자 화이트리스트 + 실제 파일 시그니처 검증", "V12.3 원본 파일명 제거 및 경로 정규화"],
            ["업로드 파일을 웹 루트 밖 객체 스토리지에 난수 키로 저장하고 Content-Disposition: attachment 강제", "경로 조합 시 realpath/resolve가 기준 디렉터리 내부인지 검증"],
            ["asvs", "v12", "file upload", "path traversal", "cwe-434", "cwe-22", "파일업로드", "경로탐색"],
        ),
        (
            "owasp_asvs_v13_api", ["OWASP-ASVS-V13", "CWE-639", "CWE-918", "CWE-915", "CWE-770"],
            "OWASP ASVS V13 API and Web Service Verification Requirements (REST/GraphQL API 보안 요구사항)",
            "API 스키마 검증, Mass Assignment 방지, 객체 인가, SSRF 방지, Content-Type 엄격 검증 및 Rate Limiting.",
            "요청 JSON을 모델 필드에 그대로 바인딩(Mass Assignment)하거나 API 경로에 인가·호출 제한·URL 검증이 누락됨.",
            "권한 필드(is_admin 등) 무단 변조, BOLA 데이터 유출, SSRF, GraphQL 깊이 남용 서비스 거부.",
            ["명시적 DTO 화이트리스트 필드로만 갱신을 허용하는 PATCH API는 정상 설계임."],
            ["V13.1 모든 API 엔드포인트 스키마·인가·Content-Type 검증", "V13.2 REST/GraphQL 허용 필드 화이트리스트 및 쿼리 깊이 제한"],
            ["입력 전용 DTO/Schema로 Mass Assignment 차단", "API 게이트웨이 및 서비스 계층에서 인증·인가·속도 제한 일관 적용"],
            ["asvs", "v13", "api", "rest", "graphql", "mass assignment", "bola", "api보안"],
        ),
        (
            "owasp_asvs_v14_config", ["OWASP-ASVS-V14", "CWE-942", "CWE-16", "CWE-693", "CWE-749"],
            "OWASP ASVS V14 Configuration Verification Requirements (보안 헤더·CORS·HTTP 메서드 설정 요구사항)",
            "CORS Origin 엄격 검증, 불필요 HTTP 메서드(TRACE/PUT/DELETE) 비활성화, CSP·X-Content-Type-Options 등 보안 헤더 적용.",
            "Access-Control-Allow-Credentials: true와 함께 요청 Origin을 무검증 반사하거나 디버그·문서 엔드포인트를 운영에 노출.",
            "인증된 브라우저 세션의 교차 출처 데이터 탈취, 클릭재킹, MIME 스니핑 XSS.",
            ["공개 정적 리소스(자격증명 비포함)의 Access-Control-Allow-Origin: * 설정은 정상일 수 있음."],
            ["V14.5.3 CORS Origin 엄격 화이트리스트 검증", "V14.4 CSP/HSTS/X-Content-Type-Options/Referrer-Policy 적용", "불필요 메서드 차단"],
            ["CORS 허용 출처를 신뢰 도메인 목록으로 고정하고 credentials 사용 시 와일드카드·반사 금지", "운영 빌드에서 Swagger/디버그 경로 차단"],
            ["asvs", "v14", "cors", "headers", "csp", "options", "trace", "보안헤더", "설정검증"],
        ),
        (
            "owasp_asvs_v5_ssrf_deser", ["OWASP-ASVS-V5.2", "CWE-918", "CWE-502", "CWE-611"],
            "OWASP ASVS V5.2/V5.5 SSRF, XXE and Deserialization Defense Requirements (SSRF·XXE·역직렬화 방어)",
            "서버 측 아웃바운드 URL 검증, XML 외부 엔티티(DTD) 비활성화, 신뢰할 수 없는 역직렬화 금지.",
            "웹훅·미리보기 URL 검증 미흡, XML 파서 외부 엔티티 허용, 직렬화 객체 무검증 역직렬화.",
            "내부 서비스 및 클라우드 메타데이터 접근(SSRF), 로컬 파일 유출(XXE), 원격 코드 실행.",
            ["XML 파서에서 DTD/외부 엔티티를 명시 비활성화하고 허용 스키마만 파싱하면 안전함."],
            ["V5.2.6 아웃바운드 요청 대상 도메인·IP 화이트리스트", "V5.5.2 XML 파서 DTD 및 외부 엔티티 비활성화", "V5.5.3 안전하지 않은 역직렬화 차단"],
            ["웹훅/프록시 요청에 전용 egress 프록시 + 사설 IP 차단 적용", "XML 파서 defusedxml/disallow-doctype 설정 및 JSON 전환"],
            ["asvs", "ssrf", "xxe", "deserialization", "xml", "역직렬화", "외부엔티티"],
        ),
        (
            "owasp_asvs_v8_data_protection", ["OWASP-ASVS-V8", "CWE-200", "CWE-359", "CWE-524"],
            "OWASP ASVS V8 Data Protection Verification Requirements (민감정보 노출 방지 및 캐시 통제)",
            "API 응답 과다 필드 노출(Excessive Data Exposure) 방지, 민감 응답 캐시 금지, 개인정보 최소화.",
            "DB 엔티티 객체 전체(비밀번호 해시·내부 플래그·타인 이메일 포함)를 직렬화해 클라이언트에 그대로 반환.",
            "비밀번호 해시·내부 토큰·개인식별정보(PII) 유출 및 공유 프록시 캐시 노출.",
            ["사용자 본인 프로필 화면에서 마스킹된 이메일·표시 이름만 반환하는 것은 정상 동작임."],
            ["V8.2 민감 응답 Cache-Control: no-store 설정", "V8.3 응답 직렬화 시 출력 DTO 화이트리스트로 민감 필드 제외"],
            ["API 응답 모델을 명시적 공개 필드로 제한해 비밀번호 해시·내부 키 유출 원천 차단"],
            ["asvs", "v8", "data protection", "pii", "excessive data exposure", "민감정보노출", "캐시통제"],
        ),
    ]
    for tup in owasp_asvs:
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category="owasp_asvs", canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source="VSAI Internal Summary (References OWASP ASVS 4.0.3)",
                version="summary-ref-OWASP-ASVS-4.0.3",
                license_name="VSAI Internal Summary (Source Ref: CC BY-SA 4.0)",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                collected_at_utc="UNKNOWN",
            )
        )

    # 3. OWASP Cheat Sheet Series — 12건
    owasp_cs = [
        (
            "owasp_cs_authorization", ["OWASP-CS-AUTHZ", "CWE-639", "CWE-285", "CWE-862"],
            "OWASP Cheat Sheet: Authorization & IDOR Prevention (인가 및 IDOR/BOLA 방어 가이드)",
            "모든 요청에서 기본 거부, 객체 수준 소유권 확인, 정책 중앙화 및 역할·속성 기반 접근통제 구현 지침.",
            "경로 파라미터의 숫자 ID나 UUID만 검증하고 현재 인증 주체가 해당 자원의 소유자/인가 대상인지 확인하지 않음.",
            "비인가 사용자가 타인의 주문·장바구니·송장·문서를 조회하거나 수정.",
            ["공유 팀 문서나 전사 공지는 정책상 소유자가 아닌 구성원의 읽기가 허용될 수 있으므로 정책 문서 확인이 필수임."],
            ["모든 객체 조회 쿼리에 소유자/테넌트 조건 결합", "정책 엔진 단일화 및 권한 변경 시 즉시 반영"],
            ["DB 조회 조건에 current_user_id 또는 인가된 team_id 필터를 서버 측에서 강제 주입"],
            ["cheat sheet", "authorization", "idor", "bola", "ownership", "인가", "소유권검증", "접근통제"],
        ),
        (
            "owasp_cs_sqli", ["OWASP-CS-SQLI", "CWE-89"],
            "OWASP Cheat Sheet: SQL Injection Prevention (SQL 인젝션 방어 가이드)",
            "매개변수화 쿼리(Prepared Statement), 안전한 저장 프로시저, 정렬/컬럼명 화이트리스트 매핑 지침.",
            "사용자 입력을 SQL 문자열에 포맷팅·연결하거나 동적 ORDER BY/테이블명을 화이트리스트 없이 삽입함.",
            "데이터베이스 인증 우회, 전체 테이블 조회, 데이터 변조 및 삭제.",
            ["ORM이 내부적으로 바인드 파라미터를 사용해 검색 조건을 전달하는 경우는 정상 안전한 구현임."],
            ["모든 SQL 실행에 Prepared Statement / 바인드 변수 사용", "동적 식별자(컬럼·정렬 방향)는 고정 열거형 화이트리스트 매핑"],
            ["문자열 포맷 SQL을 파라미터 바인딩으로 전면 치환하고 DB 계정에 최소 권한 부여"],
            ["cheat sheet", "sqli", "sql injection", "prepared statement", "parameterized query", "sql인젝션", "매개변수화"],
        ),
        (
            "owasp_cs_xss", ["OWASP-CS-XSS", "CWE-79"],
            "OWASP Cheat Sheet: Cross-Site Scripting (XSS) Prevention (XSS 방어 가이드)",
            "HTML 본문·속성·JavaScript·URL 컨텍스트별 출력 인코딩, DOM 안전 API, 엄격한 CSP 적용 지침.",
            "사용자 입력을 innerHTML/dangerouslySetInnerHTML 등에 비이스케이프 삽입하거나 javascript: URL 스킴을 허용함.",
            "피해자 브라우저 내 임의 스크립트 실행, 세션·토큰 탈취, 계정 권한 대행 요청.",
            ["React/Vue/Jinja2 자동 이스케이프 바인딩으로 텍스트 노드만 렌더링하는 경우는 정상 안전 동작임."],
            ["컨텍스트별 자동 출력 인코딩", "DOM 삽입 시 textContent 사용 및 HTML 허용 시 DOMPurify 화이트리스트 적용", "nonce 기반 CSP"],
            ["innerHTML/비이스케이프 템플릿을 안전한 텍스트 바인딩으로 교체하고 HttpOnly 쿠키와 CSP 병행 적용"],
            ["cheat sheet", "xss", "cross-site scripting", "csp", "dom xss", "출력인코딩", "스크립트삽입"],
        ),
        (
            "owasp_cs_ssrf", ["OWASP-CS-SSRF", "CWE-918"],
            "OWASP Cheat Sheet: Server-Side Request Forgery Prevention (SSRF 방어 가이드)",
            "애플리케이션 계층 도메인 화이트리스트와 네트워크 계층 사설·메타데이터 IP 차단의 심층 방어 지침.",
            "URL 파서 불일치, DNS Rebinding, 리다이렉트 추적, 클라우드 메타데이터(169.254.169.254) 미차단.",
            "내부 관리 서비스 조회, 클라우드 IAM 임시 자격증명 탈취, 내부망 정찰.",
            ["사전 등록된 파트너 웹훅 ID만 서버 설정에서 조회해 호출하는 구조는 안전한 설계임."],
            ["허용 스킴(https) 및 도메인 화이트리스트", "해석된 IP의 loopback/private/link-local 차단", "IMDSv2 강제 및 리다이렉트 비활성화"],
            ["외부 요청 전용 격리 프록시 도입 및 연결 직전 최종 IP 대역 재검증"],
            ["cheat sheet", "ssrf", "imds", "dns rebinding", "egress", "서버측요청위조", "메타데이터"],
        ),
        (
            "owasp_cs_jwt", ["OWASP-CS-JWT", "CWE-347", "CWE-287", "CWE-613"],
            "OWASP Cheat Sheet: JSON Web Token Security (JWT 보안 검증 가이드)",
            "서명 알고리즘 화이트리스트 강제, alg:none 및 RS256↔HS256 키 혼동 차단, 만료(exp) 및 민감 페이로드 금지 지침.",
            "토큰 헤더의 alg 값을 그대로 신뢰해 검증하거나 exp/iss/aud 검증을 생략하고 페이로드에 비밀번호 해시·내부 비밀을 저장함.",
            "임의 토큰 위조, 만료 세션 영구 사용, 타인 권한 사칭, Base64 디코딩으로 민감 정보 노출.",
            ["JWT 페이로드에 공개 가능한 사용자 식별자(sub)와 짧은 만료시각(exp)만 담는 것은 정상 사용임."],
            ["서버 측 허용 알고리즘 고정(alg:none 거부)", "exp/nbf/iss/aud 필수 검증 및 짧은 수명+리프레시 로테이션", "민감정보 페이로드 미저장"],
            ["검증 라이브러리에 algorithms=['RS256'] 등 단일 허용 목록을 명시하고 비밀번호 해시 등 민감 클레임 제거"],
            ["cheat sheet", "jwt", "json web token", "alg none", "signature", "exp", "토큰서명", "만료시간"],
        ),
        (
            "owasp_cs_csrf", ["OWASP-CS-CSRF", "CWE-352"],
            "OWASP Cheat Sheet: Cross-Site Request Forgery Prevention (CSRF 방어 가이드)",
            "Synchronizer Token, SameSite 쿠키, Origin/Referer 헤더 검증, 사용자 정의 헤더 기반 CSRF 방어 지침.",
            "브라우저가 자동 첨부하는 세션 쿠키만으로 상태 변경(POST/PUT/DELETE)을 인증하고 교차 출처 요청을 구분하지 않음.",
            "피해자가 악성 페이지를 방문할 때 비밀번호·이메일 변경, 송금, 권한 변경 등 비인가 상태 변경 발생.",
            ["브라우저가 자동 전송하지 않는 Authorization: Bearer 헤더 기반 SPA API는 쿠키 기반 CSRF에 직접 노출되지 않음."],
            ["상태 변경 요청에 예측 불가능한 CSRF 토큰 검증", "세션 쿠키 SameSite=Lax 또는 Strict 설정", "GET 메서드의 상태 변경 금지"],
            ["프레임워크 내장 CSRF 미들웨어 활성화 및 쿠키 SameSite 속성·Origin 헤더 검증 병행"],
            ["cheat sheet", "csrf", "samesite", "synchronizer token", "교차사이트요청위조", "상태변경"],
        ),
        (
            "owasp_cs_file_upload", ["OWASP-CS-UPLOAD", "CWE-434", "CWE-22"],
            "OWASP Cheat Sheet: File Upload Security (안전한 파일 업로드 보안 가이드)",
            "확장자 화이트리스트, 실제 파일 매직바이트/콘텐츠 재인코딩, 난수 파일명, 비실행 스토리지 분리 지침.",
            "이중 확장자나 MIME 타입 스푸핑을 허용하고 업로드 디렉터리에서 서버 스크립트 실행을 차단하지 않음.",
            "임의 스크립트 실행(RCE), 저장형 XSS, 디스크 고갈(DoS), 경로 조작 덮어쓰기.",
            ["프로필 이미지를 서버에서 픽셀 재인코딩 후 S3/별도 도메인에 저장하는 것은 모범 구현임."],
            ["확장자 화이트리스트 + 실제 포맷 파싱 검증", "무작위 파일명 부여 및 웹 루트 외부 비실행 저장", "파일 크기·개수 상한"],
            ["업로드 경로 실행 권한 제거, 별도 정적 도메인 서빙, 이미지 재인코딩 및 안티멀웨어 스캔 파이프라인 적용"],
            ["cheat sheet", "file upload", "extension", "mime", "magic bytes", "파일업로드", "확장자검증"],
        ),
        (
            "owasp_cs_deserialization", ["OWASP-CS-DESER", "CWE-502"],
            "OWASP Cheat Sheet: Deserialization Security (안전하지 않은 역직렬화 방어 가이드)",
            "신뢰 경계 외부 데이터에 네이티브 직렬화 금지, 무결성 서명(HMAC), 허용 클래스 화이트리스트 지침.",
            "쿠키·API 본문·메시지 큐의 외부 입력을 pickle, yaml.load, Java ObjectInputStream 등으로 그대로 역직렬화함.",
            "가젯 체인을 통한 원격 코드 실행(RCE), 인증 객체 위조, 서비스 거부.",
            ["json.loads 또는 yaml.safe_load로 단순 데이터 타입만 파싱하는 것은 안전함."],
            ["네이티브 직렬화 대신 JSON+스키마 검증 사용", "불가피 시 HMAC 서명 선검증 및 엄격한 클래스 화이트리스트"],
            ["pickle/unsafe yaml/ObjectInputStream 호출을 JSON/Protobuf 스키마 파서로 교체"],
            ["cheat sheet", "deserialization", "pickle", "yaml", "gadget", "역직렬화", "직렬화보안"],
        ),
        (
            "owasp_cs_session", ["OWASP-CS-SESSION", "CWE-384", "CWE-613", "CWE-614"],
            "OWASP Cheat Sheet: Session Management (세션 생명주기 및 쿠키 속성 보안 가이드)",
            "고엔트로피 세션 ID, 인증 상태 변화 시 재발급, 유휴/절대 만료, Secure/HttpOnly/SameSite 쿠키 강제 지침.",
            "URL 쿼리에 세션 ID 노출, 로그인 후 기존 세션 유지(세션 고정), 로그아웃 후 서버 세션 미폐기.",
            "세션 고정 공격, 참조자/로그를 통한 세션 ID 유출, 탈취 세션의 무기한 재사용.",
            ["CSRF 방지용 비민감 쿠키는 JS 읽기가 필요해 HttpOnly가 제외될 수 있으나 인증 세션 쿠키는 HttpOnly 필수임."],
            ["세션 ID 최소 128비트 CSPRNG", "로그인/권한 상승 시 세션 ID 재발급", "HttpOnly·Secure·SameSite 및 서버 측 즉시 폐기"],
            ["URL 기반 세션 전달 제거, 쿠키 보안 플래그 기본 활성화, 유휴/절대 타임아웃 강제"],
            ["cheat sheet", "session", "session fixation", "httponly", "secure", "세션고정", "쿠키플래그"],
        ),
        (
            "owasp_cs_password", ["OWASP-CS-PASSWORD", "CWE-916", "CWE-328"],
            "OWASP Cheat Sheet: Password Storage (비밀번호 안전 저장 가이드)",
            "Argon2id 우선 권장, scrypt/bcrypt/PBKDF2 대안, 고유 솔트 및 메모리 경화 파라미터 적용 지침.",
            "빠른 범용 해시(MD5, SHA-1, 단순 SHA-256) 또는 솔트 없는 해시로 비밀번호를 저장함.",
            "DB 유출 시 GPU 기반 오프라인 고속 크래킹으로 대다수 사용자 비밀번호 복원.",
            ["파일 무결성 검증(SHA-256)은 비밀번호 저장이 아니므로 정상 용도임."],
            ["비밀번호 저장에 Argon2id(최소 19MiB+) 또는 bcrypt/scrypt 적용", "사용자별 고유 랜덤 솔트 자동 생성"],
            ["구형 해시 사용 계정은 로그인 시 Argon2id로 점진적 재해싱 마이그레이션 적용"],
            ["cheat sheet", "password storage", "argon2id", "bcrypt", "scrypt", "salt", "비밀번호저장", "해시"],
        ),
        (
            "owasp_cs_error_handling", ["OWASP-CS-ERROR", "CWE-209", "CWE-755"],
            "OWASP Cheat Sheet: Error Handling (안전한 오류 처리 및 정보 유출 방지 가이드)",
            "전역 예외 처리, 클라이언트 일반 오류 메시지 반환, fail-closed 동작 및 요청 상관 ID 연계 지침.",
            "예외 발생 시 스택 트레이스·SQL 문·파일 경로·프레임워크 버전을 HTTP 응답 본문에 그대로 출력함.",
            "내부 아키텍처·취약 라이브러리 버전·DB 구조 노출로 후속 표적 공격 용이화.",
            ["400 Bad Request에서 사용자 입력 형식 안내(예: 이메일 형식 오류)만 제공하는 것은 정상 UX임."],
            ["운영 환경 전역 예외 필터에서 스택 트레이스 제거", "오류 시 기본 거부(Fail-closed) 유지 및 요청 ID로 서버 로그 연계"],
            ["프로덕션 모드 debug=False 강제 및 커스텀 오류 응답 미들웨어 적용"],
            ["cheat sheet", "error handling", "stack trace", "fail closed", "오류처리", "스택트레이스", "예외처리"],
        ),
        (
            "owasp_cs_logging", ["OWASP-CS-LOGGING", "CWE-778", "CWE-117", "CWE-532"],
            "OWASP Cheat Sheet: Logging & Audit Integrity (보안 감사 로깅 및 로그 인젝션 방지 가이드)",
            "인증·인가·관리 행위 구조화 로깅, 개행/제어문자 이스케이프(로그 인젝션 방지), 민감정보 마스킹 지침.",
            "인가 거부·권한 변경이 기록되지 않거나 원시 사용자 입력을 정제 없이 로그에 출력하고 토큰을 평문 기록함.",
            "침해 탐지 실패, 로그 위조(CRLF), 로그 저장소 열람 시 자격증명 2차 유출.",
            ["대용량 헬스체크 요청을 샘플링하거나 별도 접근 로그로 분리하는 것은 정상 운영 최적화임."],
            ["구조화 JSON 감사 로그에 timestamp/request_id/actor/action/resource/decision 기록", "Authorization/Cookie/비밀번호 자동 마스킹"],
            ["중앙 감사 로거 미들웨어 도입 및 불변 중앙 로그 저장소 전송"],
            ["cheat sheet", "logging", "audit log", "log injection", "masking", "감사로그", "민감정보마스킹"],
        ),
    ]
    for tup in owasp_cs:
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category="owasp_cheatsheet", canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source="VSAI Internal Summary (References OWASP Cheat Sheet Series)",
                version="UNKNOWN",
                license_name="VSAI Internal Summary (Source Ref: CC BY-SA 4.0)",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                collected_at_utc="UNKNOWN",
            )
        )

    # 4. OWASP WSTG (v4.2 비실행형 보안 검증 요구사항) — 10건
    owasp_wstg = [
        (
            "owasp_wstg_athz_04_idor", ["WSTG-ATHZ-04", "CWE-639"],
            "OWASP WSTG-ATHZ-04: Testing for Insecure Direct Object References (IDOR 검증 요구사항)",
            "동일 권한의 두 정상 테스트 계정(A, B)과 익명 세션을 대조해 타인 소유 객체 접근 통제를 검증하는 절차.",
            "객체 식별자 변경 시 서버가 소유권·정책 범위를 확인하지 않아 타 사용자 데이터가 반환됨.",
            "개인 데이터·주문·문서 무단 열람 및 수정.",
            ["공유 공지나 팀 공용 문서는 정책 문서상 양 계정 모두 200 반환이 정상 동작이므로 소유권·정책 대조가 필수임."],
            ["다중 역할(익명/소유자/비소유자) 응답 및 자원 식별자 비교", "기대 정책과 실제 반환 자원 대조"],
            ["모든 객체 엔드포인트에 소유자·권한 정책 검증 강제 및 접근통제 회귀 테스트 추가"],
            ["wstg", "wstg-athz-04", "idor", "bola", "multi-role", "권한비교", "수평권한상승"],
        ),
        (
            "owasp_wstg_athz_02_bypass", ["WSTG-ATHZ-02", "WSTG-ATHZ-03", "CWE-862", "CWE-285"],
            "OWASP WSTG-ATHZ-02/03: Testing for Bypassing Authorization & Privilege Escalation (인가 우회·수직 권한 상승 검증)",
            "일반 사용자 또는 비인증 세션으로 관리자 기능·내부 API·다른 HTTP 메서드 접근 시 서버 인가 강제 여부 검증.",
            "프론트엔드 메뉴만 숨기고 백엔드 관리자 API나 특정 HTTP 메서드에 역할 검사를 누락함.",
            "일반 사용자의 관리자 기능 실행, 정책 변경, 타 계정 권한 조작.",
            ["관리자 경로가 비인증 요청에 HTTP 200으로 로그인 화면 HTML을 반환하는 것은 즉시 취약점이 아니라 실제 보호 데이터 반환 여부를 확인해야 함."],
            ["모든 HTTP 메서드와 경로 변형에 서버 측 역할 기반 접근통제 일관 적용"],
            ["라우터/미들웨어 수준의 선언적 역할 검사 및 기본 거부 정책 강제"],
            ["wstg", "wstg-athz-02", "privilege escalation", "admin", "수직권한상승", "인가우회"],
        ),
        (
            "owasp_wstg_athn_04_jwt_auth", ["WSTG-ATHN-04", "WSTG-SESS-10", "CWE-287", "CWE-347"],
            "OWASP WSTG-ATHN-04 / SESS-10: Testing Authentication Bypass & JWT Verification (인증 우회 및 JWT 검증 요구사항)",
            "인증 토큰의 서명 알고리즘, 만료 시간(exp), 권한 클레임 신뢰 경계 및 미인증 경로 우회 여부 검증.",
            "JWT 서명 미검증, alg:none 수용, 만료 토큰 허용 또는 헤더 스푸핑으로 인증 상태 우회.",
            "유효한 자격증명 없이 보호된 API·계정 세션 획득.",
            ["로그인·회원가입·공개 카탈로그 경로는 의도적으로 비인증 접근이 허용됨."],
            ["모든 보호 경로에 일관된 인증 미들웨어 강제", "JWT 서명·알고리즘·만료 클레임 엄격 검증"],
            ["중앙 인증 게이트웨이에서 토큰 검증을 강제하고 비표준 우회 헤더 신뢰 제거"],
            ["wstg", "wstg-athn-04", "wstg-sess-10", "jwt", "auth bypass", "인증우회", "토큰검증"],
        ),
        (
            "owasp_wstg_sess_02_05", ["WSTG-SESS-02", "WSTG-SESS-05", "CWE-614", "CWE-1004", "CWE-352"],
            "OWASP WSTG-SESS-02/05: Testing Cookies Attributes & CSRF (쿠키 보안 속성 및 CSRF 검증 요구사항)",
            "Set-Cookie 헤더의 Secure·HttpOnly·SameSite 속성 및 상태 변경 폼·API의 CSRF 방어 메커니즘 검증.",
            "인증 쿠키에 보안 플래그가 누락되거나 상태 변경 요청이 교차 출처 자동 전송 쿠키만으로 처리됨.",
            "세션 쿠키 탈취 및 사용자 의도와 무관한 계정·설정 변경.",
            ["비민감 UI 언어·테마 쿠키는 HttpOnly가 불필요하며 인증 쿠키와 구분해 평가해야 함."],
            ["인증 쿠키 HttpOnly/Secure/SameSite 필수 적용", "상태 변경 요청 CSRF 토큰 검증"],
            ["세션 설정에서 쿠키 보안 속성 일괄 강제 및 CSRF 방어 미들웨어 활성화"],
            ["wstg", "wstg-sess-02", "wstg-sess-05", "cookie", "csrf", "쿠키속성", "교차사이트요청위조"],
        ),
        (
            "owasp_wstg_inpv_05_sqli", ["WSTG-INPV-05", "CWE-89"],
            "OWASP WSTG-INPV-05: Testing for SQL Injection Verification Requirements (SQL 인젝션 검증 요구사항)",
            "입력 파라미터가 SQL 구문 구조에 영향을 주는지 및 데이터베이스 오류 노출·바인딩 적용 여부를 검증하는 요구사항.",
            "동적 쿼리 문자열 조립과 데이터베이스 오류 메시지 노출이 결합되어 입력이 쿼리 로직을 변경함.",
            "비인가 데이터 조회, 인증 우회, 데이터베이스 무결성 훼손.",
            ["입력 유효성 검사에 따른 정상 400 오류나 정적 검색 결과 없음은 SQL 인젝션 증거가 아님."],
            ["모든 쿼리에 Prepared Statement 적용", "데이터베이스 예외의 외부 응답 차단"],
            ["ORM/바인드 파라미터 전환 및 입력 스키마 엄격 검증"],
            ["wstg", "wstg-inpv-05", "sqli", "database", "sql인젝션", "쿼리검증"],
        ),
        (
            "owasp_wstg_inpv_01_02_xss", ["WSTG-INPV-01", "WSTG-INPV-02", "CWE-79"],
            "OWASP WSTG-INPV-01/02: Testing for Reflected & Stored XSS Verification Requirements (XSS 검증 요구사항)",
            "사용자 입력이 응답 HTML·DOM·속성 컨텍스트에 반사·저장될 때 안전한 출력 인코딩 및 CSP 적용 여부 검증.",
            "출력 인코딩 누락, 안전하지 않은 DOM 싱크 사용, 관대한 Content-Security-Policy 설정.",
            "클라이언트 측 악성 스크립트 실행 및 사용자 세션·권한 악용.",
            ["응답이 application/json이고 X-Content-Type-Options: nosniff가 적용된 경우 HTML XSS로 직결되지 않음."],
            ["컨텍스트별 출력 인코딩 강제", "X-Content-Type-Options: nosniff 및 엄격한 CSP 헤더 적용"],
            ["비이스케이프 출력 제거, 안전 DOM API 전환, CSP nonce 정책 배포"],
            ["wstg", "wstg-inpv-01", "wstg-inpv-02", "xss", "csp", "출력인코딩"],
        ),
        (
            "owasp_wstg_inpv_18_ssti", ["WSTG-INPV-18", "CWE-1336"],
            "OWASP WSTG-INPV-18: Testing for Server-Side Template Injection (SSTI 검증 요구사항)",
            "사용자 입력이 템플릿 데이터 바인딩이 아닌 템플릿 소스 자체로 컴파일되는지 검증하는 요구사항.",
            "Jinja2/Twig/Freemarker 등 서버 템플릿 엔진에 사용자 문자열을 직접 렌더링 소스로 전달함.",
            "서버 측 임의 표현식 평가, 환경 변수·비밀키 노출, 원격 코드 실행.",
            ["템플릿 파일은 정적으로 고정되고 사용자 입력은 컨텍스트 변수로만 전달되는 경우 안전함."],
            ["사용자 입력을 템플릿 소스로 직접 컴파일 금지", "불가피 시 로직 없는 템플릿(Mustache 등) 또는 격리 샌드박스 적용"],
            ["동적 템플릿 문자열 조합을 정적 템플릿 + 데이터 바인딩으로 리팩터링"],
            ["wstg", "wstg-inpv-18", "ssti", "template injection", "템플릿인젝션", "jinja2"],
        ),
        (
            "owasp_wstg_inpv_19_ssrf", ["WSTG-INPV-19", "CWE-918"],
            "OWASP WSTG-INPV-19: Testing for Server-Side Request Forgery (SSRF 검증 요구사항)",
            "URL/웹훅/이미지 가져오기 기능에서 내부 IP·루프백·클라우드 메타데이터 접근 차단 및 허용목록 검증.",
            "서버 측 HTTP 클라이언트가 사용자 지정 URL의 스킴·최종 해석 IP·리다이렉트를 검증하지 않음.",
            "내부 서비스 노출, 클라우드 메타데이터 자격증명 탈취.",
            ["클라이언트 브라우저가 직접 외부 URL을 불러오는 단순 링크는 서버 측 SSRF가 아님."],
            ["허용 도메인 화이트리스트 + 사설/메타데이터 IP 대역 차단 + 리다이렉트 제한"],
            ["URL 직접 입력을 사전 승인된 식별자 선택 방식으로 변경하고 이그레스 프록시 강제"],
            ["wstg", "wstg-inpv-19", "ssrf", "webhook", "url", "서버측요청위조"],
        ),
        (
            "owasp_wstg_conf_07_08", ["WSTG-CONF-07", "WSTG-CONF-08", "WSTG-CLNT-07", "CWE-942", "CWE-749"],
            "OWASP WSTG-CONF-07/08 & CLNT-07: Testing HTTP Methods, HSTS & CORS (HTTP 메서드·보안 헤더·CORS 검증)",
            "OPTIONS/TRACE 등 불필요 메서드 허용 여부, HSTS/CSP 보안 헤더 누락, CORS Origin 반사+Credentials 조합 검증.",
            "웹 서버 기본 설정 방치 또는 요청 Origin 헤더를 검증 없이 Access-Control-Allow-Origin에 복사하고 Credentials를 true로 설정.",
            "교차 출처 인증 API 데이터 탈취, 보안 헤더 부재로 인한 다운그레이드·클릭재킹.",
            ["단순 CORS preflight OPTIONS 200 응답 자체는 정상 SPA API 동작이며 실제 위험 메서드와 Credentials 반사를 구분해야 함."],
            ["허용 Origin 화이트리스트 검증", "TRACE/불필요 메서드 비활성화", "필수 보안 응답 헤더 적용"],
            ["CORS 설정에서 동적 Origin 반사 제거 및 리버스 프록시 보안 헤더 일괄 적용"],
            ["wstg", "wstg-conf-07", "wstg-clnt-07", "cors", "options", "hsts", "보안헤더"],
        ),
        (
            "owasp_wstg_clnt_04_redirect", ["WSTG-CLNT-04", "CWE-601"],
            "OWASP WSTG-CLNT-04: Testing for Client-Side URL Redirect (오픈 리다이렉트 검증 요구사항)",
            "로그인 후 복귀 경로(next/redirect_uri/returnUrl) 파라미터가 외부 비신뢰 도메인으로 리다이렉트되는지 검증.",
            "리다이렉트 대상 URL의 호스트·스킴을 검증하지 않고 상대 경로와 절대 외부 URL을 구분하지 않음.",
            "신뢰 도메인을 악용한 피싱 유도 및 OAuth 인가 코드·토큰 탈취 연쇄.",
            ["동일 출처 내부 상대 경로(/dashboard 등)로만 이동하는 복귀 리다이렉트는 정상 기능임."],
            ["상대 경로 화이트리스트 또는 고정 허용 도메인 목록 검증", "프로토콜 상대 URL(//evil) 차단"],
            ["리다이렉트 대상을 사전 정의된 내부 경로 키로 매핑하거나 호스트 일치 검증 후 이동"],
            ["wstg", "wstg-clnt-04", "open redirect", "redirect_uri", "oauth", "오픈리다이렉트", "리다이렉트"],
        ),
    ]
    for tup in owasp_wstg:
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category="owasp_wstg", canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source="VSAI Internal Summary (References OWASP WSTG v4.2)",
                version="summary-ref-OWASP-WSTG-v4.2",
                license_name="VSAI Internal Summary (Source Ref: CC BY-SA 4.0)",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                collected_at_utc="UNKNOWN",
            )
        )

    # 5. CVE / NVD 구조화 웹 취약점 요약 — 6건
    nvd_digests = [
        (
            "nvd_cve_2021_44228_log4j", ["CVE-2021-44228", "CWE-502", "CWE-917", "CWE-20"],
            "NVD CVE-2021-44228: Apache Log4j2 JNDI Message Lookup Injection (비실행형 원인·수정 요약)",
            "신뢰할 수 없는 로그 문자열 내 JNDI 룩업 표현식이 로깅 단계에서 평가되어 원격 클래스 로딩을 유발한 취약점.",
            "로그 메시지의 사용자 제어 문자열에 대해 메시지 룩업 치환과 원격 JNDI 프로토콜이 기본 활성화되어 있었음.",
            "원격 코드 실행 및 민감 환경 변수 유출.",
            ["Log4j 2.17.1+ 이상 버전 또는 JndiLookup 클래스 제거 및 룩업 비활성화 상태는 영향 받지 않음."],
            ["로그 입력의 표현식 평가 금지", "의존성 SBOM 관리 및 긴급 패치 적용"],
            ["Apache Log4j2를 2.17.1 이상 보안 패치 버전으로 업그레이드하고 아웃바운드 이그레스 제한"],
            ["nvd", "cve-2021-44228", "log4j", "jndi", "logging", "rce", "로그", "공급망"],
        ),
        (
            "nvd_cve_2022_22965_spring4shell", ["CVE-2022-22965", "CWE-94", "CWE-915"],
            "NVD CVE-2022-22965: Spring Framework ClassLoader Data Binding (비실행형 원인·수정 요약)",
            "JDK 9+ 환경의 Spring MVC 데이터 바인딩에서 허용 필드 제한 없이 중첩 객체 속성에 접근 가능했던 취약점.",
            "요청 파라미터 자동 바인딩(Mass Assignment) 시 class.module.classLoader 경로 차단이 누락됨.",
            "특정 WAR 배포 환경에서 서버 설정 조작 및 원격 코드 실행 가능.",
            ["표준 실행형 JAR 배포나 명시적 DTO 허용 필드(WebDataBinder allowedFields) 적용 시 영향 조건이 다름."],
            ["요청 바인딩 허용 필드 화이트리스트(DTO 분리)", "프레임워크 보안 패치 유지"],
            ["Spring Framework 5.3.18+/5.2.20+ 업그레이드 및 컨트롤러 입력 DTO 분리"],
            ["nvd", "cve-2022-22965", "spring", "data binding", "mass assignment", "스프링", "바인딩"],
        ),
        (
            "nvd_cve_jwt_alg_confusion", ["CVE-2015-9235", "CVE-2022-23529", "CWE-347"],
            "NVD JWT Verification Weakness Digest: Signature Algorithm Confusion & Key Trust (비실행형 요약)",
            "JWT 검증 라이브러리에서 헤더 alg 신뢰 또는 비신뢰 키 객체 전달로 서명 검증이 우회되는 대표 패턴.",
            "비대칭 공개키를 대칭 HMAC 비밀키로 오용하거나 허용 알고리즘 목록을 고정하지 않고 검증 호출.",
            "인증 토큰 위조 및 타 사용자 권한 사칭.",
            ["검증 함수에 허용 알고리즘을 명시 고정하고 신뢰된 JWKS 키 ID만 허용하면 안전함."],
            ["허용 알고리즘 명시 화이트리스트", "키 타입과 알고리즘 일치 검증", "최신 JWT 라이브러리 유지"],
            ["jsonwebtoken 등 라이브러리를 최신 보안 패치 버전으로 갱신하고 verify 옵션에 algorithms 명시"],
            ["nvd", "jwt", "cve-2015-9235", "cve-2022-23529", "algorithm confusion", "서명우회", "토큰"],
        ),
        (
            "nvd_cve_path_normalization_proxy", ["CVE-2021-41773", "CWE-22"],
            "NVD CVE-2021-41773: Web Server Path Normalization Traversal (비실행형 원인·수정 요약)",
            "웹 서버 URL 경로 정규화 단계에서 인코딩된 상위 디렉터리 세그먼트를 잘못 처리해 문서 루트 밖 접근을 허용한 사례.",
            "디코딩 순서와 접근통제 경로 매칭 순서 불일치로 문서 루트 외부 파일 매핑이 차단되지 않음.",
            "웹 루트 외부 설정·소스 파일 노출 및 CGI 활성화 시 실행 위험.",
            ["기본 Require all denied 설정과 패치된 웹 서버 버전에서는 외부 경로 접근이 차단됨."],
            ["단일 정규화 후 기준 디렉터리 접두사 검증", "웹 서버 최신 보안 패치 및 최소 파일 시스템 권한"],
            ["Apache HTTP Server 패치 버전 적용 및 루트 밖 디렉터리 접근 거부 정책 강제"],
            ["nvd", "cve-2021-41773", "path traversal", "normalization", "경로탐색", "정규화"],
        ),
        (
            "nvd_cve_oauth_redirect_chain", ["CWE-601", "CWE-346", "OWASP-A01:2021"],
            "NVD OAuth2 Redirect URI Validation Weakness Digest (비실행형 원인·수정 요약)",
            "OAuth2/OIDC 인가 서버의 redirect_uri 부분 일치(접두사/정규식 오류) 검증으로 인가 코드가 외부로 유출되는 패턴.",
            "redirect_uri를 정확 일치(exact match)가 아닌 부분 문자열이나 느슨한 와일드카드로 비교함.",
            "인가 코드·액세스 토큰 탈취를 통한 계정 탈취.",
            ["사전 등록된 정확한 redirect_uri와 PKCE를 함께 강제하는 OAuth 클라이언트는 안전함."],
            ["redirect_uri 정확 일치 검증", "PKCE(S256) 및 state 파라미터 강제"],
            ["인가 서버 설정에서 와일드카드 리다이렉트 제거 및 정확 URL 등록 강제"],
            ["nvd", "oauth", "redirect_uri", "open redirect", "pkce", "오픈리다이렉트", "인가코드"],
        ),
        (
            "nvd_cve_api_bola_pattern", ["CWE-639", "OWASP-API1:2023"],
            "NVD / OWASP API1:2023 Broken Object Level Authorization (BOLA) Pattern Digest (비실행형 요약)",
            "REST·GraphQL API에서 리소스 ID 기반 조회·수정 엔드포인트의 객체 소유권 검증 누락으로 발생하는 최다 API 취약점.",
            "인증 토큰 검증만 수행하고 해당 사용자가 요청 대상 객체(주문·계좌·문서)에 대한 권한이 있는지 검사하지 않음.",
            "대량 고객 데이터 무단 열람, 타인 계정 데이터 변조 및 삭제.",
            ["공용 참조 카탈로그나 명시적 팀 공유 자원은 정상 공유 설계이므로 정책 명세와 대조해 구분해야 함."],
            ["객체 단위 인가 정책 강제", "예측 불가능한 식별자 보조 적용(단, 인가 대체 불가)", "비정상 대량 조회 모니터링"],
            ["모든 리소스 핸들러에 소유권·테넌트 검증 데코레이터/미들웨어 의무 적용"],
            ["nvd", "api1", "bola", "idor", "rest", "graphql", "객체권한", "api취약점"],
        ),
    ]
    for tup in nvd_digests:
        has_cve_id = any(CVE_ID_RE.search(cid) for cid in tup[1])
        # 실제 CVE 식별자가 없는 유형 요약 2건은 nvd_cve로 오분류하지 않고 public_analysis_digest(내부 작성 유형 요약)로 분리
        cat_nvd: KnowledgeCategory = "nvd_cve" if has_cve_id else "public_analysis_digest"
        src_nvd = (
            "VSAI Internal Summary (References NVD CVE Records)"
            if has_cve_id
            else "VSAI Internal Summary (Vulnerability Pattern Digest, No Specific CVE ID)"
        )
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category=cat_nvd, canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source=src_nvd,
                version="UNKNOWN",
                license_name="VSAI Internal Summary (Verbatim External License UNKNOWN)",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                collected_at_utc="UNKNOWN",
            )
        )

    # 6. 제조사 및 프레임워크 공식 보안 권고문 — 8건
    vendor_advisories = [
        (
            "vendor_adv_spring_security", ["CWE-862", "CWE-352", "CWE-639"],
            "Spring Security Official Guidance: Method Authorization & CSRF Protection (공식 보안 권고)",
            "Spring Security의 선언적 메서드 인가(@PreAuthorize), 기본 거부 필터 체인, CSRF 및 보안 헤더 설정 권고.",
            "permitAll 광범위 적용, CSRF 무분별 비활성화, 메서드 수준 객체 소유권 검증 누락.",
            "인증 우회, 수평·수직 권한 상승, 교차 사이트 요청 위조.",
            ["순수 무상태 JWT Bearer API에서는 쿠키 세션을 사용하지 않는 경우에 한해 CSRF 구성을 달리 적용함."],
            ["SecurityFilterChain 기본 authenticated/deny 설정", "@PreAuthorize로 객체 소유권 검증"],
            ["명시적 경로 인가 규칙과 메서드 보안 활성화, 기본 보안 헤더 유지"],
            ["spring", "spring security", "preauthorize", "csrf", "authorization", "스프링보안"],
        ),
        (
            "vendor_adv_django_security", ["CWE-89", "CWE-79", "CWE-352", "CWE-16"],
            "Django Official Security Guidance: ORM Binding, CSRF, DEBUG=False & SECURE_* Settings",
            "Django 운영 배포 시 DEBUG=False, ALLOWED_HOSTS, ORM 안전 쿼리, CSRF 미들웨어, 쿠키 보안 플래그 권고.",
            "운영 환경 DEBUG=True 잔존(상세 스택 트레이스·설정 노출), raw SQL 문자열 조합, mark_safe 남용.",
            "비밀키·환경변수·스택 트레이스 노출, SQL 인젝션, XSS.",
            ["로컬 개발 서버의 DEBUG=True는 개발용이며 운영 배포 체크리스트(manage.py check --deploy)로 분리함."],
            ["DEBUG=False 및 ALLOWED_HOSTS 명시", "SECURE_HSTS_SECONDS/SESSION_COOKIE_SECURE/CSRF_COOKIE_HTTPONLY 적용"],
            ["manage.py check --deploy 검증을 CI에 통합하고 raw SQL 대신 ORM 파라미터 바인딩 사용"],
            ["django", "debug", "orm", "csrf", "allowed_hosts", "장고보안"],
        ),
        (
            "vendor_adv_fastapi_starlette", ["CWE-942", "CWE-639", "CWE-287", "CWE-20"],
            "FastAPI / Starlette Official Security Guidance: Dependency Authz, Pydantic DTO & CORS",
            "FastAPI Depends 기반 인증·인가 주입, Pydantic 요청/응답 모델 분리(response_model), 안전한 CORSMiddleware 설정 권고.",
            "CORSMiddleware에서 allow_credentials=True와 광범위 origin 정규식 병용, response_model 미지정으로 DB 모델 민감 필드 반환.",
            "교차 출처 인증 정보 유출, 비밀번호 해시 노출, 객체 인가 누락.",
            ["response_model로 공개 필드만 직렬화하고 Depends에서 소유권을 확인하는 라우터는 안전함."],
            ["명시적 response_model로 과다 데이터 노출 차단", "CORSMiddleware allow_origins 정적 화이트리스트 고정"],
            ["권한 의존성(Depends)에 리소스 소유권 검증 통합 및 응답 스키마 분리"],
            ["fastapi", "starlette", "pydantic", "cors", "depends", "패스트api"],
        ),
        (
            "vendor_adv_express_node", ["CWE-693", "CWE-16", "CWE-942", "CWE-1321"],
            "Express.js Official Security Best Practices: Helmet Headers, Cookie Flags & Prototype Pollution Defense",
            "Express 운영 시 helmet 보안 헤더, x-powered-by 제거, express-session 쿠키 보안, 입력 스키마 검증 권고.",
            "기본 x-powered-by 노출, 에러 핸들러 스택 트레이스 출력, 신뢰 없는 JSON 병합으로 프로토타입 오염 발생.",
            "프레임워크 정보 노출, 클릭재킹/XSS 완화 부재, 프로토타입 오염을 통한 권한·로직 우회.",
            ["NODE_ENV=production 설정과 helmet() 미들웨어 기본 적용 시 표준 보안 헤더가 활성화됨."],
            ["helmet 미들웨어 및 app.disable('x-powered-by')", "NODE_ENV=production 및 쿠키 httpOnly/secure/sameSite", "Object.prototype 키 차단"],
            ["입력 검증 스키마(Zod/Joi) 도입 및 전역 오류 핸들러에서 내부 스택 제거"],
            ["express", "nodejs", "helmet", "prototype pollution", "cookie", "익스프레스"],
        ),
        (
            "vendor_adv_nextjs_react", ["CWE-79", "CWE-639", "CWE-918", "CWE-200"],
            "Next.js / React Official Security Guidance: Server Actions Authz, SSR Data Isolation & XSS Prevention",
            "React 기본 이스케이프 유지, Next.js Server Actions 및 API Routes의 서버 측 인가 검증, 클라이언트로 비밀키 미전달 권고.",
            "NEXT_PUBLIC_ 접두사 오용으로 서버 비밀키 노출, dangerouslySetInnerHTML 비정제 삽입, Server Action 인가 검증 누락.",
            "클라이언트 번들 비밀키 유출, DOM XSS, 비인가 서버 액션 실행.",
            ["서버 컴포넌트에서만 비밀 환경변수를 읽고 클라이언트에 안전한 직렬화 DTO만 전달하면 정상 안전 구조임."],
            ["모든 Server Action·Route Handler 진입점에서 세션·권한 재검증", "dangerouslySetInnerHTML 사용 시 엄격한 새니타이저 적용"],
            ["데이터 접근 계층(DAL)에 인증·인가와 반환 필드 필터링을 중앙화"],
            ["nextjs", "react", "server actions", "xss", "dal", "넥스트js", "리액트"],
        ),
        (
            "vendor_adv_nginx_security", ["CWE-22", "CWE-942", "CWE-319", "CWE-693"],
            "Nginx Official Security Hardening: Alias Traversal, TLS, Security Headers & Rate Limiting",
            "Nginx location/alias 슬래시 일치 검증, server_tokens off, 최신 TLS/HSTS, limit_req 적용 권고.",
            "location /static과 alias /var/www/static/의 끝 슬래시 불일치로 상위 디렉터리 파일 탐색(off-by-slash) 발생.",
            "상위 디렉터리 설정·소스 파일 유출, 서비스 버전 노출, 무차별 요청 남용.",
            ["location과 alias 양쪽 끝 슬래시를 일치시키고 server_tokens off를 적용하면 안전함."],
            ["location/alias 경로 끝 슬래시 일관성 검증", "TLS 1.2+/1.3 및 보안 헤더 add_header always 적용", "limit_req 속도 제한"],
            ["Nginx 설정 정적 점검 도입 및 내부 전용 경로(location /internal) internal 지시자 보호"],
            ["nginx", "alias traversal", "off-by-slash", "tls", "headers", "엔진엑스"],
        ),
        (
            "vendor_adv_postgresql_security", ["CWE-89", "CWE-250", "CWE-284"],
            "PostgreSQL Official Security Guidance: Parameterized Queries, Least Privilege Roles & Row-Level Security",
            "애플리케이션 DB 계정의 최소 권한 분리, 바인드 파라미터 강제, 다중 테넌트 Row-Level Security(RLS) 활용 권고.",
            "웹 앱이 superuser 권한으로 연결하거나 동적 SQL에서 식별자·리터럴 분리를 지키지 않음.",
            "SQL 인젝션 발생 시 타 테넌트 데이터 전체 유출 및 DB 파일/명령 권한 악용.",
            ["애플리케이션 역할에 필요한 스키마의 SELECT/INSERT/UPDATE만 부여하고 RLS 정책을 적용하면 심층 방어가 강화됨."],
            ["DB 연결 계정 최소 권한(비-superuser)", "매개변수화 쿼리 + 필요 시 RLS 정책 활성화"],
            ["DDL/관리용 계정과 앱 런타임 계정을 분리하고 쿼리 파라미터 바인딩을 강제"],
            ["postgresql", "rls", "least privilege", "sqli", "포스트그레스", "최소권한"],
        ),
        (
            "vendor_adv_openssl_tls", ["CWE-327", "CWE-295", "CWE-319"],
            "OpenSSL / TLS Configuration Official Guidance: Modern Ciphers, Certificate Validation & HSTS",
            "TLS 1.2+/1.3 전용 구성, 취약 암호 스위트(RC4/3DES/EXPORT) 제거, 인증서 체인·호스트명 검증 강제 권고.",
            "구형 프로토콜(SSLv3/TLS 1.0/1.1) 허용 또는 TLS 인증서 검증 비활성화.",
            "다운그레이드 공격, 트래픽 복호화, 중간자 위조.",
            ["내부 사설 CA를 사용하는 경우 신뢰 루트 번들에 사설 CA를 명시 등록해 검증을 유지하는 것이 올바른 방법임."],
            ["TLS 1.2+/1.3 및 AEAD 암호 스위트만 허용", "클라이언트 인증서·호스트명 검증 상시 활성화"],
            ["리버스 프록시 및 런타임 OpenSSL을 지원 버전으로 유지하고 HSTS preload 검토"],
            ["openssl", "tls", "cipher", "hsts", "certificate", "암호스위트", "전송암호화"],
        ),
    ]
    for tup in vendor_advisories:
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category="vendor_advisory", canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source="VSAI Internal Summary (References Vendor/Framework Security Guidance)",
                version="UNKNOWN",
                license_name="UNKNOWN",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                collected_at_utc="UNKNOWN",
            )
        )

    # 7. 공개 분석 보고서 및 PoC의 비실행형 원인·영향·수정 요약 — 6건 (신뢰할 수 없는 원격 출처 표시 + 실행 페이로드 제거 검증)
    public_digests = [
        (
            "pub_digest_idor_multi_tenant", ["CWE-639", "OWASP-A01:2021"],
            "Public Analysis Digest: Multi-Tenant Invoice & Order IDOR Root Cause & Fix (비실행형 분석 요약)",
            "다중 테넌트 SaaS 주문·송장 API에서 숫자 ID 파라미터만 변경 시 타 고객 데이터가 노출되는 대표 사고 패턴 분석.",
            "인증 미들웨어는 로그인 여부만 확인하고, 서비스 계층의 주문 조회 쿼리에 tenant_id/owner_id 조건이 누락됨.",
            "타 고객의 배송지·연락처·결제 내역 대량 유출 및 개인정보 침해 사고.",
            ["관리자 감사 역할이나 명시적 공유 팀 워크스페이스에서 인가된 사용자가 팀 주문을 조회하는 경우는 정상 동작임."],
            ["모든 리소스 조회·변경에 테넌트/소유자 조건 강제", "동일 리소스 비소유자 접근 403 및 감사 로그 기록"],
            ["Repository 계층 쿼리에 (id, owner_id) 복합 조건을 강제하고 통합 권한 테스트 추가"],
            ["public analysis", "idor", "bola", "multi-tenant", "invoice", "order", "송장", "주문조회", "타인정보"],
        ),
        (
            "pub_digest_cors_cred_reflection", ["CWE-942", "OWASP-A05:2021"],
            "Public Analysis Digest: CORS Arbitrary Origin Reflection with Credentials (비실행형 분석 요약)",
            "인증 쿠키를 사용하는 API가 요청 Origin 헤더를 검증 없이 그대로 반사하며 Credentials를 허용한 사고 분석.",
            "개발 편의를 위해 정규식 접두사/부분 일치 오류나 동적 Origin 반사 코드를 운영에 그대로 배포함.",
            "사용자가 외부 악성 사이트를 열었을 때 브라우저가 인증 쿠키를 첨부해 민감 API 응답을 탈취당함.",
            ["인증 쿠키를 쓰지 않는 공개 읽기 API의 CORS 허용은 자격증명 유출 위험이 낮아 구분 평가해야 함."],
            ["Allow-Credentials: true 사용 시 정확한 신뢰 도메인 화이트리스트만 허용", "Vary: Origin 헤더 포함"],
            ["동적 Origin 반사를 정적 허용 도메인 세트 비교로 교체하고 회귀 테스트 추가"],
            ["public analysis", "cors", "credentials", "origin reflection", "교차출처", "인증쿠키"],
        ),
        (
            "pub_digest_ssrf_cloud_imds", ["CWE-918", "OWASP-A10:2021"],
            "Public Analysis Digest: Webhook/Preview SSRF to Cloud Metadata Service (비실행형 분석 요약)",
            "문서 미리보기·웹훅 검증 기능이 사용자 지정 URL을 검증 없이 서버에서 요청해 클라우드 메타데이터에 도달한 사례 분석.",
            "URL 스킴 검증과 DNS 해석 후 링크로컬(169.254.169.254)·사설 IP 대역 차단이 누락되었으며 IMDSv1이 활성화되어 있었음.",
            "클라우드 인스턴스 IAM 역할 임시 자격증명 탈취 및 스토리지·DB 연쇄 침해.",
            ["고정된 내부 이미지 변환 파이프라인이나 사전 등록된 외부 도메인만 조회하는 기능은 안전함."],
            ["IMDSv2 강제(홉 제한=1)", "아웃바운드 도메인 화이트리스트 + 해석 IP 사설 대역 차단 + 리다이렉트 차단"],
            ["전용 아웃바운드 프록시 경유 및 클라우드 인스턴스 메타데이터 v2 전환"],
            ["public analysis", "ssrf", "cloud metadata", "imds", "webhook", "클라우드메타데이터", "웹훅"],
        ),
        (
            "pub_digest_jwt_missing_verify", ["CWE-347", "CWE-287", "OWASP-A07:2021"],
            "Public Analysis Digest: JWT Decode Without Signature Verification & Missing Expiry (비실행형 분석 요약)",
            "인증 미들웨어에서 verify 대신 decode만 호출하거나 만료(exp) 클레임을 검사하지 않아 권한 위조가 발생한 사례 분석.",
            "JWT 파싱 라이브러리 API 오용(decode vs verify) 및 토큰 만료·폐기 정책 미구현.",
            "클라이언트가 역할 클레임(role)을 임의 변조해 관리자 권한 획득 또는 탈취 토큰 영구 사용.",
            ["클라이언트 UI 표시 목적으로만 만료 시각을 읽는 비보안 디코딩은 서버 측 서명 검증과 별개임."],
            ["서버 측 모든 인증 경계에서 서명·알고리즘·exp/iss/aud 검증 강제"],
            ["decode 호출을 엄격한 verify(algorithms=[...])로 교체하고 단위 테스트로 변조 토큰 거부 검증"],
            ["public analysis", "jwt", "decode", "signature", "exp", "토큰위조", "서명미검증"],
        ),
        (
            "pub_digest_upload_double_ext", ["CWE-434", "CWE-22", "OWASP-A04:2021"],
            "Public Analysis Digest: File Upload Filter Bypass & Stored Execution Risk (비실행형 분석 요약)",
            "파일 업로드에서 확장자 블랙리스트 또는 Content-Type 헤더만 검사해 위험 파일이 웹 접근 경로에 저장된 사례 분석.",
            "허용 목록 대신 블랙리스트를 사용하고 원본 파일명·경로를 그대로 웹 루트 하위에 저장함.",
            "악성 스크립트/SVG 업로드로 인한 저장형 XSS 또는 서버 측 코드 실행 위험.",
            ["이미지 파일의 매직바이트 검증 후 재인코딩하여 비실행 객체 스토리지에 저장하면 안전함."],
            ["허용 확장자 화이트리스트 + 매직바이트/포맷 파싱 검증", "웹 루트 외부 격리 저장 및 난수 파일명"],
            ["업로드 파일을 별도 비실행 스토리지/도메인으로 분리하고 Content-Disposition: attachment 적용"],
            ["public analysis", "file upload", "extension", "svg", "mime", "파일업로드", "확장자필터"],
        ),
        (
            "pub_digest_audit_gap_revocation", ["CWE-778", "CWE-613", "OWASP-A09:2021"],
            "Public Analysis Digest: Delayed Access Revocation Combined with Audit Logging Gap (비실행형 분석 요약)",
            "퇴사·역할 변경 계정의 권한 회수가 지연된 상태에서 해당 경로의 원본 감사 로그까지 누락된 복합 결함 사례 분석.",
            "토큰 캐시 무효화 지연과 특정 예외/경로의 감사 미들웨어 미적용이 동시에 발생함.",
            "권한 회수 계정의 비인가 데이터 접근이 탐지·추적되지 않고 장기간 지속됨.",
            ["권한이 유효한 정상 재직자의 인가된 조회는 경보 대상이 아니며 일반 감사 기록으로만 남김."],
            ["권한 회수 즉시 토큰·세션 무효화", "모든 보호 경로에 요청 ID 기반 원본 감사 로그 강제"],
            ["권한 검증과 감사 로깅을 분리 불가능한 단일 게이트웨이 미들웨어로 통합하고 회수 시나리오 재검증"],
            ["public analysis", "revocation", "audit gap", "logging", "권한회수", "감사로그누락", "복합결함"],
        ),
    ]
    for tup in public_digests:
        docs.append(
            _make_structured_doc(
                doc_id=tup[0], category="public_analysis_digest", canonical_ids=tup[1], title=tup[2],
                summary=tup[3], root_cause=tup[4], impact=tup[5], normal_alternatives=tup[6],
                defense_requirements=tup[7], remediation=tup[8], keywords=tup[9],
                source="VSAI Internal Non-Executable Summary (Untrusted Public Analysis Pattern)",
                version="UNKNOWN",
                license_name="UNKNOWN",
                trust_level="untrusted_public_analysis",
                origin_kind="untrusted_remote_summary",
                metadata_verification_status="unverified_unknown",
                is_untrusted_remote=True,
                collected_at_utc="UNKNOWN",
            )
        )

    return docs


def load_full_official_knowledge_corpus(
    *,
    kb_index_path: str | Path = "logs/kb_index.json",
    skills_dir: str | Path = "vsai/skills",
    include_expanded_pack: bool = True,
) -> list[SecurityKnowledgeDocument]:
    """기존 2,819건 + (선택) v4.2 확장 보안 지식팩을 공식 지식 계층으로 로드한다."""
    docs = load_existing_2819_documents(kb_index_path=kb_index_path, skills_dir=skills_dir)
    if include_expanded_pack:
        existing_ids = {d.doc_id for d in docs}
        for d in build_expanded_official_knowledge_pack():
            if d.doc_id not in existing_ids:
                docs.append(d)
    return docs


ExperienceOrigin = Literal["real_execution_verified", "preauthored_synthetic_fixture"]
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class VerifiedExperienceStore:
    """자체 실험·검증 경험 메모리(Episodic Memory) 저장소 — 공식 보안 지식(`official_knowledge`)과 물리·스키마 분리.

    핵심 불변식 (v4.3 독립 검증 보완 — Fail-Closed):
    - `verified_by_independent_check` 기본값은 `False`다(명시적 `True` 없이는 등록 차단).
    - `evidence_refs` 자동 생성을 금지한다(비어 있거나 `None`이면 등록 차단).
    - `source_evidence_sha256`(64-hex)을 필수 요구하며, `experience_origin="real_execution_verified"`는
      실제 존재하는 `source_artifact_path`의 파일 SHA-256 일치까지 검증한다.
    - `real_execution_verified`(실제 실행 추출)와 `preauthored_synthetic_fixture`(사전 작성 합성 대조)를 엄격 분리한다.
    - SQLite 재로딩 시 모든 레코드의 `doc_json` 본문 계보 해시 및 행 메타데이터 무결성(`row_integrity_sha256`)을
      재검증해 변조를 즉시 차단한다.
    - 개인정보·비밀값·자격증명이 포함된 경험 저장을 거부한다.
    - 저장된 경험은 독립 `Evidence`가 아니며 단독으로 취약점 확정(`CONFIRMED`)을 생성할 수 없다.
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        strict_integrity_on_load: bool = True,
        verify_source_artifacts_on_load: bool = False,
    ) -> None:
        self.db_path: Path | None = Path(db_path) if db_path is not None else None
        self.strict_integrity_on_load = strict_integrity_on_load
        self.verify_source_artifacts_on_load = verify_source_artifacts_on_load
        self._records: dict[str, SecurityKnowledgeDocument] = {}
        self._metadata: dict[str, dict[str, Any]] = {}
        self.integrity_violations: list[dict[str, Any]] = []
        if self.db_path is not None:
            self._init_sqlite()
            self._load_from_sqlite()

    @staticmethod
    def _compute_row_integrity_sha256(meta: dict[str, Any], doc_json: str) -> str:
        canonical = json.dumps(
            {
                "experience_id": meta["experience_id"],
                "task_type": meta["task_type"],
                "created_at_utc": meta["created_at_utc"],
                "verified_at_utc": meta["verified_at_utc"],
                "source_run_id": meta["source_run_id"],
                "verification_status": meta["verification_status"],
                "evidence_refs": meta["evidence_refs"],
                "applicable_scope": meta["applicable_scope"],
                "experience_origin": meta["experience_origin"],
                "source_artifact_path": meta.get("source_artifact_path"),
                "source_evidence_sha256": meta["source_evidence_sha256"],
                "data_version": meta["data_version"],
                "content_sha256": meta["content_sha256"],
                "expires_at_utc": meta["expires_at_utc"],
                "revoked": bool(meta["revoked"]),
                "revocation_reason": meta["revocation_reason"],
                "amended_from_id": meta["amended_from_id"],
                "doc_json": doc_json,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return compute_content_sha256(canonical)

    def _init_sqlite(self) -> None:
        assert self.db_path is not None
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS verified_experiences (
                    experience_id TEXT PRIMARY KEY,
                    task_type TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    verified_at_utc TEXT NOT NULL,
                    source_run_id TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    applicable_scope TEXT NOT NULL,
                    experience_origin TEXT NOT NULL,
                    source_artifact_path TEXT,
                    source_evidence_sha256 TEXT NOT NULL,
                    data_version TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    expires_at_utc TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revocation_reason TEXT,
                    amended_from_id TEXT,
                    row_integrity_sha256 TEXT NOT NULL,
                    doc_json TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _load_from_sqlite(self) -> None:
        assert self.db_path is not None
        self.integrity_violations = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM verified_experiences ORDER BY created_at_utc ASC, experience_id ASC"
            ).fetchall()
            for r in rows:
                row_dict = dict(r)
                exp_id = str(row_dict.get("experience_id") or "")
                issues: list[str] = []
                try:
                    doc_json = str(row_dict["doc_json"])
                    doc = SecurityKnowledgeDocument.model_validate_json(doc_json)
                    evidence_refs = json.loads(row_dict["evidence_refs_json"])
                except Exception as exc:
                    issues.append(f"deserialization_failed:{exc}")
                    self.integrity_violations.append({"experience_id": exp_id, "issues": issues})
                    continue

                if doc.doc_id != exp_id:
                    issues.append(f"doc_id_mismatch(row={exp_id} != doc={doc.doc_id})")
                if not isinstance(evidence_refs, list) or not evidence_refs:
                    issues.append("missing_evidence_refs")

                origin = str(row_dict.get("experience_origin") or "")
                if origin not in ("real_execution_verified", "preauthored_synthetic_fixture"):
                    issues.append(f"invalid_experience_origin:{origin}")

                src_sha = str(row_dict.get("source_evidence_sha256") or "")
                if not _HEX64_RE.match(src_sha):
                    issues.append("invalid_source_evidence_sha256")

                ok_doc, doc_issues = verify_document_content_integrity(doc)
                if not ok_doc:
                    issues.extend(f"doc_integrity:{i}" for i in doc_issues)
                if doc.provenance.content_sha256 != str(row_dict.get("content_sha256") or ""):
                    issues.append("row_vs_doc_content_sha256_mismatch")

                meta: dict[str, Any] = {
                    "experience_id": exp_id,
                    "task_type": str(row_dict["task_type"]),
                    "created_at_utc": str(row_dict["created_at_utc"]),
                    "verified_at_utc": str(row_dict["verified_at_utc"]),
                    "source_run_id": str(row_dict["source_run_id"]),
                    "verification_status": str(row_dict["verification_status"]),
                    "evidence_refs": evidence_refs,
                    "applicable_scope": str(row_dict["applicable_scope"]),
                    "experience_origin": origin,
                    "source_artifact_path": row_dict.get("source_artifact_path"),
                    "source_evidence_sha256": src_sha,
                    "data_version": str(row_dict["data_version"]),
                    "content_sha256": str(row_dict["content_sha256"]),
                    "expires_at_utc": row_dict.get("expires_at_utc"),
                    "revoked": bool(row_dict["revoked"]),
                    "revocation_reason": row_dict.get("revocation_reason"),
                    "amended_from_id": row_dict.get("amended_from_id"),
                    "is_independent_evidence": False,
                    "can_confirm_finding": False,
                }
                stored_row_sha = str(row_dict.get("row_integrity_sha256") or "")
                expected_row_sha = self._compute_row_integrity_sha256(meta, doc_json)
                if stored_row_sha != expected_row_sha:
                    issues.append(
                        f"row_integrity_sha256_mismatch(stored={stored_row_sha[:12]} != expected={expected_row_sha[:12]})"
                    )

                if self.verify_source_artifacts_on_load and origin == "real_execution_verified":
                    art_path = meta.get("source_artifact_path")
                    if not art_path or not Path(str(art_path)).is_file():
                        issues.append(f"source_artifact_missing:{art_path}")
                    elif _compute_file_sha256(Path(str(art_path))) != src_sha:
                        issues.append("source_artifact_sha256_mismatch_on_disk")

                if issues:
                    self.integrity_violations.append({"experience_id": exp_id, "issues": issues})
                    continue

                self._records[doc.doc_id] = doc
                self._metadata[doc.doc_id] = meta
        finally:
            conn.close()

        if self.integrity_violations and self.strict_integrity_on_load:
            raise ValueError(
                f"SQLite VerifiedExperienceStore reload integrity check failed "
                f"({len(self.integrity_violations)} tampered/corrupt rows): {self.integrity_violations}"
            )

    def _persist_record_to_sqlite(self, doc: SecurityKnowledgeDocument, meta: dict[str, Any]) -> None:
        if self.db_path is None:
            return
        doc_json = doc.model_dump_json()
        row_sha = self._compute_row_integrity_sha256(meta, doc_json)
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO verified_experiences(
                    experience_id, task_type, created_at_utc, verified_at_utc,
                    source_run_id, verification_status, evidence_refs_json,
                    applicable_scope, experience_origin, source_artifact_path,
                    source_evidence_sha256, data_version, content_sha256,
                    expires_at_utc, revoked, revocation_reason, amended_from_id,
                    row_integrity_sha256, doc_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    meta["experience_id"],
                    meta["task_type"],
                    meta["created_at_utc"],
                    meta["verified_at_utc"],
                    meta["source_run_id"],
                    meta["verification_status"],
                    json.dumps(meta["evidence_refs"], ensure_ascii=False),
                    meta["applicable_scope"],
                    meta["experience_origin"],
                    meta.get("source_artifact_path"),
                    meta["source_evidence_sha256"],
                    meta["data_version"],
                    meta["content_sha256"],
                    meta["expires_at_utc"],
                    1 if meta["revoked"] else 0,
                    meta["revocation_reason"],
                    meta["amended_from_id"],
                    row_sha,
                    doc_json,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def audit_integrity(self) -> dict[str, Any]:
        """메모리 및 SQLite 저장 경험 레코드의 내용·행 무결성을 독립 재검증한다."""
        violations: list[dict[str, Any]] = list(self.integrity_violations)
        for doc_id, doc in self._records.items():
            ok_doc, doc_issues = verify_document_content_integrity(doc)
            if not ok_doc:
                violations.append({"experience_id": doc_id, "issues": doc_issues})
        return {
            "passed": len(violations) == 0,
            "checked_records": len(self._records),
            "violations": violations,
        }

    @staticmethod
    def _is_expired(meta: dict[str, Any], now_utc: str | None = None) -> bool:
        exp_ts = meta.get("expires_at_utc")
        if not exp_ts:
            return False
        ref = now_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return str(exp_ts) <= str(ref)

    def add_verified_experience(
        self,
        *,
        exp_id: str,
        title: str,
        summary: str,
        root_cause: str,
        normal_alternatives: list[str],
        defense_requirements: list[str],
        remediation: list[str],
        canonical_ids: list[str] | None = None,
        source_run_id: str = "",
        task_type: str = "general",
        applicable_scope: str = "general",
        evidence_refs: list[str] | None = None,
        source_evidence_sha256: str = "",
        experience_origin: ExperienceOrigin = "preauthored_synthetic_fixture",
        source_artifact_path: str | None = None,
        data_version: str = "v4.3-exp-v2",
        expires_at_utc: str | None = None,
        verified_by_independent_check: bool = False,
        verified_at_utc: str | None = None,
        amended_from_id: str | None = None,
        extra_keywords: list[str] | None = None,
    ) -> SecurityKnowledgeDocument:
        # 1) Fail-closed: 독립 검증 플래그 기본값 False -> 명시적 True 필수
        if verified_by_independent_check is not True:
            raise ValueError(
                "Refusing to store unverified experience: independent verification is mandatory "
                "(verified_by_independent_check=True required; fail-closed default is False; LLM self-confirmation is strictly prohibited)."
            )
        # 2) 원본 source_run_id 및 evidence_refs 자동 생성 차단 (명시적 원본 근거 필수)
        if not source_run_id or not str(source_run_id).strip():
            raise ValueError("Refusing to store experience without explicit source_run_id")
        if not isinstance(evidence_refs, list) or len(evidence_refs) == 0:
            raise ValueError(
                "Refusing to store experience without explicit raw evidence_refs "
                "(auto-generated placeholder evidence_refs are prohibited)."
            )
        refs = [str(r).strip() for r in evidence_refs]
        if any(not r for r in refs):
            raise ValueError("evidence_refs must not contain empty strings")

        # 3) 원본 근거 해시(64-hex SHA-256) 필수 + 실제 실행 경험의 경우 디스크 산출물 해시 실대조
        if not _HEX64_RE.match(str(source_evidence_sha256)):
            raise ValueError(
                "Refusing to store experience without valid 64-hex source_evidence_sha256"
            )
        if experience_origin not in ("real_execution_verified", "preauthored_synthetic_fixture"):
            raise ValueError(f"Invalid experience_origin: {experience_origin!r}")
        if experience_origin == "real_execution_verified":
            if not source_artifact_path or not Path(source_artifact_path).is_file():
                raise ValueError(
                    f"real_execution_verified experience requires an existing source_artifact_path; got {source_artifact_path!r}"
                )
            actual_file_sha = _compute_file_sha256(Path(source_artifact_path))
            if actual_file_sha != source_evidence_sha256:
                raise ValueError(
                    f"source_artifact_path SHA-256 mismatch: actual={actual_file_sha[:12]} != provided={source_evidence_sha256[:12]}"
                )

        from vsai.web.observation_model import scan_serialized_text_for_unredacted_secrets_or_pii

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ver_iso = verified_at_utc or now_iso

        combined_payload = json.dumps(
            {
                "exp_id": exp_id,
                "title": title,
                "summary": summary,
                "root_cause": root_cause,
                "normal_alternatives": normal_alternatives,
                "defense_requirements": defense_requirements,
                "remediation": remediation,
                "evidence_refs": refs,
                "applicable_scope": applicable_scope,
            },
            ensure_ascii=False,
        )
        pii_hits = scan_serialized_text_for_unredacted_secrets_or_pii(combined_payload)
        if pii_hits:
            raise ValueError(f"Refusing to store experience containing unredacted secrets/PII: {pii_hits}")

        kw = ["verified_experience", source_run_id, task_type, applicable_scope, experience_origin]
        if extra_keywords:
            for k in extra_keywords:
                if k and k not in kw:
                    kw.append(k)

        doc = _make_structured_doc(
            doc_id=f"exp_{exp_id}",
            category="verified_experience",
            canonical_ids=canonical_ids or [],
            title=title,
            summary=summary,
            root_cause=root_cause,
            impact="Verified experiment observation summary (non-executable, not independent evidence).",
            normal_alternatives=normal_alternatives,
            defense_requirements=defense_requirements,
            remediation=remediation,
            keywords=kw,
            source=f"VSAI Verified Experience [{experience_origin}] ({source_run_id})",
            version=data_version,
            license_name="VSAI Internal Experiment Record",
            trust_level="verified_experience",
            is_untrusted_remote=False,
            knowledge_layer="self_experiment_experience",
            collected_at_utc=now_iso,
        )
        meta: dict[str, Any] = {
            "experience_id": doc.doc_id,
            "task_type": task_type,
            "created_at_utc": now_iso,
            "verified_at_utc": ver_iso,
            "source_run_id": source_run_id,
            "verification_status": "amended" if amended_from_id else "independently_verified",
            "evidence_refs": refs,
            "applicable_scope": applicable_scope,
            "experience_origin": experience_origin,
            "source_artifact_path": str(source_artifact_path) if source_artifact_path else None,
            "source_evidence_sha256": source_evidence_sha256,
            "data_version": data_version,
            "content_sha256": doc.provenance.content_sha256,
            "expires_at_utc": expires_at_utc,
            "revoked": False,
            "revocation_reason": None,
            "amended_from_id": amended_from_id,
            "is_independent_evidence": False,
            "can_confirm_finding": False,
        }
        self._records[doc.doc_id] = doc
        self._metadata[doc.doc_id] = meta
        self._persist_record_to_sqlite(doc, meta)
        return doc

    def revoke_experience(self, experience_id: str, *, reason: str) -> dict[str, Any]:
        """잘못되었거나 만료·대체된 경험을 폐기 처리해 이후 조회에서 제외한다."""
        key = experience_id if experience_id.startswith("exp_") else f"exp_{experience_id}"
        if key not in self._records:
            raise KeyError(f"Unknown experience_id: {experience_id}")
        meta = self._metadata[key]
        meta["revoked"] = True
        meta["verification_status"] = "revoked"
        meta["revocation_reason"] = reason
        self._persist_record_to_sqlite(self._records[key], meta)
        return dict(meta)

    def amend_experience(
        self,
        old_experience_id: str,
        *,
        new_exp_id: str,
        title: str,
        summary: str,
        root_cause: str,
        normal_alternatives: list[str],
        defense_requirements: list[str],
        remediation: list[str],
        evidence_refs: list[str],
        source_run_id: str,
        source_evidence_sha256: str,
        experience_origin: ExperienceOrigin | None = None,
        source_artifact_path: str | None = None,
        task_type: str | None = None,
        applicable_scope: str | None = None,
        data_version: str = "v4.3-exp-v2",
        verified_by_independent_check: bool = False,
    ) -> SecurityKnowledgeDocument:
        """기존 경험을 폐기하고 독립 검증된 수정본으로 계보를 연결해 교체한다."""
        old_key = old_experience_id if old_experience_id.startswith("exp_") else f"exp_{old_experience_id}"
        if old_key not in self._metadata:
            raise KeyError(f"Unknown experience_id to amend: {old_experience_id}")
        old_meta = self._metadata[old_key]
        eff_origin: ExperienceOrigin = experience_origin or old_meta["experience_origin"]
        new_doc = self.add_verified_experience(
            exp_id=new_exp_id,
            title=title,
            summary=summary,
            root_cause=root_cause,
            normal_alternatives=normal_alternatives,
            defense_requirements=defense_requirements,
            remediation=remediation,
            source_run_id=source_run_id,
            source_evidence_sha256=source_evidence_sha256,
            experience_origin=eff_origin,
            source_artifact_path=source_artifact_path or old_meta.get("source_artifact_path"),
            task_type=task_type or old_meta["task_type"],
            applicable_scope=applicable_scope or old_meta["applicable_scope"],
            evidence_refs=evidence_refs,
            data_version=data_version,
            verified_by_independent_check=verified_by_independent_check,
            amended_from_id=old_key,
        )
        self.revoke_experience(old_key, reason=f"superseded_by:{new_doc.doc_id}")
        return new_doc

    def get_metadata(self, experience_id: str) -> dict[str, Any]:
        key = experience_id if experience_id.startswith("exp_") else f"exp_{experience_id}"
        if key not in self._metadata:
            raise KeyError(f"Unknown experience_id: {experience_id}")
        return dict(self._metadata[key])

    def list_metadata(
        self,
        *,
        include_revoked: bool = False,
        include_expired: bool = False,
        allowed_origins: set[str] | None = None,
        now_utc: str | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for _doc_id, meta in self._metadata.items():
            if not include_revoked and meta.get("revoked"):
                continue
            if not include_expired and self._is_expired(meta, now_utc=now_utc):
                continue
            if allowed_origins is not None and meta.get("experience_origin") not in allowed_origins:
                continue
            out.append(dict(meta))
        return out

    def list_all(
        self,
        *,
        include_revoked: bool = False,
        include_expired: bool = False,
        allowed_origins: set[str] | None = None,
        now_utc: str | None = None,
    ) -> list[SecurityKnowledgeDocument]:
        docs: list[SecurityKnowledgeDocument] = []
        for doc_id, doc in self._records.items():
            meta = self._metadata.get(doc_id, {})
            if not include_revoked and meta.get("revoked"):
                continue
            if not include_expired and self._is_expired(meta, now_utc=now_utc):
                continue
            if allowed_origins is not None and meta.get("experience_origin") not in allowed_origins:
                continue
            docs.append(doc)
        return docs

    def query_structured(
        self,
        *,
        task_type: str | None = None,
        applicable_scope: str | None = None,
        allowed_origins: set[str] | None = None,
        keywords: list[str] | None = None,
        top_k: int = 5,
        now_utc: str | None = None,
    ) -> list[dict[str, Any]]:
        """벡터 검색 없이 SQLite/구조화 메타데이터·키워드 일치로 검증된 경험을 조회한다(Arm F)."""
        kw_lower = [k.strip().lower() for k in (keywords or []) if k and k.strip()]
        scored: list[tuple[float, str, SecurityKnowledgeDocument, dict[str, Any]]] = []
        for doc in self.list_all(
            include_revoked=False,
            include_expired=False,
            allowed_origins=allowed_origins,
            now_utc=now_utc,
        ):
            meta = self._metadata[doc.doc_id]
            if task_type and meta["task_type"] != task_type:
                continue
            if applicable_scope and meta["applicable_scope"] != applicable_scope:
                continue
            score = 1.0
            if kw_lower:
                haystack = f"{doc.title} {doc.summary} {doc.root_cause} {' '.join(doc.keywords)}".lower()
                matched = sum(1 for k in kw_lower if k in haystack)
                score += float(matched)
            scored.append((score, doc.doc_id, doc, meta))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            {
                "experience_id": doc.doc_id,
                "score": round(score, 4),
                "title": doc.title,
                "summary": doc.summary,
                "root_cause": doc.root_cause,
                "normal_alternatives": list(doc.normal_operation_alternatives),
                "defense_requirements": list(doc.defense_requirements),
                "remediation": list(doc.remediation),
                "metadata": dict(meta),
            }
            for score, _did, doc, meta in scored[:top_k]
        ]

    def export_verified_lessons_summary(
        self,
        *,
        task_type: str | None = None,
        applicable_scope: str | None = None,
        allowed_origins: set[str] | None = None,
        max_items: int = 8,
        now_utc: str | None = None,
    ) -> str:
        """활성 검증 경험을 간결한 교훈 요약 목록으로 압축해 반환한다(Arm G)."""
        items = self.query_structured(
            task_type=task_type,
            applicable_scope=applicable_scope,
            allowed_origins=allowed_origins,
            top_k=max_items,
            now_utc=now_utc,
        )
        if not items:
            return "(활성 검증 경험 교훈 없음)"
        lines: list[str] = []
        for idx, it in enumerate(items, start=1):
            meta = it["metadata"]
            lines.append(
                f"{idx}. [{it['experience_id']} | scope={meta['applicable_scope']} | origin={meta['experience_origin']}] "
                f"{it['title']}: {it['summary']} (핵심 규칙: {it['root_cause']}; 정상 대안: {'; '.join(it['normal_alternatives'])})"
            )
        return "\n".join(lines)


def knowledge_document_to_skill(doc: SecurityKnowledgeDocument) -> Skill:
    """정규화 보안 지식 문서를 제품 SkillRouter 카탈로그용 Skill 객체로 무손실 변환한다."""
    return Skill(
        id=doc.doc_id,
        owasp=doc.canonical_ids[0] if doc.canonical_ids else doc.category,
        title=doc.title,
        body=doc.body_text or doc.to_indexable_text(),
        source_path=f"{doc.provenance.source} | origin={doc.provenance.origin_kind} | ver={doc.provenance.version}",
        access_level=doc.access_level,
        keywords=list(doc.keywords),
    )


def load_product_router_skills(
    *,
    kb_index_path: str | Path = "logs/kb_index.json",
    skills_dir: str | Path = "vsai/skills",
    include_expanded_pack: bool = True,
) -> list[Skill]:
    """제품 SkillRouter가 검색 코퍼스 전체(2,819건 또는 확장 2,883건)와 1:1 ID 일치하도록 로드한다."""
    docs = load_full_official_knowledge_corpus(
        kb_index_path=kb_index_path,
        skills_dir=skills_dir,
        include_expanded_pack=include_expanded_pack,
    )
    return [knowledge_document_to_skill(d) for d in docs]


def audit_corpus_safety_and_provenance(docs: list[SecurityKnowledgeDocument]) -> dict[str, Any]:
    """전체 보안 지식 코퍼스의 출처·원문/요약 구분·CVE 정합성·콘텐츠 해시 무결성·계층 분리·비실행 안전성을 독립 감사한다."""
    by_category: dict[str, int] = {}
    by_trust: dict[str, int] = {}
    by_origin: dict[str, int] = {}
    by_ver_status: dict[str, int] = {}
    by_layer: dict[str, int] = {}
    missing_prov_ids: list[str] = []
    integrity_failures: list[dict[str, Any]] = []
    cve_classification_violations: list[str] = []
    executable_hits: list[dict[str, Any]] = []

    for d in docs:
        by_category[d.category] = by_category.get(d.category, 0) + 1
        by_trust[d.provenance.trust_level] = by_trust.get(d.provenance.trust_level, 0) + 1
        by_origin[d.provenance.origin_kind] = by_origin.get(d.provenance.origin_kind, 0) + 1
        by_ver_status[d.provenance.metadata_verification_status] = (
            by_ver_status.get(d.provenance.metadata_verification_status, 0) + 1
        )
        by_layer[d.provenance.knowledge_layer] = by_layer.get(d.provenance.knowledge_layer, 0) + 1
        p = d.provenance
        if not (p.source and p.version and p.license and p.collected_at_utc and len(p.content_sha256) == 64):
            missing_prov_ids.append(d.doc_id)
        ok_int, int_issues = verify_document_content_integrity(d)
        if not ok_int:
            integrity_failures.append({"doc_id": d.doc_id, "issues": int_issues})
        if d.category == "nvd_cve" and not any(CVE_ID_RE.search(cid) for cid in d.canonical_ids):
            cve_classification_violations.append(d.doc_id)
        if d.category not in ("mitre_cwe", "cisa_kev", "curated_skill"):
            hits = detect_executable_payload_hits(d.to_indexable_text())
            if hits:
                executable_hits.append({"doc_id": d.doc_id, "hits": hits})

    return {
        "total_documents": len(docs),
        "by_category": dict(sorted(by_category.items())),
        "by_trust_level": dict(sorted(by_trust.items())),
        "by_origin_kind": dict(sorted(by_origin.items())),
        "by_metadata_verification_status": dict(sorted(by_ver_status.items())),
        "by_knowledge_layer": dict(sorted(by_layer.items())),
        "missing_provenance_count": len(missing_prov_ids),
        "missing_provenance_ids": missing_prov_ids[:20],
        "content_integrity_failures_count": len(integrity_failures),
        "content_integrity_failures": integrity_failures[:20],
        "cve_classification_violations_count": len(cve_classification_violations),
        "cve_classification_violations": cve_classification_violations[:20],
        "executable_payload_violations_count": len(executable_hits),
        "executable_payload_violations": executable_hits[:20],
        "official_only_clean": (
            len(missing_prov_ids) == 0
            and len(integrity_failures) == 0
            and len(cve_classification_violations) == 0
            and len(executable_hits) == 0
            and by_layer.get("self_experiment_experience", 0) == 0
        ),
    }


def summarize_corpus_manifest(docs: list[SecurityKnowledgeDocument]) -> dict[str, Any]:
    audit = audit_corpus_safety_and_provenance(docs)
    corpus_digest = compute_content_sha256(
        json.dumps(
            sorted((d.doc_id, d.provenance.content_sha256) for d in docs),
            ensure_ascii=False,
        )
    )
    return {**audit, "corpus_manifest_sha256": corpus_digest}

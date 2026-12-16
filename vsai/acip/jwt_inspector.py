from __future__ import annotations

import base64
import json
import re
from typing import Any

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import (
    Evidence,
    ExecutionMode,
    Finding,
    FindingStatus,
    Observation,
)


JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\b")
SENSITIVE_JWT_KEYS = ("password", "passwd", "pwd", "secret", "hash", "ssn", "credit_card", "private_key")


def _b64url_decode_json(segment: str) -> dict[str, Any] | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def extract_jwts_from_text(text: str) -> list[str]:
    return sorted(set(JWT_RE.findall(text)))


def inspect_jwt_token(
    engine: EvidenceEngine,
    token: str,
    source_ref: str,
) -> tuple[list[Evidence], list[Finding]]:
    """JWT 토큰을 비파괴적으로 디코딩해 alg:none(CWE-347), exp 누락(CWE-613), 민감 클레임(CWE-200) 점검."""
    parts = token.split(".")
    if len(parts) != 3:
        return [], []

    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    if header is None or payload is None:
        return [], []

    obs = Observation(
        id=f"jwt-{abs(hash((source_ref, parts[0]))) % 10**8}",
        source_id=source_ref,
        artifact_hash=parts[0][:16],
        environment=ExecutionMode.LOCAL_LAB,
        asset_id=source_ref,
        artifact_type="http_record",
        payload={"alg": header.get("alg"), "claims": sorted(payload.keys())},
    )

    evidences: list[Evidence] = []
    findings: list[Finding] = []

    def add_jwt_finding(
        suffix: str,
        cwe_id: str,
        claim: str,
        severity: str,
        remediation: str,
        reason: str,
    ) -> None:
        ev = engine.register_evidence(
            Evidence(
                id=f"ev-{obs.id}-{suffix}",
                observation_id=obs.id,
                source_ref=source_ref,
                claim=claim,
                method="blackbox_jwt_inspector",
                provenance="vsai_jwt_rule_v3.2",
                redacted_summary=f"alg={header.get('alg')}, claim_keys={sorted(payload.keys())}",
            )
        )
        evidences.append(ev)
        f = Finding(
            id=f"find-{obs.id}-{suffix}",
            asset_id=source_ref,
            cwe_id=cwe_id,
            evidence_ids=[ev.id],
            severity=severity,  # type: ignore[arg-type]
            confidence=0.95,
            remediation=remediation,
        )
        engine.transition_status(f, FindingStatus.OBSERVED, reason=reason, reviewer="rule_jwt_inspector")
        findings.append(f)

    # 1. CWE-347: alg == none 또는 서명 누락
    alg = str(header.get("alg", "")).strip().lower()
    if alg == "none" or not parts[2]:
        add_jwt_finding(
            suffix="alg_none",
            cwe_id="CWE-347",
            claim=f"JWT 서명 알고리즘이 비안전함(alg={header.get('alg')}, 서명 유무={bool(parts[2])})",
            severity="CRITICAL",
            remediation="서버 측 JWT 검증 시 허용 알고리즘을 RS256/ES256 등 강력한 서명 알고리즘으로 고정하고 alg:none을 거부하세요.",
            reason="디코딩된 JWT 헤더에서 alg=none 또는 빈 서명을 직접 확인함",
        )

    # 2. CWE-613: 만료시간(exp) 클레임 누락
    if "exp" not in payload:
        add_jwt_finding(
            suffix="no_exp",
            cwe_id="CWE-613",
            claim="JWT 페이로드에 만료시간(exp) 클레임이 누락됨",
            severity="MEDIUM",
            remediation="모든 액세스 토큰에 짧은 만료시간(exp, 예: 15분~1시간)을 강제하고 리프레시 토큰 회전 정책을 적용하세요.",
            reason="디코딩된 JWT 페이로드에 exp 클레임이 존재하지 않음을 확인함",
        )

    # 3. CWE-200: JWT 페이로드 내 민감 클레임 노출 (중첩 dict 키까지 검사, 값은 노출 금지)
    def _find_sensitive_keys(obj: Any) -> list[str]:
        found: list[str] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if any(s in kl for s in SENSITIVE_JWT_KEYS):
                    found.append(str(k))
                found.extend(_find_sensitive_keys(v))
        elif isinstance(obj, list):
            for item in obj:
                found.extend(_find_sensitive_keys(item))
        return sorted(set(found))

    sensitive_found = _find_sensitive_keys(payload)
    if sensitive_found:
        add_jwt_finding(
            suffix="sensitive_claims",
            cwe_id="CWE-200",
            claim=f"JWT 페이로드(평문 Base64)에 민감 필드({sensitive_found})가 포함됨",
            severity="HIGH",
            remediation="JWT 페이로드는 누구나 디코딩 가능하므로 비밀번호 해시·시크릿 등 민감 정보를 클레임에서 즉시 제거하세요.",
            reason="디코딩된 JWT 페이로드 키에서 민감 정보 필드를 직접 확인함",
        )

    return evidences, findings

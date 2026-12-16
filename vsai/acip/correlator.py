from __future__ import annotations

import re
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import Evidence, Finding, FindingStatus, Observation


class CorrelationMatch(BaseModel):
    """블랙박스(DAST) 노출 엔드포인트와 화이트박스(SAST) 코드 증거 간 교차 검증 결과."""

    dast_finding_id: str
    sast_finding_id: str
    endpoint_url: str
    route_path: str
    source_ref: str
    cwe_id: str
    promoted_to_confirmed: bool = False
    reason: str = ""
    evidence_ids: list[str] = Field(default_factory=list)


def _normalize_route(path: str) -> str:
    clean = path.strip().split("?", 1)[0].rstrip("/")
    return clean if clean else "/"


def _routes_match(dast_url_or_path: str, sast_route: str) -> bool:
    """실제 요청 URL 경로(`/api/users/42`)와 라우트 템플릿(`/api/users/<id>`, `/api/users/{id}`) 일치 여부."""
    parsed = urlparse(dast_url_or_path)
    dast_path = _normalize_route(parsed.path if parsed.scheme else dast_url_or_path)
    template = _normalize_route(sast_route)
    if dast_path == template:
        return True

    # Flask(<int:id>, <id>) 및 FastAPI({id}) 경로 파라미터를 정규식 세그먼트로 변환
    pattern = re.sub(r"<[^>]+>|\{[^}]+\}", r"[^/]+", re.escape(template))
    pattern = pattern.replace(r"\[", "[").replace(r"\]", "]")
    # 보다 안전하게 슬래시 기준 세그먼트 단위로 비교
    d_parts = [p for p in dast_path.split("/") if p]
    t_parts = [p for p in template.split("/") if p]
    if len(d_parts) != len(t_parts):
        return False
    for dp, tp in zip(d_parts, t_parts):
        if (tp.startswith("{") and tp.endswith("}")) or (tp.startswith("<") and tp.endswith(">")):
            continue
        if dp.lower() != tp.lower():
            return False
    return True


def _cwes_compatible(dast_cwe: str, sast_cwe: str) -> bool:
    if dast_cwe == sast_cwe:
        return True
    # 블랙박스에서 id 파라미터를 CWE-639(IDOR)로 1차 분류했으나 실제 백엔드 코드가 CWE-89(SQLi)인 경우 연결
    if {dast_cwe, sast_cwe} == {"CWE-639", "CWE-89"}:
        return True
    return False


def correlate_dast_with_sast(
    engine: EvidenceEngine,
    dast_findings: list[Finding],
    sast_observations: list[Observation],
) -> list[CorrelationMatch]:
    """비파괴 하이브리드(ASPM) 교차 검증: DAST SUSPECTED + SAST CONFIRMED → 객관적 CONFIRMED 승격.

    - 실제 공격 페이로드를 발사하지 않고도 외부 노출 증거(DAST)와 코드 내부 취약 싱크 증거(SAST)를 결합해 확정한다.
    - 양쪽 증거가 모두 일치하지 않으면 절대 CONFIRMED로 승격하지 않는다.
    """
    confirmed_sast: list[tuple[Observation, Finding]] = []
    for obs in sast_observations:
        _, sast_finding = engine.analyze_observation(obs)
        if sast_finding.status in (FindingStatus.OBSERVED, FindingStatus.CONFIRMED):
            confirmed_sast.append((obs, sast_finding))

    matches: list[CorrelationMatch] = []
    for dast_f in dast_findings:
        if dast_f.status == FindingStatus.FALSE_POSITIVE:
            continue
        for sast_obs, sast_f in confirmed_sast:
            route = str(sast_obs.payload.get("route_path", "")).strip()
            if not route:
                continue
            if not _routes_match(dast_f.asset_id, route):
                continue
            if not _cwes_compatible(dast_f.cwe_id, sast_f.cwe_id):
                continue

            corr_ev = engine.register_evidence(
                Evidence(
                    id=f"ev-corr-{dast_f.id}-{sast_obs.id}",
                    observation_id=sast_obs.id,
                    source_ref=f"{dast_f.asset_id} <-> {sast_obs.source_id}:{sast_obs.payload.get('line', 1)}",
                    claim=(
                        f"DAST↔SAST 교차 검증 확정({sast_f.cwe_id}): 외부 노출 경로({dast_f.asset_id})가 "
                        f"로컬 코드 취약 싱크({sast_obs.source_id} L{sast_obs.payload.get('line', 1)})와 일치함"
                    ),
                    method="dast_sast_correlation",
                    provenance="acip_aspm_correlator_v3.4",
                    redacted_summary=f"route={route}, sast_cwe={sast_f.cwe_id}, line={sast_obs.payload.get('line', 1)}",
                )
            )
            if corr_ev.id not in dast_f.evidence_ids:
                dast_f.evidence_ids.append(corr_ev.id)
            dast_f.cwe_id = sast_f.cwe_id
            dast_f.severity = sast_f.severity
            dast_f.confidence = max(dast_f.confidence, 0.95)

            promoted = False
            if dast_f.status != FindingStatus.CONFIRMED:
                engine.transition_status(
                    dast_f,
                    FindingStatus.CONFIRMED,
                    reason=(
                        f"비파괴 DAST↔SAST 교차 검증 완료: 외부 노출 엔드포인트와 정적 AST 취약 싱크"
                        f"({sast_obs.source_id}:{sast_obs.payload.get('line', 1)})가 일치함"
                    ),
                    reviewer="aspm_correlator",
                )
                promoted = True

            matches.append(
                CorrelationMatch(
                    dast_finding_id=dast_f.id,
                    sast_finding_id=sast_f.id,
                    endpoint_url=dast_f.asset_id,
                    route_path=route,
                    source_ref=f"{sast_obs.source_id}:{sast_obs.payload.get('line', 1)}",
                    cwe_id=sast_f.cwe_id,
                    promoted_to_confirmed=promoted,
                    reason="DAST 외부 노출 + SAST 정적 취약 싱크 일치",
                    evidence_ids=list(dast_f.evidence_ids),
                )
            )
            break

    return matches

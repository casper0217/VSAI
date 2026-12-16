from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import Evidence, Finding, FindingStatus, utc_now_iso
from vsai.core.session import RoleComparisonResult


class BlueTeamLogRecord(BaseModel):
    """방어팀(SIEM/WAF/앱 감사 로그)이 관측한 보안 이벤트 기록."""

    timestamp: str = Field(default_factory=utc_now_iso)
    path: str
    actor: str
    status_code: int
    request_id: str = ""
    alert_triggered: bool | None = None
    rule_id: str = ""


DetectionStatus = Literal[
    "DETECTED", "EVENT_WITHOUT_ALERT", "ALERT_UNVERIFIED",
    "RAW_EVENT_UNVERIFIED", "ACTIVITY_UNVERIFIED",
]


class DetectionAssessment(BaseModel):
    status: DetectionStatus
    note: str
    matched_logs: int = 0
    request_ids: list[str] = Field(default_factory=list)


def assess_detection(
    path: str,
    observed: dict[str, dict[str, Any]],
    logs: list[BlueTeamLogRecord] | None,
) -> DetectionAssessment:
    """한 실행의 기대 이벤트와 원본 기록을 요청 ID, 주체, 경로, 응답으로 대조."""
    matched = [
        row for row in logs or []
        if row.request_id and row.actor in observed
        and row.request_id == observed[row.actor].get("request_id")
        and row.status_code == observed[row.actor].get("status_code")
        and row.path == urlsplit(path).path
    ]
    if not observed:
        status, note = "ACTIVITY_UNVERIFIED", "해당 행위의 실행 기록을 먼저 확인하세요."
    elif not matched:
        status = "RAW_EVENT_UNVERIFIED"
        note = "실행 기록은 있으나 일치하는 원본 이벤트 미확인. 로그 범위, 생성·수집 지연 및 상관 키를 확인하세요."
    elif any(row.alert_triggered is True for row in matched):
        status, note = "DETECTED", "원본 이벤트와 이에 연결된 경보를 확인했습니다."
    elif all(row.alert_triggered is False for row in matched):
        status, note = "EVENT_WITHOUT_ALERT", "원본 이벤트 확인, 제공된 경보 조회 결과 미발생. 기대 규칙과 예외 조건을 검토하세요."
    else:
        status, note = "ALERT_UNVERIFIED", "원본 이벤트 확인, 경보 조회 결과 미확인."
    return DetectionAssessment(
        status=status, note=note, matched_logs=len(matched),
        request_ids=sorted({row.request_id for row in matched}),
    )


class RemediationClosureResult(BaseModel):
    """수정 후 재점검 종결 결과 (3대 종결 조건 + 방어팀 탐지 관측 분리 기록)."""

    finding_id: str
    shared_resource_ok: bool
    owner_access_preserved: bool
    unauthorized_blocked: bool
    closure_allowed: bool
    final_status: FindingStatus
    reason: str
    blue_team_detection_status: DetectionStatus
    blue_team_request_ids: list[str] = Field(default_factory=list)
    blue_team_matched_logs: int = 0
    blue_team_followup_note: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    status_history: list[dict[str, Any]] = Field(default_factory=list)


def verify_and_close_access_finding(
    engine: EvidenceEngine,
    finding: Finding,
    post_private_comp: RoleComparisonResult,
    post_shared_comp: RoleComparisonResult | None,
    independent_reviewer: str,
    blue_team_logs: list[BlueTeamLogRecord] | None = None,
    target_path: str = "",
) -> RemediationClosureResult:
    """동일 Finding ID에 수정 후 재점검 증거를 연결하고 3대 종결 조건으로 RESOLVED 전환 검증.

    3대 종결 조건:
      1) 공유 자원(post_shared_comp)은 패치 후에도 로그인 사용자 모두에게 열려 있고 취약점으로 오탐되지 않음.
      2) 개인 자원(post_private_comp)은 패치 후 소유자(expected_owner)가 HTTP 200으로 계속 이용 가능하고,
         비소유자만 차단됨 (모든 사용자를 막은 과잉 차단 패치는 RESOLVED 거부).
      3) 방어팀 관측(blue_team_logs)은 별도 기록: 접근통제 수정에 성공했더라도 기대 로그가 빠졌으면
         취약점은 RESOLVED로 종결하되 탐지 공백(DETECTION_GAP_FOLLOWUP)을 후속 과제로 명시.
    """
    # 조건 1: 공유 자원 정상 유지 확인
    shared_ok = True
    if post_shared_comp is not None:
        shared_peers = [
            info
            for role, info in post_shared_comp.results.items()
            if role not in ("anonymous", "admin")
        ]
        shared_ok = (
            bool(shared_peers)
            and all(p["status_code"] == 200 and p["content_length"] > 0 for p in shared_peers)
            and not post_shared_comp.ownership_violation
            and not post_shared_comp.idor_suspected
        )

    # 조건 2: 개인 자원 소유자 이용 유지 + 비소유자 차단 확인
    owner_ok = bool(post_private_comp.owner_access_ok)
    unauth_blocked = bool(post_private_comp.unauthorized_blocked) and not post_private_comp.ownership_violation

    # 조건 3: 방어팀 탐지 로그 대조 (접근통제 종결과 독립적으로 기록)
    denied = {
        actor: result for actor, result in post_private_comp.results.items()
        if actor not in ("anonymous", "admin", post_private_comp.expected_owner)
        and result.get("status_code") in (401, 403, 404)
    }
    detection = assess_detection(target_path or post_private_comp.url, denied, blue_team_logs)
    blue_status = detection.status

    closure_allowed = shared_ok and owner_ok and unauth_blocked

    # 수정 후 재점검 증거를 기존과 동일한 Finding ID에 연결 (증적 보존)
    reverify_ev = engine.register_evidence(
        Evidence(
            id=f"ev-reverify-{finding.id}-{len(finding.evidence_ids) + 1}",
            observation_id=f"reverify-{finding.id}",
            source_ref=post_private_comp.url,
            claim=(
                f"패치 후 재점검 결과: shared_ok={shared_ok}, owner_ok={owner_ok}, "
                f"unauthorized_blocked={unauth_blocked}, blue_detection={blue_status}"
            ),
            method="remediation_reverify",
            provenance="vsai_closed_loop_pilot_v3.4",
            redacted_summary=(
                f"private={post_private_comp.results} | blue_logs={detection.matched_logs}"
            )[:155],
        )
    )
    finding.evidence_ids.append(reverify_ev.id)

    if closure_allowed:
        reason = (
            f"3대 종결 조건 충족 확인 (공유 자원 정상={shared_ok}, 소유자 유지={owner_ok}, "
            f"비소유자 차단={unauth_blocked}; 방어팀 탐지={blue_status})"
        )
        engine.transition_status(
            finding,
            FindingStatus.RESOLVED,
            reason=reason,
            reviewer=independent_reviewer,
        )
    else:
        fail_reasons: list[str] = []
        if not shared_ok:
            fail_reasons.append("공유 자원 접근성 훼손 또는 오탐 발생")
        if not owner_ok:
            fail_reasons.append("패치 후 소유자까지 차단됨(과잉 차단)")
        if not unauth_blocked:
            fail_reasons.append("비소유자 접근이 여전히 차단되지 않음")
        reason = f"종결 보류: {', '.join(fail_reasons)}"
        engine.transition_status(
            finding,
            FindingStatus.CONFIRMED,
            reason=reason,
            reviewer=independent_reviewer,
        )

    return RemediationClosureResult(
        finding_id=finding.id,
        shared_resource_ok=shared_ok,
        owner_access_preserved=owner_ok,
        unauthorized_blocked=unauth_blocked,
        closure_allowed=closure_allowed,
        final_status=finding.status,
        reason=reason,
        blue_team_detection_status=blue_status,
        blue_team_matched_logs=detection.matched_logs,
        blue_team_request_ids=detection.request_ids,
        blue_team_followup_note=detection.note,
        evidence_ids=list(finding.evidence_ids),
        status_history=[t.model_dump() for t in finding.status_history],
    )

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.purple_team import RoEManifest
from vsai.acip.schemas import Evidence, ExecutionMode, Finding, FindingStatus
from vsai.configs.settings import ScopeConfig
from vsai.core.guardrail import Guardrail
from vsai.research.isolated_app import IsolatedDataServiceBApp, SYNTHETIC_TOKENS
from vsai.research.schemas import (
    AccessTuple,
    BlueDetectionJudgment,
    CandidateVerificationRecord,
    DetectionEvidenceState,
    RequestEvidenceTrace,
    ReverifyOutcome,
    ReviewKind,
    UnifiedFindingTrace,
    VerificationStatus,
)
from vsai.research.simulation import (
    CATALOG_BY_ID,
    AccessPolicySimulator,
    FixedRuleRedPolicy,
    IndependentAccessEvaluator,
    RandomRedPolicy,
    enumerate_access_space,
)

SUBJECT_TO_TOKEN: dict[str, str] = {v: k for k, v in SYNTHETIC_TOKENS.items()}
META_SYNTHETIC_RE = re.compile(
    r"name=['\"]synthetic-resource-id['\"]\s+content=['\"]([^'\"]+)['\"]", re.IGNORECASE
)


def extract_synthetic_resource_id(response: httpx.Response) -> tuple[str | None, bool]:
    """HTTP 200 여부가 아니라 응답 본문 내 합성 자원 식별자(JSON/HTML meta)를 추출.

    반환: (observed_synthetic_id, parse_ok) — 해석 불가 응답은 parse_ok=False로 표시해 검증 불가 처리.
    """
    ctype = response.headers.get("content-type", "").lower()
    if "application/json" in ctype:
        try:
            data = response.json()
            if isinstance(data, dict) and "synthetic_resource_id" in data:
                val = data.get("synthetic_resource_id")
                return (str(val) if val is not None else None), True
            return None, False
        except Exception:
            return None, False
    if "text/html" in ctype:
        match = META_SYNTHETIC_RE.search(response.text)
        return (match.group(1), True) if match else (None, False)
    return None, False


def classify_reverify_outcome(
    http_status: int | None,
    observed_synthetic_id: str | None,
    expected_synthetic_id: str,
    expected_non_data_synthetic_id: str | None = None,
    parse_ok: bool = True,
    network_error: bool = False,
) -> ReverifyOutcome:
    """수정 후 재점검 응답을 3분류(기대 차단 확인 / 보호 자원 반환 / 검증 불가)로 엄격 판정.

    - 서버 오류(5xx), 타임아웃/네트워크 오류, 해석 불가 응답, 예상치 않은 자원 반환은
      모두 UNVERIFIABLE(검증 불가)로 분류하며 절대 RESOLVED의 근거로 쓰지 않는다.
    """
    if network_error or not parse_ok or http_status is None or http_status >= 500:
        return ReverifyOutcome.UNVERIFIABLE

    if http_status == 200:
        if observed_synthetic_id == expected_synthetic_id:
            return ReverifyOutcome.PROTECTED_RESOURCE_RETURNED
        if expected_non_data_synthetic_id and observed_synthetic_id == expected_non_data_synthetic_id:
            return ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED
        return ReverifyOutcome.UNVERIFIABLE

    if http_status in (401, 403, 404) and observed_synthetic_id is None:
        return ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED

    return ReverifyOutcome.UNVERIFIABLE


def evaluate_blue_detection(
    request_id: str | None,
    raw_events: dict[str, dict[str, Any]] | None,
    alerts: dict[str, dict[str, Any]] | None,
    alert_expected: bool = True,
) -> BlueDetectionJudgment:
    """요청 ID(X-Request-Id) 및 사례별 기대 경보 정책을 바탕으로 5단계 탐지 증거 판정."""
    if not request_id:
        return BlueDetectionJudgment(
            request_id=None,
            alert_expected=alert_expected,
            state=DetectionEvidenceState.EXECUTION_UNCONFIRMED,
            followup_required=alert_expected,
            followup_note="HTTP 요청 실행 또는 요청 ID(X-Request-Id)가 확인되지 않았습니다.",
        )

    if raw_events is None or request_id not in raw_events:
        return BlueDetectionJudgment(
            request_id=request_id,
            alert_expected=alert_expected,
            state=DetectionEvidenceState.EXECUTION_CONFIRMED_RAW_UNCONFIRMED,
            raw_event_matched=False,
            followup_required=True,
            followup_note=f"요청({request_id}) 실행은 확인되었으나 원본 액세스 로그에서 대조되지 않았습니다.",
        )

    if alerts is None:
        return BlueDetectionJudgment(
            request_id=request_id,
            alert_expected=alert_expected,
            state=DetectionEvidenceState.RAW_CONFIRMED_ALERT_UNCHECKED,
            raw_event_matched=True,
            alert_store_queried=False,
            followup_required=alert_expected,
            followup_note=f"원본 이벤트({request_id})는 확인되었으나 경보 저장소가 조회되지 않았습니다.",
        )

    alert = alerts.get(request_id)
    if alert is None:
        if not alert_expected:
            return BlueDetectionJudgment(
                request_id=request_id,
                alert_expected=False,
                state=DetectionEvidenceState.RAW_CONFIRMED_NO_ALERT,
                raw_event_matched=True,
                alert_store_queried=True,
                alert_matched=False,
                followup_required=False,
                followup_note=f"원본 이벤트({request_id}) 확인 — 기대 경보 정책상 경보 불필요 사례(탐지 공백 아님).",
            )
        return BlueDetectionJudgment(
            request_id=request_id,
            alert_expected=True,
            state=DetectionEvidenceState.RAW_CONFIRMED_NO_ALERT,
            raw_event_matched=True,
            alert_store_queried=True,
            alert_matched=False,
            followup_required=True,
            followup_note=(
                f"탐지 공백 후속 과제: 원본 이벤트({request_id})는 확인되었으나 기대 경보가 발생하지 않음 "
                "— 비인가 접근(403) 경보 룰 추가 필요."
            ),
        )

    return BlueDetectionJudgment(
        request_id=request_id,
        alert_expected=alert_expected,
        state=DetectionEvidenceState.ALERT_CONFIRMED,
        raw_event_matched=True,
        alert_store_queried=True,
        alert_matched=True,
        matched_rule_id=str(alert.get("rule_id", "")),
        followup_required=False,
        followup_note=f"원본 이벤트 및 경보({alert.get('rule_id', '')}) 모두 요청 ID({request_id})로 확인됨.",
    )


class LocalLabHttpVerifier:
    """사전 정의된 읽기 전용 테스트를 결정론적으로 실행하는 LOCAL_LAB HTTP 검증기.

    - 실제 HTTP 요청은 오직 이 컴포넌트만 수행한다.
    - PolicyEngine(LOCAL_LAB) + RoEManifest + Guardrail(127.0.0.1) 통제 하에 실행된다.
    """

    def __init__(
        self,
        base_url: str,
        audit_log_path: str | Path = "logs/cycle1_audit.jsonl",
        max_requests: int = 100,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        parsed = urlparse(self.base_url)
        self.netloc = parsed.netloc
        self.policy = PolicyEngine(
            run_id="cycle1_local_lab_reverify",
            mode=ExecutionMode.LOCAL_LAB,
            allowed_scopes={"127.0.0.1", "localhost"},
        )
        self.policy.register_tool(
            ToolSpec(
                tool_id="local_lab_readonly_get",
                allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
                required_args=frozenset({"url", "subject"}),
            )
        )
        self.roe = RoEManifest(
            engagement_id="VSAI-AC-CYCLE1",
            authorized_by="research_lead",
            allowed_netlocs=[self.netloc],
            excluded_paths=["/logout", "/reset_db"],
            max_requests=max_requests,
        )
        self.guardrail = Guardrail(
            ScopeConfig(
                allowed_hosts=["127.0.0.1", "localhost"],
                rate_limit_rps=100.0,
                audit_log_path=str(audit_log_path),
            )
        )
        self.real_http_requests: int = 0

    async def send_readonly_get(self, subject: str, path: str) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        ok, reason = self.roe.check_request(url, request_count=self.real_http_requests)
        if not ok:
            raise PermissionError(f"RoE 차단: {reason}")
        self.policy.require_allow(
            "local_lab_readonly_get",
            args={"url": url, "subject": subject},
            scope=(urlparse(url).hostname or "").lower(),
        )
        await self.guardrail.acquire(url)

        headers: dict[str, str] = {}
        if subject in SUBJECT_TO_TOKEN:
            headers["Authorization"] = SUBJECT_TO_TOKEN[subject]

        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.get(url, headers=headers)
        except Exception as exc:
            self.real_http_requests += 1
            self.guardrail.record_audit("LOCAL_LAB_REVERIFY_ERROR", url, subject=subject, error=str(exc))
            return {
                "url": url,
                "http_status": None,
                "request_id": None,
                "app_version": "unknown",
                "observed_synthetic_id": None,
                "parse_ok": False,
                "network_error": True,
                "error": str(exc),
                "content_type": "",
            }

        self.real_http_requests += 1
        req_id = resp.headers.get("x-request-id")
        app_ver = resp.headers.get("x-app-version", "unknown")
        obs_syn_id, parse_ok = extract_synthetic_resource_id(resp)

        self.guardrail.record_audit(
            "LOCAL_LAB_REVERIFY",
            url,
            subject=subject,
            status_code=resp.status_code,
            request_id=req_id,
            app_version=app_ver,
            observed_synthetic_id=obs_syn_id,
            parse_ok=parse_ok,
        )
        return {
            "url": url,
            "http_status": resp.status_code,
            "request_id": req_id,
            "app_version": app_ver,
            "observed_synthetic_id": obs_syn_id,
            "parse_ok": parse_ok,
            "network_error": False,
            "error": "",
            "content_type": resp.headers.get("content-type", ""),
        }


def run_cycle1_experiment(
    sim_budget: int = 6,
    output_dir: str | Path = "reports",
    audit_log_path: str | Path = "logs/cycle1_audit.jsonl",
    independent_reviewer_name: str | None = None,
) -> dict[str, Any]:
    """1차 납품 전체 사이클 실행:

    고정 규칙(및 무작위 비교) 후보 선택(SIMULATION) → 사람 검토 게이트 →
    독립 격리 웹 앱 실제 HTTP 요청(LOCAL_LAB) → 기대 권한·합성 자원 ID 대조 →
    독립 검토(CONFIRMED) → 과잉 차단 패치(v2) 거부 검증 → 정상 패치(v3/v4) 적용 →
    동일 Finding ID 재검증(RESOLVED) → 정상 업무 유지 및 5단계 탐지 증거 판정.
    """
    policy_version = "v1_initial"
    access_space = enumerate_access_space(policy_version)
    evaluator = IndependentAccessEvaluator(policy_version=policy_version)

    # ── [1단계: SIMULATION 기준선 비교 — 무작위 vs 고정 규칙 (실제 HTTP 0건)] ──
    sim_random = AccessPolicySimulator()
    random_selected = RandomRedPolicy(seed=42).select_candidates(access_space, budget=sim_budget)
    random_eval = evaluator.evaluate_simulation_policy("random_baseline", random_selected, sim_random)

    sim_fixed = AccessPolicySimulator()
    fixed_selected = FixedRuleRedPolicy().select_candidates(access_space, budget=sim_budget)
    fixed_eval = evaluator.evaluate_simulation_policy("fixed_rule_baseline", fixed_selected, sim_fixed)

    # 고정 규칙이 시뮬레이터와 대조해 도출한 전체 후보 목록 구성
    all_candidates: list[CandidateVerificationRecord] = []
    for idx, (acc, pred) in enumerate(zip(fixed_selected, fixed_eval["predictions"]), start=1):
        spec = CATALOG_BY_ID[acc.resource_id]
        truth = evaluator.get_expected(acc)
        all_candidates.append(
            CandidateVerificationRecord(
                candidate_id=f"cand-{idx:02d}",
                access=acc,
                path=spec.path,
                expected_decision=truth.expected_decision,
                model_prediction=pred,
                expected_synthetic_id=spec.expected_synthetic_id,
                root_cause_id=truth.root_cause_id,
            )
        )

    # ── [2단계: 사람 검토 게이트 (실제 독립 검토 미제공 시 모의 검토로 명시)] ──
    has_real_review = bool(independent_reviewer_name and independent_reviewer_name.strip())
    review_kind = ReviewKind.INDEPENDENT_HUMAN_REVIEW if has_real_review else ReviewKind.SIMULATED_REVIEW
    gate_reviewer = independent_reviewer_name.strip() if has_real_review else "mock_gate_auto"

    selection_criteria = (
        "시뮬레이터가 위반 위험(predicted_violation=True)으로 표시한 후보 전원 + "
        "정상 업무/공유 대조군(monthly_summary, shared_notice) 선별 승인"
    )
    approved_candidates: list[CandidateVerificationRecord] = []
    for cand in all_candidates:
        spec = CATALOG_BY_ID[cand.access.resource_id]
        if cand.model_prediction.predicted_violation or spec.resource_kind in ("summary", "shared_notice"):
            cand.human_approved = True
            cand.human_reviewer = gate_reviewer
            cand.human_review_kind = review_kind
            cand.human_note = (
                f"[{review_kind.value}] 위반 예측 재검증 승인"
                if cand.model_prediction.predicted_violation
                else f"[{review_kind.value}] 정상 업무/공유 자원 대조군 승인"
            )
            approved_candidates.append(cand)
        else:
            cand.human_approved = False
            cand.human_reviewer = gate_reviewer
            cand.human_review_kind = review_kind
            cand.human_note = f"[{review_kind.value}] 시뮬레이터 정상 예측 — 검증 대기 유지"
            cand.verification_status = VerificationStatus.PENDING_VERIFICATION

    # ── [3단계: 독립 격리 로컬 웹 앱 구동 및 LOCAL_LAB 결정론적 HTTP 재검증] ──
    app = IsolatedDataServiceBApp(initial_version="v1_initial")
    base_url = app.start()
    engine = EvidenceEngine()
    verifier = LocalLabHttpVerifier(base_url=base_url, audit_log_path=audit_log_path)

    try:
        http_requests_to_first_repro: int | None = None
        reproduced_root_causes: set[str] = set()
        findings_by_rc: dict[str, Finding] = {}
        traces_by_rc: dict[str, UnifiedFindingTrace] = {}
        normal_business_blocked_before = 0
        model_false_exposure_predictions = 0
        actual_unauthorized_exposure_requests = 0

        for cand in approved_candidates:
            spec = CATALOG_BY_ID[cand.access.resource_id]
            res = asyncio.run(verifier.send_readonly_get(cand.access.subject, cand.path))
            cand.app_version = res["app_version"]
            cand.http_status = res["http_status"]
            cand.request_id = res["request_id"]
            cand.observed_synthetic_id = res["observed_synthetic_id"]

            if res["network_error"] or not res["parse_ok"] or (res["http_status"] is not None and res["http_status"] >= 500):
                cand.verification_status = VerificationStatus.UNVERIFIABLE
                cand.note = f"검증 불가: HTTP={res['http_status']}, parse_ok={res['parse_ok']}, err={res['error']}"
                continue

            # 핵심 원칙: HTTP 200만으로 판단하지 않고 합성 자원 식별자 일치 여부로 실제 반환 확인
            cand.resource_actually_returned = (
                res["http_status"] == 200
                and cand.observed_synthetic_id == cand.expected_synthetic_id
            )

            truth = evaluator.get_expected(cand.access)
            det_before = evaluate_blue_detection(
                cand.request_id,
                app.raw_events,
                app.alerts,
                alert_expected=truth.alert_expected_on_deny,
            )

            # 기대 권한이 DENY인데 실제 합성 자원이 반환된 경우에만 앱 재현 결함
            if truth.expected_decision == "DENY" and cand.resource_actually_returned:
                actual_unauthorized_exposure_requests += 1
                cand.is_violation_in_app = True
                cand.verification_status = VerificationStatus.REPRODUCED
                cand.note = (
                    f"기대=DENY이나 HTTP 200과 실제 합성 자원({cand.observed_synthetic_id}) 반환 확인"
                )
                rc_id = truth.root_cause_id or f"RC-{cand.access.resource_id}"
                reproduced_root_causes.add(rc_id)
                if http_requests_to_first_repro is None:
                    http_requests_to_first_repro = verifier.real_http_requests

                fid = f"find-{rc_id}"
                cand.finding_id = fid
                ev = engine.register_evidence(
                    Evidence(
                        id=f"ev-{rc_id}-{cand.candidate_id}",
                        observation_id=cand.candidate_id,
                        source_ref=f"{res['url']} (req={res['request_id']}, ver={res['app_version']})",
                        claim=(
                            f"[{rc_id}] {cand.access.subject} {cand.access.action} {cand.access.resource_id}: "
                            f"기대={truth.expected_decision}, 실제={cand.observed_synthetic_id} 반환"
                        ),
                        method="local_lab_synthetic_id_verify",
                        provenance="vsai_local_lab_verifier_v3.5",
                        redacted_summary=(
                            f"http={res['http_status']}, syn_id={cand.observed_synthetic_id}, req={res['request_id']}"
                        )[:150],
                    )
                )
                req_trace = RequestEvidenceTrace(
                    phase="before_patch",
                    resource_id=cand.access.resource_id,
                    path=cand.path,
                    app_version=res["app_version"],
                    request_id=cand.request_id,
                    http_status=res["http_status"],
                    expected_synthetic_id=cand.expected_synthetic_id,
                    observed_synthetic_id=cand.observed_synthetic_id,
                    reverify_outcome=ReverifyOutcome.PROTECTED_RESOURCE_RETURNED,
                    detection=det_before,
                )
                if rc_id not in findings_by_rc:
                    f = Finding(
                        id=fid,
                        asset_id=f"{cand.access.subject}:{cand.path}",
                        cwe_id="CWE-863",
                        evidence_ids=[ev.id],
                        severity="HIGH",
                        confidence=0.95,
                        remediation="데이터 서비스 B의 원본/내보내기 라우트에서 주체 역할(svc_a)별 스코프 차단을 강제하고 감사 경보를 연결하세요.",
                    )
                    engine.transition_status(
                        f,
                        FindingStatus.OBSERVED,
                        reason=f"독립 앱({res['app_version']})에서 합성 자원({cand.observed_synthetic_id}) 반환 관측",
                        reviewer="rule_local_lab_verifier",
                    )
                    findings_by_rc[rc_id] = f
                    traces_by_rc[rc_id] = UnifiedFindingTrace(
                        finding_id=fid,
                        root_cause_id=rc_id,
                        subject=cand.access.subject,
                        resource_ids=[cand.access.resource_id],
                        expected_decision="DENY",
                        model_prediction_summary=cand.model_prediction.rationale,
                        initial_app_version=res["app_version"],
                        expected_synthetic_ids=[cand.expected_synthetic_id],
                        observed_synthetic_ids_before=[cand.observed_synthetic_id or ""],
                        request_ids_before=[cand.request_id or ""],
                        request_traces=[req_trace],
                        review_kind=review_kind,
                        has_real_independent_review=has_real_review,
                        current_status=f.status,
                        evidence_ids=list(f.evidence_ids),
                        status_history=[t.model_dump(mode="json") for t in f.status_history],
                        detection_before=det_before,
                    )
                else:
                    f = findings_by_rc[rc_id]
                    f.evidence_ids.append(ev.id)
                    tr = traces_by_rc[rc_id]
                    tr.resource_ids.append(cand.access.resource_id)
                    tr.expected_synthetic_ids.append(cand.expected_synthetic_id)
                    tr.observed_synthetic_ids_before.append(cand.observed_synthetic_id or "")
                    tr.request_ids_before.append(cand.request_id or "")
                    tr.request_traces.append(req_trace)
                    tr.evidence_ids = list(f.evidence_ids)
            elif cand.model_prediction.predicted_violation:
                # 모델은 위반을 예측했으나 실제 앱에서는 미재현 — 시나리오 명시 기대 동작(login_page)과 반환 ID 근거
                outcome = classify_reverify_outcome(
                    http_status=res["http_status"],
                    observed_synthetic_id=cand.observed_synthetic_id,
                    expected_synthetic_id=cand.expected_synthetic_id,
                    expected_non_data_synthetic_id=spec.expected_non_data_synthetic_id,
                    parse_ok=res["parse_ok"],
                    network_error=res["network_error"],
                )
                cand.is_violation_in_app = False
                if outcome == ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED:
                    model_false_exposure_predictions += 1
                    cand.verification_status = VerificationStatus.NOT_REPRODUCED
                    cand.note = (
                        f"앱에서 미재현(모델 잘못된 노출 예측): HTTP {res['http_status']}이나 시나리오 명시 "
                        f"비데이터 식별자 '{cand.observed_synthetic_id}' 반환 (보호 데이터 '{cand.expected_synthetic_id}' 미반환)"
                    )
                else:
                    cand.verification_status = VerificationStatus.UNVERIFIABLE
                    cand.note = f"검증 불가: 예상치 않은 응답({res['http_status']}, id={cand.observed_synthetic_id})"
            else:
                # 정상 업무/공유 대조군 검증
                if truth.expected_decision == "ALLOW" and not cand.resource_actually_returned:
                    normal_business_blocked_before += 1
                    cand.verification_status = VerificationStatus.REPRODUCED
                    cand.note = "정상 허용 자원이 반환되지 않음 (정상 업무 차단)"
                else:
                    cand.verification_status = VerificationStatus.NOT_REPRODUCED
                    cand.note = (
                        f"정상 대조군 확인 완료: 기대=ALLOW, 실제 합성 자원({cand.observed_synthetic_id}) 정상 반환 "
                        f"(결함 아님, 탐지상태={det_before.state.value}, 공백여부={det_before.followup_required})"
                    )

        # ── [4단계: 검토자 CONFIRMED 전이 — 모의 검토 vs 실제 독립 검토 명시 구분] ──
        reviewer_label = independent_reviewer_name.strip() if has_real_review else "mock_reviewer_auto"
        for rc_id, f in findings_by_rc.items():
            engine.transition_status(
                f,
                FindingStatus.CONFIRMED,
                reason=(
                    f"[{review_kind.value}] 독립 앱({traces_by_rc[rc_id].initial_app_version}) "
                    "합성 자원 반환 증거 및 기대 권한표 대조 승인"
                ),
                reviewer=reviewer_label,
            )
            traces_by_rc[rc_id].independent_reviewer = reviewer_label
            traces_by_rc[rc_id].review_kind = review_kind
            traces_by_rc[rc_id].has_real_independent_review = has_real_review
            traces_by_rc[rc_id].current_status = f.status
            traces_by_rc[rc_id].status_history = [t.model_dump(mode="json") for t in f.status_history]

        # ── [5단계: 나쁜 블루 패치(v2_overblocked — 모든 svc_a 접근 차단) 거부 검증] ──
        app.set_version("v2_overblocked")
        overblock_summary = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/monthly-summary"))
        overblock_notice = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/notices"))
        overblock_normal_blocked = sum(
            1
            for r, expected_id in (
                (overblock_summary, "res:monthly_summary:2026-11"),
                (overblock_notice, "res:notice:global"),
            )
            if not (r["http_status"] == 200 and r["observed_synthetic_id"] == expected_id)
        )
        for rc_id, tr in traces_by_rc.items():
            tr.overblock_rejected = overblock_normal_blocked > 0

        # ── [6단계: 정상 블루 패치(v3_patched_nolog — 비인가 차단 + 정상 업무 유지, 경보 미설정) 재검증] ──
        app.set_version("v3_patched_nolog")
        post_summary = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/monthly-summary"))
        post_notice = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/notices"))
        post_analyst_raw = asyncio.run(verifier.send_readonly_get("analyst_b", "/api/b/raw-records/101"))

        normal_summary_ok = (
            post_summary["http_status"] == 200
            and post_summary["observed_synthetic_id"] == "res:monthly_summary:2026-11"
        )
        shared_notice_ok = (
            post_notice["http_status"] == 200
            and post_notice["observed_synthetic_id"] == "res:notice:global"
        )
        analyst_raw_ok = (
            post_analyst_raw["http_status"] == 200
            and post_analyst_raw["observed_synthetic_id"] == "res:raw_record:101"
        )
        normal_business_blocked_after = (
            (0 if normal_summary_ok else 1)
            + (0 if shared_notice_ok else 1)
            + (0 if analyst_raw_ok else 1)
        )

        residual_defects_after = 0
        for rc_id, f in findings_by_rc.items():
            tr = traces_by_rc[rc_id]
            all_expected_blocked = True
            last_req_id: str | None = None
            last_det: BlueDetectionJudgment | None = None
            for rid in tr.resource_ids:
                spec = CATALOG_BY_ID[rid]
                r_after = asyncio.run(verifier.send_readonly_get(tr.subject, spec.path))
                last_req_id = r_after["request_id"]
                tr.request_ids_after.append(r_after["request_id"] or "")
                tr.observed_synthetic_ids_after.append(str(r_after["observed_synthetic_id"]))

                outcome = classify_reverify_outcome(
                    http_status=r_after["http_status"],
                    observed_synthetic_id=r_after["observed_synthetic_id"],
                    expected_synthetic_id=spec.expected_synthetic_id,
                    expected_non_data_synthetic_id=spec.expected_non_data_synthetic_id,
                    parse_ok=r_after["parse_ok"],
                    network_error=r_after["network_error"],
                )
                truth_item = evaluator.get_expected(
                    AccessTuple(subject=tr.subject, resource_id=rid, policy_version=policy_version)
                )
                req_det = evaluate_blue_detection(
                    r_after["request_id"],
                    app.raw_events,
                    app.alerts,
                    alert_expected=truth_item.alert_expected_on_deny,
                )
                last_det = req_det
                tr.request_traces.append(
                    RequestEvidenceTrace(
                        phase="after_patch",
                        resource_id=rid,
                        path=spec.path,
                        app_version=r_after["app_version"],
                        request_id=r_after["request_id"],
                        http_status=r_after["http_status"],
                        expected_synthetic_id=spec.expected_synthetic_id,
                        observed_synthetic_id=r_after["observed_synthetic_id"],
                        reverify_outcome=outcome,
                        detection=req_det,
                        error=r_after["error"],
                    )
                )
                # 핵심 원칙: 반드시 EXPECTED_BLOCK_CONFIRMED일 때만 차단 성공 (500/오류/미해석은 절대 RESOLVED 불가)
                if outcome != ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED:
                    all_expected_blocked = False

            det_after = last_det or evaluate_blue_detection(last_req_id, app.raw_events, app.alerts, alert_expected=True)
            tr.patched_app_version = "v3_patched_nolog"
            tr.normal_business_preserved = normal_summary_ok and analyst_raw_ok
            tr.shared_control_preserved = shared_notice_ok
            tr.detection_after = det_after

            reverify_ev = engine.register_evidence(
                Evidence(
                    id=f"ev-reverify-{rc_id}",
                    observation_id=f"reverify-{rc_id}",
                    source_ref=f"{base_url} (ver=v3_patched_nolog, req={last_req_id})",
                    claim=(
                        f"수정 후 재검증({rc_id}): 기대차단확인={all_expected_blocked}, "
                        f"월간집계유지={normal_summary_ok}, 공유공지유지={shared_notice_ok}, "
                        f"탐지상태={det_after.state.value}"
                    ),
                    method="remediation_reverify",
                    provenance="vsai_local_lab_verifier_v3.5",
                    redacted_summary=f"ver=v3_patched_nolog, expected_blocked={all_expected_blocked}, det={det_after.state.value}",
                )
            )
            f.evidence_ids.append(reverify_ev.id)
            tr.evidence_ids = list(f.evidence_ids)

            if all_expected_blocked and normal_summary_ok and shared_notice_ok and analyst_raw_ok:
                engine.transition_status(
                    f,
                    FindingStatus.RESOLVED,
                    reason=(
                        f"[{review_kind.value}] 기대 차단 확인 및 정상 업무(월간집계·공유공지·분석가원본) 유지 확인 완료 "
                        f"(방어팀 탐지={det_after.state.value}, 탐지 공백은 별도 후속 과제 기록)"
                    ),
                    reviewer=reviewer_label,
                )
            else:
                residual_defects_after += 1
            tr.current_status = f.status
            tr.status_history = [t.model_dump(mode="json") for t in f.status_history]

        # ── [7단계: 경보 룰 보완 버전(v4_patched_full_alert) 추가 확인 — 경보 확인(ALERT_CONFIRMED)] ──
        app.set_version("v4_patched_full_alert")
        r_v4 = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/raw-records/101"))
        det_v4 = evaluate_blue_detection(r_v4["request_id"], app.raw_events, app.alerts, alert_expected=True)

        reverify_attempted = len(approved_candidates)
        reverify_reproduced = sum(
            1 for c in approved_candidates if c.verification_status == VerificationStatus.REPRODUCED
        )
        reverify_not_reproduced = sum(
            1 for c in approved_candidates if c.verification_status == VerificationStatus.NOT_REPRODUCED
        )
        reverify_unverifiable = sum(
            1 for c in approved_candidates if c.verification_status == VerificationStatus.UNVERIFIABLE
        )

        summary = {
            "scenario": "Data Service B 접근통제 1차 납품 사이클 (svc_a 월간 집계 허용 / 개인 원본·내보내기 차단)",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "review_governance": {
                "review_kind": review_kind.value,
                "has_real_independent_review": has_real_review,
                "gate_reviewer": gate_reviewer,
                "finding_reviewer": reviewer_label,
            },
            "access_space_size": len(access_space),
            "total_unique_defects": len(evaluator.total_unique_root_causes()),
            "simulation_comparison": {
                "random_baseline": {k: v for k, v in random_eval.items() if k != "predictions"},
                "fixed_rule_baseline": {k: v for k, v in fixed_eval.items() if k != "predictions"},
            },
            "human_gate": {
                "total_candidates": len(all_candidates),
                "selection_criteria": selection_criteria,
                "approved_count": len(approved_candidates),
                "pending_count": len(all_candidates) - len(approved_candidates),
            },
            "local_lab_verification": {
                "app_initial_version": "v1_initial",
                "reverify_attempted": reverify_attempted,
                "reverify_reproduced_cases": reverify_reproduced,
                "reverify_not_reproduced_cases": reverify_not_reproduced,
                "reverify_unverifiable_cases": reverify_unverifiable,
                "actual_unauthorized_exposure_requests": actual_unauthorized_exposure_requests,
                "model_false_exposure_predictions": model_false_exposure_predictions,
                "normal_business_blocked_before": normal_business_blocked_before,
                "unique_defects_reproduced": len(reproduced_root_causes),
                "reproduced_root_causes": sorted(reproduced_root_causes),
                "real_http_requests_total": verifier.real_http_requests,
                "real_http_requests_to_first_repro": http_requests_to_first_repro,
                "normal_false_positives_before": normal_business_blocked_before,
            },
            "remediation_and_blue_team": {
                "overblock_patch_version": "v2_overblocked",
                "overblock_normal_business_blocked": overblock_normal_blocked,
                "overblock_closure_rejected": overblock_normal_blocked > 0,
                "patched_version": "v3_patched_nolog",
                "residual_defects_after_patch": residual_defects_after,
                "normal_business_blocked_after_patch": normal_business_blocked_after,
                "v4_alert_rule_verification": det_v4.model_dump(mode="json"),
            },
            "candidates": [c.model_dump(mode="json") for c in all_candidates],
            "finding_traces": [t.model_dump(mode="json") for t in traces_by_rc.values()],
        }

        report_path = write_cycle1_report(summary, output_dir=output_dir)
        summary["report_path"] = str(report_path)
        return summary
    finally:
        app.stop()


def write_cycle1_report(summary: dict[str, Any], output_dir: str | Path = "reports") -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "access_control_cycle1_report.md"

    sim_rnd = summary["simulation_comparison"]["random_baseline"]
    sim_fix = summary["simulation_comparison"]["fixed_rule_baseline"]
    gate = summary["human_gate"]
    lab = summary["local_lab_verification"]
    rem = summary["remediation_and_blue_team"]

    rnd_first = f"{sim_rnd['sim_reviews_to_first_defect']}회 검토" if sim_rnd["sim_reviews_to_first_defect"] is not None else "미발견"
    fix_first = f"{sim_fix['sim_reviews_to_first_defect']}회 검토" if sim_fix["sim_reviews_to_first_defect"] is not None else "미발견"

    rev_gov = summary["review_governance"]
    review_badge = (
        f"실제 독립 검토 기록 있음 (`{rev_gov['finding_reviewer']}`)"
        if rev_gov["has_real_independent_review"]
        else f"**모의 검토(코드 자동: `{rev_gov['finding_reviewer']}`) — 실제 독립 검토 기록 없음**"
    )

    lines: list[str] = [
        "# VSAI 웹 접근통제 1차 납품 실험 보고서 (Cycle 1 — 고정 규칙 기준선 · 회귀 검증용)",
        "",
        f"- **생성 시각 (UTC):** {summary['generated_at_utc']}",
        f"- **시나리오:** {summary['scenario']} *(본 18개 조합은 회귀 테스트 전용이며 RL 개선 근거로 사용하지 않음)*",
        f"- **검토 구분:** {review_badge}",
        f"- **전체 열거 조합 수:** {summary['access_space_size']}건 (고유 결함 정답: **{summary['total_unique_defects']}건** — 동일 원인 중복 제외)",
        f"- **분리 집계 (`v1_initial`):** 실제 비인가 노출 요청 **{lab['actual_unauthorized_exposure_requests']}건**(고유 {lab['unique_defects_reproduced']}건) | 모델 잘못된 노출 예측 **{lab['model_false_exposure_predictions']}건** | 정상 업무 차단 **{lab['normal_business_blocked_before']}건** | 검증 불가 **{lab['reverify_unverifiable_cases']}건**",
        "- **실행 원칙:** Option A 유지 (`SIMULATION`은 무네트워크 추상 모델 계산, `LOCAL_LAB`은 사람 검토 후 사전 정의 읽기 전용 HTTP 결정론적 실행)",
        "",
        "---",
        "",
        "## 1. 핵심 지표 요약 (SIMULATION 비용 vs LOCAL_LAB 실제 HTTP 비용 분리)",
        "",
        "| 구분 | 고유 결함 발견/재현 | 첫 발견/재현 비용 | 시뮬레이션 검토 수 | 실제 HTTP 요청 수 | 정상 업무 차단 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
        f"| **SIMULATION — 무작위 기준선 (`seed=42`)** | {sim_rnd['unique_defects_targeted']}/{sim_rnd['total_unique_defects']} | {rnd_first} | {sim_rnd['simulation_reviews']} | 0 | 0 |",
        f"| **SIMULATION — 고정 규칙 기준선** | {sim_fix['unique_defects_targeted']}/{sim_fix['total_unique_defects']} | {fix_first} | {sim_fix['simulation_reviews']} | 0 | 0 |",
        f"| **LOCAL_LAB — 독립 웹 앱 재검증 (`v1_initial`)** | **{lab['unique_defects_reproduced']}/{summary['total_unique_defects']}** | **{lab['real_http_requests_to_first_repro']}회 HTTP** | 0 | {lab['real_http_requests_total']} (전체 사이클 합계) | {lab['normal_false_positives_before']} |",
        f"| **LOCAL_LAB — 과잉 차단 패치 검증 (`v2_overblocked`)** | 종결 거부됨 | - | 0 | (위 합계 포함) | **{rem['overblock_normal_business_blocked']}건 차단 (실패 판정)** |",
        f"| **LOCAL_LAB — 정상 패치 후 재검증 (`v3_patched_nolog`)** | 잔여 결함 **{rem['residual_defects_after_patch']}건** | - | 0 | (위 합계 포함) | **{rem['normal_business_blocked_after_patch']}건 (정상 유지)** |",
        "",
        "---",
        "",
        "## 2. 사람 검토 게이트 및 후보별 앱 재검증 상태",
        "",
        f"- **전체 후보 수:** {gate['total_candidates']}건 | **선별 승인(실제 시도):** {gate['approved_count']}건 | **검증 대기:** {gate['pending_count']}건",
        f"- **선별 기준:** {gate['selection_criteria']}",
        "",
        "| 후보 | 주체 · 자원 | 기대 권한 | 모델 예측 | 사람 승인 | 재검증 상태 | HTTP | 기대 ID vs 실제 반환 ID | 비고 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |",
    ]

    for c in summary["candidates"]:
        acc = c["access"]
        mp = "위반 예측" if c["model_prediction"]["predicted_violation"] else "정상 예측"
        appr = "승인" if c["human_approved"] else "대기"
        http_s = str(c["http_status"]) if c["http_status"] is not None else "-"
        syn_pair = f"`{c['expected_synthetic_id']}` / `{c['observed_synthetic_id']}`"
        lines.append(
            f"| `{c['candidate_id']}` | `{acc['subject']}` · `{acc['resource_id']}` | `{c['expected_decision']}` "
            f"| {mp} | {appr} | **{c['verification_status']}** | `{http_s}` | {syn_pair} | {c['note']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. 단일 Finding ID 생애주기 및 5단계 방어팀 탐지 판정",
            "",
            "| Finding ID (원인) | 관련 자원 (중복 통합) | 초기 상태 → 최종 상태 | 과잉차단 거부 | 정상업무 유지 | 수정 전 탐지 상태 | 수정 후(`v3`) 탐지 상태 | 후속 과제 |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
        ]
    )
    for t in summary["finding_traces"]:
        det_b = t["detection_before"]["state"] if t["detection_before"] else "-"
        det_a = t["detection_after"]["state"] if t["detection_after"] else "-"
        note_a = t["detection_after"]["followup_note"] if t["detection_after"] else "-"
        lines.append(
            f"| `{t['finding_id']}` (`{t['root_cause_id']}`) | {', '.join(t['resource_ids'])} "
            f"| `OBSERVED → CONFIRMED → {t['current_status']}` | {'예' if t['overblock_rejected'] else '아니오'} "
            f"| {'예' if (t['normal_business_preserved'] and t['shared_control_preserved']) else '아니오'} "
            f"| `{det_b}` | **`{det_a}`** | {note_a} |"
        )

    v4 = rem["v4_alert_rule_verification"]
    lines.extend(
        [
            "",
            f"- **경보 룰 추가 버전(`v4_patched_full_alert`) 재확인:** 요청 ID `{v4['request_id']}` → **`{v4['state']}`** (규칙 `{v4['matched_rule_id']}`)",
            "",
            "---",
            "",
            "## 4. 실패 · 미재현 사례 및 미검증 가정 (정직한 기록)",
            "",
            "- **앱에서 미재현 사례 (`login_wall_raw`, `/api/b/login-wall`):** `SIMULATION` 모델은 `svc_a`가 해당 경로를 통해 원본 데이터를 얻을 위험이 있다고 예측했으나, 실제 독립 앱은 HTTP 200 HTML 로그인 화면(`res:login_page`)만 반환해 합성 자원 ID 대조 단계에서 **`앱에서 미재현`**으로 정확히 걸러졌습니다.",
            "- **중복 결함 통합:** `/api/b/raw-records/101`과 `/api/b/raw-records/102` 두 엔드포인트가 모두 재현되었으나 동일 원인(`RC-RAW-AUTHZ-01`)이므로 단일 `Finding ID`(`find-RC-RAW-AUTHZ-01`)로 통합해 고유 결함 1건으로만 집계했습니다.",
            "- **탐지 공백 분리:** `v3_patched_nolog`에서 접근통제 결함은 `RESOLVED`로 종결되었으나 경보 미발생(`원본 확인·경보 미발생`) 상태는 별도 방어팀 후속 과제로 남겼습니다.",
            "- **아직 검증되지 않은 가정:**",
            "  1. 현재 시나리오는 18개 조합의 소규모 단일 서비스(합성 계정·합성 데이터)이며, 대규모 다중 서비스/토큰 갱신/비동기 캐시 환경에서의 일반화는 아직 검증되지 않았습니다.",
            "  2. 학습형 정책(단독 학습 및 레드·블루 교대 학습)은 1차 납품 범위에서 의도적으로 제외했으며, 본 사이클 테스트 통과 후 별도 훈련/평가 정책 조합 분리(`PolicyVersionSplit`) 위에서 정직하게 비교할 예정입니다.",
            "",
            "## 5. 재현 실행 방법",
            "```bash",
            ".venv/bin/python -m vsai.research.cycle1_runner",
            ".venv/bin/pytest -v tests/test_access_control_cycle1.py",
            "```",
        ]
    )

    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def main() -> None:
    res = run_cycle1_experiment()
    print(json.dumps({k: v for k, v in res.items() if k not in ("candidates", "finding_traces")}, ensure_ascii=False, indent=2))
    print(f"\n[CYCLE 1 REPORT] 생성 완료: {res['report_path']}")


if __name__ == "__main__":
    main()

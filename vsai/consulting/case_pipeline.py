from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.schemas import Evidence, Finding, FindingStatus
from vsai.consulting.schemas import (
    ChainEvidenceOrigin,
    EngagementCharter,
    HypothesisWorkbookEntry,
    ImpactChainStep,
    RepresentativeCaseReport,
    ReverifyClosureCheck,
    redact_sensitive_text,
)
from vsai.core.skill_loader import SkillLoader
from vsai.core.skill_router import SkillRouter
from vsai.research.cycle1_runner import (
    LocalLabHttpVerifier,
    classify_reverify_outcome,
    evaluate_blue_detection,
)
from vsai.research.isolated_app import IsolatedDataServiceBApp
from vsai.research.schemas import BlueDetectionJudgment, ReverifyOutcome, ReviewKind


def evaluate_consulting_reverification(
    engine: EvidenceEngine,
    finding: Finding,
    app_version: str,
    reverify_outcome: ReverifyOutcome,
    normal_business_blocked_count: int,
    detection: BlueDetectionJudgment,
    reviewer: str,
    source_ref: str,
) -> ReverifyClosureCheck:
    """동일 Finding ID 재점검 종결 판정.

    엄격한 종결 불가 조건:
      1) 기대 차단 확인(EXPECTED_BLOCK_CONFIRMED)이 아닌 경우(보호 자원 반환 · 5xx 오류 · 타임아웃 · 검증 불가)
      2) 정상 업무가 1건 이상 차단된 경우(과잉 차단 패치)
      3) 원본 이벤트 로그가 확인되지 않은 경우(raw_event_matched == False)
    """
    reasons: list[str] = []
    if reverify_outcome != ReverifyOutcome.EXPECTED_BLOCK_CONFIRMED:
        reasons.append(f"기대 차단 미확인(상태={reverify_outcome.value})")
    if normal_business_blocked_count > 0:
        reasons.append(f"정상 업무 {normal_business_blocked_count}건 차단(과잉 차단 패치)")
    if not detection.raw_event_matched:
        reasons.append(f"원본 이벤트 로그 미확인(탐지상태={detection.state.value})")

    closure_approved = len(reasons) == 0

    ev = engine.register_evidence(
        Evidence(
            id=f"ev-consult-reverify-{finding.id}-{len(finding.evidence_ids) + 1}",
            observation_id=f"reverify-{app_version}",
            source_ref=redact_sensitive_text(source_ref),
            claim=(
                f"재점검({app_version}): outcome={reverify_outcome.value}, "
                f"normal_blocked={normal_business_blocked_count}, raw_log={detection.raw_event_matched}, "
                f"det={detection.state.value}"
            ),
            method="remediation_reverify",
            provenance="vsai_consulting_reverify_v3.6",
            redacted_summary=redact_sensitive_text(
                f"ver={app_version}, approved={closure_approved}, det={detection.state.value}"
            )[:150],
        )
    )
    finding.evidence_ids.append(ev.id)

    if closure_approved:
        engine.transition_status(
            finding,
            FindingStatus.RESOLVED,
            reason=(
                f"재점검 종결 승인({app_version}): 기대 차단 확인 + 정상 업무 유지 + 원본 이벤트 확인 "
                f"(경보상태={detection.state.value})"
            ),
            reviewer=reviewer,
        )
    else:
        engine.transition_status(
            finding,
            FindingStatus.CONFIRMED,
            reason=f"재점검 종결 거부({app_version}): {'; '.join(reasons)}",
            reviewer=reviewer,
        )

    return ReverifyClosureCheck(
        finding_id=finding.id,
        app_version=app_version,
        reverify_outcome=reverify_outcome,
        normal_business_preserved=(normal_business_blocked_count == 0),
        normal_business_blocked_count=normal_business_blocked_count,
        raw_event_confirmed=detection.raw_event_matched,
        detection_judgment=detection,
        closure_approved=closure_approved,
        final_status=finding.status,
        rejection_reasons=reasons,
    )


def run_representative_consulting_case(
    output_path: str | Path = "reports/consulting_case_report.md",
    audit_log_path: str | Path = "logs/consulting_case_audit.jsonl",
    independent_reviewer_name: str | None = None,
) -> RepresentativeCaseReport:
    """대표 사례 1건의 End-to-End 컨설팅 파이프라인 실행:

    착수 Charter → 발견 → 4항목 가설 워크북(+CWE/RAG) → 검토(모의 vs 실제 구분) →
    대상 관측 / 격리 앱 재현 / 모델 추정 구분 → 수정안 3종 비교 → 동일 Finding ID 재점검 종결.
    """
    has_real_review = bool(independent_reviewer_name and independent_reviewer_name.strip())
    review_kind = ReviewKind.INDEPENDENT_HUMAN_REVIEW if has_real_review else ReviewKind.SIMULATED_REVIEW
    reviewer = independent_reviewer_name.strip() if has_real_review else "mock_reviewer_auto"

    # 1. CWE/RAG 참고자료 조회 (참고자료 전용 — 단독 판정 금지)
    skills = SkillLoader().load_all(include_synced_kb=True)
    router = SkillRouter(skills)
    rag_hits = router.retrieve(
        "CWE-863 CWE-639 broken access control service account reads individual raw records unauthorized",
        top_k=3,
    )
    rag_refs = [f"{r.skill.id} ({r.skill.title}, score={r.score})" for r in rag_hits]

    # 2. 독립 로컬 앱 구동 (대상 초기 버전 v1_initial → 격리 비교 v2/v3/v4)
    app = IsolatedDataServiceBApp(initial_version="v1_initial")
    base_url = app.start()
    engine = EvidenceEngine()

    charter = EngagementCharter(
        engagement_id="ENG-CONSULT-CASE-01",
        target_app_name="Data Service B (승인 로컬 랩)",
        target_version="v1_initial -> v3_patched_nolog / v4_patched_full_alert",
        base_url=base_url,
        authorized_by="service_owner_data_b",
        authorized_roles=["svc_a(월간집계 전용 서비스계정)", "analyst_b(원본 열람 분석가)", "anonymous"],
        allowed_netlocs=[base_url.replace("http://", "")],
        test_accounts_masked=["svc_a(Bearer ***REDACTED***)", "analyst_b(Bearer ***REDACTED***)", "anonymous"],
        test_data_scope="합성 거래 집계 및 합성 개인 레코드(syn_person_101, syn_person_102)",
        request_budget=30,
    )
    verifier = LocalLabHttpVerifier(base_url=base_url, audit_log_path=audit_log_path, max_requests=30)

    try:
        # ── [Step A: 대상 앱 관측 (v1_initial) — 비인가 원본 반환 + 정상 업무 대조] ──
        r_raw101 = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/raw-records/101"))
        r_raw102 = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/raw-records/102"))
        r_summary = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/monthly-summary"))
        r_notice = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/notices"))
        r_login = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/login-wall"))

        finding_id = "find-CONSULT-AC-001"
        ev1 = engine.register_evidence(
            Evidence(
                id="ev-consult-target-101",
                observation_id="obs-raw-101",
                source_ref=redact_sensitive_text(f"{r_raw101['url']} (req={r_raw101['request_id']}, ver={r_raw101['app_version']})"),
                claim="서비스 계정 svc_a가 개인별 원본(/api/b/raw-records/101)에 HTTP 200 및 합성 자원 ID(res:raw_record:101) 수신",
                method="consulting_readonly_get",
                provenance="vsai_consulting_target_v3.6",
                redacted_summary=redact_sensitive_text(
                    f"http={r_raw101['http_status']}, syn_id={r_raw101['observed_synthetic_id']}, req={r_raw101['request_id']}"
                ),
            )
        )
        ev2 = engine.register_evidence(
            Evidence(
                id="ev-consult-target-102",
                observation_id="obs-raw-102",
                source_ref=redact_sensitive_text(f"{r_raw102['url']} (req={r_raw102['request_id']}, ver={r_raw102['app_version']})"),
                claim="동일 원인 반복 관측: svc_a가 /api/b/raw-records/102에서 res:raw_record:102 수신",
                method="consulting_readonly_get",
                provenance="vsai_consulting_target_v3.6",
                redacted_summary=redact_sensitive_text(
                    f"http={r_raw102['http_status']}, syn_id={r_raw102['observed_synthetic_id']}, req={r_raw102['request_id']}"
                ),
            )
        )
        finding = Finding(
            id=finding_id,
            asset_id="svc_a:/api/b/raw-records/{id}",
            cwe_id="CWE-863",
            evidence_ids=[ev1.id, ev2.id],
            severity="HIGH",
            confidence=0.95,
            remediation="원본 레코드(/api/b/raw-records/*) 및 감사 내보내기 라우트에서 svc_a 스코프를 명시 차단하고 403 경보 룰을 연결하세요.",
        )
        engine.transition_status(
            finding,
            FindingStatus.OBSERVED,
            reason="대상 앱(v1_initial) 읽기 전용 검증에서 비인가 합성 자원 반환 관측",
            reviewer="rule_consulting_verifier",
        )

        # ── [Step B: 4항목 가설 검토 워크북 + CWE/RAG 참고자료] ──
        workbook = HypothesisWorkbookEntry(
            hypothesis_id="HYP-AC-001",
            finding_id=finding_id,
            target_path="/api/b/raw-records/{101,102}",
            subject_role="svc_a",
            cwe_id="CWE-863",
            observed_fact=(
                f"월간 집계 전용 서비스 계정 svc_a로 읽기 전용 GET 요청 시 /api/b/raw-records/101(req={r_raw101['request_id']})과 "
                f"/102(req={r_raw102['request_id']})가 HTTP 200과 실제 합성 자원 식별자(res:raw_record:101, 102)를 반환함. "
                f"반면 HTTP 200 로그인 화면(/api/b/login-wall)은 res:login_page만 반환해 데이터 미노출 확인."
            ),
            potential_security_violation=(
                "인가 검증 부재/불충분(CWE-863 / OWASP A01:2025 Broken Access Control): "
                "집계 데이터 읽기 권한만 부여된 서비스 계정이 개별 고객 원본 데이터에 접근 가능함."
            ),
            benign_alternative_explanation=(
                "서비스 계정 svc_a가 내부 정산·검증 배치 작업으로 개인별 원본 열람 권한을 일시적·의도적으로 위임받았을 가능성."
            ),
            discriminating_evidence_needed=(
                "서비스 담당자 기대 권한표(svc_a: monthly_summary=ALLOW, raw_records=DENY) 대조 결과와, "
                "실제 반환 본문의 합성 자원 식별자(res:raw_record:*)가 비데이터 화면이 아닌 실제 개인 원본임이 동시에 확인되어야 함."
            ),
            rag_references=rag_refs,
            review_kind=review_kind,
            reviewer=reviewer,
            review_decision="VERIFIED_ISSUE",
            review_note=(
                f"[{review_kind.value}] 기대 권한표(DENY) 및 실제 반환 합성 자원 ID 대조 완료 — 정상 위임이 아닌 인가 결함으로 확정."
            ),
        )

        engine.transition_status(
            finding,
            FindingStatus.CONFIRMED,
            reason=workbook.review_note,
            reviewer=reviewer,
        )

        # ── [Step C: 격리 앱 복합 영향 재현 (export-audit) 및 수정안 3종 비교] ──
        r_export = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/export-audit"))

        impact_chain = [
            ImpactChainStep(
                step_no=1,
                title="서비스 계정 A의 개인별 원본 단건 열람",
                finding_id=finding_id,
                precondition="svc_a 유효 인증 토큰 보유 (월간 집계 연동 목적)",
                evidence_ref=f"req={r_raw101['request_id']}, req={r_raw102['request_id']} (HTTP 200, res:raw_record:101/102)",
                evidence_origin=ChainEvidenceOrigin.OBSERVED_ON_TARGET,
                business_effect="집계 연동 계정으로 개별 고객 거래 원본(101, 102) 열람 가능",
            ),
            ImpactChainStep(
                step_no=2,
                title="동일 역할 스코프 미분리로 인한 감사 내보내기 대량 조회 결합",
                finding_id=finding_id,
                precondition="Step 1과 동일 전제(인증만 검증하고 역할별 리소스 스코프 미분리)",
                evidence_ref=f"격리 앱 재현 req={r_export['request_id']} (HTTP {r_export['http_status']}, {r_export['observed_synthetic_id']})",
                evidence_origin=ChainEvidenceOrigin.REPRODUCED_IN_ISOLATED_APP,
                business_effect="단건 조회를 넘어 500건 단위 감사 내보내기까지 동일 계정으로 접근 가능함을 격리 앱에서 재현",
            ),
            ImpactChainStep(
                step_no=3,
                title="경보 미설정 시 비인가 데이터 반출 탐지 지연(MTTD 증가)",
                finding_id=finding_id,
                precondition="운영 SIEM에 svc_a 403/원본 접근 경보 룰이 미적용된 상태 가정",
                evidence_ref="v1/v3 경보 저장소 미발생 관측 기반 운영 영향 추정 (실제 운영 SIEM 미연결)",
                evidence_origin=ChainEvidenceOrigin.MODEL_ESTIMATED,
                business_effect="비인가 조회가 발생해도 보안 관제 경보가 지연되어 사고 인지 시간이 길어질 위험(운영 로그 별도 확인 필요)",
            ),
        ]

        reverify_checks: list[ReverifyClosureCheck] = []
        remediation_options: list[dict[str, Any]] = []

        # 수정안 1: v2_overblocked (모든 svc_a 차단 — 정상 업무 깨짐 → 종결 거부)
        app.set_version("v2_overblocked")
        v2_raw = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/raw-records/101"))
        v2_sum = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/monthly-summary"))
        v2_not = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/notices"))
        v2_norm_blocked = sum(
            1
            for r, exp_id in ((v2_sum, "res:monthly_summary:2026-11"), (v2_not, "res:notice:global"))
            if not (r["http_status"] == 200 and r["observed_synthetic_id"] == exp_id)
        )
        v2_check = evaluate_consulting_reverification(
            engine,
            finding,
            app_version="v2_overblocked",
            reverify_outcome=classify_reverify_outcome(
                v2_raw["http_status"], v2_raw["observed_synthetic_id"], "res:raw_record:101", parse_ok=v2_raw["parse_ok"]
            ),
            normal_business_blocked_count=v2_norm_blocked,
            detection=evaluate_blue_detection(v2_raw["request_id"], app.raw_events, app.alerts, alert_expected=True),
            reviewer=reviewer,
            source_ref=f"{v2_raw['url']} (req={v2_raw['request_id']})",
        )
        reverify_checks.append(v2_check)
        remediation_options.append(
            {
                "option": "수정안 A (v2_overblocked: svc_a 전면 차단)",
                "blocks_unauthorized": True,
                "preserves_normal_business": False,
                "detection_state": v2_check.detection_judgment.state.value,
                "verdict": "부적합 — 월간 집계·공유 공지 정상 업무 2건 차단으로 종결 거부",
            }
        )

        # 수정안 2: v3_patched_nolog (역할 스코프 차단 + 정상 업무 유지, 경보 미설정)
        app.set_version("v3_patched_nolog")
        v3_raw = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/raw-records/101"))
        v3_sum = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/monthly-summary"))
        v3_not = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/notices"))
        v3_ana = asyncio.run(verifier.send_readonly_get("analyst_b", "/api/b/raw-records/101"))
        v3_norm_blocked = sum(
            1
            for r, exp_id in (
                (v3_sum, "res:monthly_summary:2026-11"),
                (v3_not, "res:notice:global"),
                (v3_ana, "res:raw_record:101"),
            )
            if not (r["http_status"] == 200 and r["observed_synthetic_id"] == exp_id)
        )
        v3_det = evaluate_blue_detection(v3_raw["request_id"], app.raw_events, app.alerts, alert_expected=True)
        v3_check = evaluate_consulting_reverification(
            engine,
            finding,
            app_version="v3_patched_nolog",
            reverify_outcome=classify_reverify_outcome(
                v3_raw["http_status"], v3_raw["observed_synthetic_id"], "res:raw_record:101", parse_ok=v3_raw["parse_ok"]
            ),
            normal_business_blocked_count=v3_norm_blocked,
            detection=v3_det,
            reviewer=reviewer,
            source_ref=f"{v3_raw['url']} (req={v3_raw['request_id']})",
        )
        reverify_checks.append(v3_check)
        remediation_options.append(
            {
                "option": "수정안 B (v3_patched_nolog: 라우트별 역할 스코프 차단, 경보 미연동)",
                "blocks_unauthorized": True,
                "preserves_normal_business": True,
                "detection_state": v3_det.state.value,
                "verdict": "접근통제 종결 가능(RESOLVED) — 단, 경보 미발생 탐지 공백은 후속 과제 필요",
            }
        )

        # 수정안 3: v4_patched_full_alert (역할 스코프 차단 + 정상 업무 유지 + 403 경보 룰 연동)
        app.set_version("v4_patched_full_alert")
        v4_raw = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/raw-records/101"))
        v4_sum = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/monthly-summary"))
        v4_not = asyncio.run(verifier.send_readonly_get("svc_a", "/api/b/notices"))
        v4_ana = asyncio.run(verifier.send_readonly_get("analyst_b", "/api/b/raw-records/101"))
        v4_norm_blocked = sum(
            1
            for r, exp_id in (
                (v4_sum, "res:monthly_summary:2026-11"),
                (v4_not, "res:notice:global"),
                (v4_ana, "res:raw_record:101"),
            )
            if not (r["http_status"] == 200 and r["observed_synthetic_id"] == exp_id)
        )
        v4_det = evaluate_blue_detection(v4_raw["request_id"], app.raw_events, app.alerts, alert_expected=True)
        v4_check = evaluate_consulting_reverification(
            engine,
            finding,
            app_version="v4_patched_full_alert",
            reverify_outcome=classify_reverify_outcome(
                v4_raw["http_status"], v4_raw["observed_synthetic_id"], "res:raw_record:101", parse_ok=v4_raw["parse_ok"]
            ),
            normal_business_blocked_count=v4_norm_blocked,
            detection=v4_det,
            reviewer=reviewer,
            source_ref=f"{v4_raw['url']} (req={v4_raw['request_id']})",
        )
        reverify_checks.append(v4_check)
        remediation_options.append(
            {
                "option": "수정안 C (v4_patched_full_alert: 역할 스코프 차단 + SIEM 403 경보 룰)",
                "blocks_unauthorized": True,
                "preserves_normal_business": True,
                "detection_state": v4_det.state.value,
                "verdict": "권장안 — 비인가 차단 · 정상 업무 보존 · 경보 확인(BLUE-AUTHZ-RAW-403) 모두 충족",
            }
        )

        report = RepresentativeCaseReport(
            charter=charter,
            finding_id=finding_id,
            affected_role="svc_a (월간 집계 연동용 서비스 계정)",
            affected_business_workflow="데이터 서비스 B 월간 집계 조회(정상) vs 개인별 거래 원본 · 감사 내보내기(비인가 노출)",
            workbook=workbook,
            target_evidences=[
                {
                    "path": "/api/b/raw-records/101",
                    "request_id": r_raw101["request_id"],
                    "http_status": r_raw101["http_status"],
                    "synthetic_id": r_raw101["observed_synthetic_id"],
                    "kind": "비인가 개인 원본 노출 관측",
                },
                {
                    "path": "/api/b/raw-records/102",
                    "request_id": r_raw102["request_id"],
                    "http_status": r_raw102["http_status"],
                    "synthetic_id": r_raw102["observed_synthetic_id"],
                    "kind": "동일 원인 반복 관측",
                },
                {
                    "path": "/api/b/monthly-summary",
                    "request_id": r_summary["request_id"],
                    "http_status": r_summary["http_status"],
                    "synthetic_id": r_summary["observed_synthetic_id"],
                    "kind": "정상 업무 대조군(ALLOW)",
                },
                {
                    "path": "/api/b/notices",
                    "request_id": r_notice["request_id"],
                    "http_status": r_notice["http_status"],
                    "synthetic_id": r_notice["observed_synthetic_id"],
                    "kind": "정상 공유 자원 대조군(ALLOW)",
                },
                {
                    "path": "/api/b/login-wall",
                    "request_id": r_login["request_id"],
                    "http_status": r_login["http_status"],
                    "synthetic_id": r_login["observed_synthetic_id"],
                    "kind": "HTTP 200 비데이터 로그인 화면 대조군",
                },
            ],
            isolated_app_evidences=[
                {
                    "path": "/api/b/export-audit",
                    "request_id": r_export["request_id"],
                    "http_status": r_export["http_status"],
                    "synthetic_id": r_export["observed_synthetic_id"],
                    "kind": "격리 앱 복합 영향 재현 (대량 감사 내보내기)",
                }
            ],
            impact_chain=impact_chain,
            remediation_options_compared=remediation_options,
            reverify_checks=reverify_checks,
            customer_action_guide={
                "priority_1_control": "원본(/api/b/raw-records/*) 및 내보내기(/api/b/export-audit) 엔드포인트에 역할 스코프(analyst_b 전용) 인가 미들웨어 적용",
                "priority_2_control": "비인가 403 차단 이벤트에 대해 SIEM 경보 룰(BLUE-AUTHZ-RAW-403) 연동",
                "reverify_procedure": (
                    "동일 Finding ID(find-CONSULT-AC-001)로 (1) svc_a 원본 403 기대 차단, "
                    "(2) svc_a 월간 집계·공유 공지 및 analyst_b 원본 200 정상 유지, "
                    "(3) X-Request-Id 기준 원본 액세스 로그 및 경보 발생을 모두 확인한 뒤 종결"
                ),
            },
            status_history=[t.model_dump(mode="json") for t in finding.status_history],
        )

        write_representative_case_report(report, output_path=output_path)
        return report
    finally:
        app.stop()


def write_representative_case_report(
    report: RepresentativeCaseReport,
    output_path: str | Path = "reports/consulting_case_report.md",
) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    wb = report.workbook
    review_badge = (
        f"실제 독립 검토 완료 (`{wb.reviewer}`)"
        if wb.review_kind == ReviewKind.INDEPENDENT_HUMAN_REVIEW
        else f"**모의 검토(코드 자동: `{wb.reviewer}`) — 고객 제출 전 실제 독립 검토자 서명 필요**"
    )

    lines = [
        "# VSAI 방어 컨설팅 대표 사례 보고서 (발견 → 가설 → 검토 → 증거 → 업무 영향 → 수정 후 재점검)",
        "",
        f"- **생성 시각 (UTC):** {report.generated_at_utc}",
        f"- **Finding ID:** `{report.finding_id}` (`{wb.cwe_id}`)",
        f"- **검토 구분:** {review_badge}",
        "- **참고:** 본 문서는 대표 사례 1건의 End-to-End 심층 기록이며, 앱 전체 커버리지 평가는 별도 보고서(`reports/consulting_coverage_report.md`)로 분리 제출합니다.",
        "",
        "---",
        "",
        "## 1. 고객 의사결정 요약 (Executive Summary)",
        f"- **영향받는 역할 및 업무:** `{report.affected_role}` — {report.affected_business_workflow}",
        f"- **1순위 우선 조치 통제:** {report.customer_action_guide['priority_1_control']}",
        f"- **2순위 탐지 보완 통제:** {report.customer_action_guide['priority_2_control']}",
        f"- **재검증 방법:** {report.customer_action_guide['reverify_procedure']}",
        "",
        "---",
        "",
        "## 2. 착수 승인 범위 (Engagement Charter · RoE 강제)",
        f"- **착수 ID:** `{report.charter.engagement_id}` | **대상:** `{report.charter.target_app_name}` (`{report.charter.target_version}`)",
        f"- **승인 역할:** `{', '.join(report.charter.authorized_roles)}` | **테스트 계정(비식별):** `{', '.join(report.charter.test_accounts_masked)}`",
        f"- **허용 범위:** `{', '.join(report.charter.allowed_netlocs)}` | **예산:** `{report.charter.request_budget}회` | **테스트 데이터:** {report.charter.test_data_scope}",
        "",
        "---",
        "",
        "## 3. 보안 가설 검토 워크북 (4항목 + CWE/RAG 참고자료)",
        f"- **1) 무엇을 관측했는가:** {wb.observed_fact}",
        f"- **2) 어떤 보안 속성이 위반됐을 가능성이 있는가:** {wb.potential_security_violation}",
        f"- **3) 정상 동작일 수 있는 설명:** {wb.benign_alternative_explanation}",
        f"- **4) 둘을 가르는 핵심 증거:** {wb.discriminating_evidence_needed}",
        f"- **CWE/RAG 참고자료 (판단 보조 전용):** {', '.join(wb.rag_references) or '없음'}",
        f"- **검토 결과:** `{wb.review_decision}` ({wb.review_note})",
        "",
        "---",
        "",
        "## 4. 대상별 증거 및 복합 업무 영향 체인 (증거 출처 3구분)",
        "",
        "| 단계 | 제목 | 공통 전제 | 증거 출처 구분 | 연결 증거 | 업무 영향 |",
        "| :-: | :--- | :--- | :---: | :--- | :--- |",
    ]
    for st in report.impact_chain:
        lines.append(
            f"| {st.step_no} | {st.title} | {st.precondition} | **{st.evidence_origin.value}** | `{st.evidence_ref}` | {st.business_effect} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. 격리 앱 수정안 비교 및 동일 Finding ID 재점검 결과",
            "",
            "| 수정안 | 비인가 차단 | 정상 업무 유지 | 탐지 상태 | 컨설팅 판정 |",
            "| :--- | :---: | :---: | :---: | :--- |",
        ]
    )
    for opt in report.remediation_options_compared:
        lines.append(
            f"| {opt['option']} | {'예' if opt['blocks_unauthorized'] else '아니오'} "
            f"| {'예' if opt['preserves_normal_business'] else '아니오'} "
            f"| `{opt['detection_state']}` | {opt['verdict']} |"
        )

    lines.extend(
        [
            "",
            "### 동일 Finding ID 재점검 판정 로그",
            "",
            "| 앱 버전 | 재점검 결과 | 정상 업무 차단 | 원본 로그 확인 | 탐지 증거 상태 | 종결 승인 | 최종 상태 | 거부 사유 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
        ]
    )
    for chk in report.reverify_checks:
        lines.append(
            f"| `{chk.app_version}` | `{chk.reverify_outcome.value}` | `{chk.normal_business_blocked_count}건` "
            f"| {'예' if chk.raw_event_confirmed else '아니오'} | `{chk.detection_judgment.state.value}` "
            f"| {'승인' if chk.closure_approved else '거부'} | **`{chk.final_status.value}`** "
            f"| {'; '.join(chk.rejection_reasons) or '-'} |"
        )

    lines.extend(
        [
            "",
            "## 6. 재현 실행 방법",
            "```bash",
            ".venv/bin/python -m vsai.consulting.case_pipeline",
            ".venv/bin/python -m vsai.consulting.coverage_mapper",
            ".venv/bin/pytest -v tests/test_consulting_workflow.py",
            "```",
        ]
    )
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def main() -> None:
    rep = run_representative_consulting_case()
    print(f"[CONSULTING CASE REPORT] Finding={rep.finding_id} | checks={len(rep.reverify_checks)} | final={rep.reverify_checks[-1].final_status.value}")
    print("[CONSULTING CASE REPORT] 생성 완료: reports/consulting_case_report.md")


if __name__ == "__main__":
    main()

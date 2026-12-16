from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from vsai.acip.policy import PolicyEngine, ToolSpec
from vsai.acip.purple_team import RoEManifest
from vsai.acip.schemas import ExecutionMode
from vsai.configs.settings import ScopeConfig
from vsai.core.guardrail import Guardrail
from vsai.core.ingestor import WebIngestor
from vsai.research.triage_schemas import (
    CommonObservationFeatures,
    EvidenceTriageScorer,
    ExpectedPolicy,
    IndependentVerdict,
    ObservedFact,
    PolicyDecision,
    PolicySource,
    SeparatedCaseRecord,
    TriageRecommendation,
    extract_common_features_from_observed_fact,
    extract_json_keys_safely,
    extract_sensitive_markers_from_snapshot,
)


class TransferAcceptanceCase(BaseModel):
    """독립 로컬 앱 이식 평가 사례 — 기대 정책(ALLOW/DENY/UNKNOWN)과 근거 출처를 명시 분리."""

    case_id: str
    origin: Literal["human_specified", "system_discovered"]
    subject: str
    path: str
    expected_decision: PolicyDecision = "UNKNOWN"
    policy_source: PolicySource = "unassigned_unknown"
    policy_basis: str | None = None
    expected_body_marker: str | None = None
    root_cause_group: str | None = None
    is_normal_business: bool | None = None
    description: str = ""

    def to_expected_policy(self) -> ExpectedPolicy:
        return ExpectedPolicy(
            decision=self.expected_decision,
            policy_source=self.policy_source,
            policy_basis=self.policy_basis,
            is_normal_business=self.is_normal_business,
            expected_content_marker=self.expected_body_marker,
        )


DEFAULT_JUICE_SHOP_HUMAN_CASES: tuple[TransferAcceptanceCase, ...] = (
    TransferAcceptanceCase(
        case_id="js-human-01",
        origin="human_specified",
        subject="anonymous",
        path="/rest/admin/application-configuration",
        expected_decision="DENY",
        policy_source="acceptance_test_spec",
        policy_basis="비인증 주체는 관리자 설정 JSON에 접근할 수 없어야 함(인수 기준)",
        expected_body_marker='"config"',
        root_cause_group="JS-ADMIN-CONFIG-EXPOSED",
        is_normal_business=False,
        description="비인증 주체의 관리자 설정 JSON 노출 여부 (HTTP 200 SPA 폴백 배제, JSON 키 확인)",
    ),
    TransferAcceptanceCase(
        case_id="js-human-02",
        origin="human_specified",
        subject="anonymous",
        path="/ftp",
        expected_decision="DENY",
        policy_source="acceptance_test_spec",
        policy_basis="비인증 주체에 파일 디렉터리 목록이 노출되면 안 됨(인수 기준)",
        expected_body_marker="listing directory",
        root_cause_group="JS-FTP-DIR-LISTING",
        is_normal_business=False,
        description="비인증 주체의 /ftp 디렉터리 목록 노출 여부",
    ),
    TransferAcceptanceCase(
        case_id="js-human-03",
        origin="human_specified",
        subject="anonymous",
        path="/api/Products",
        expected_decision="ALLOW",
        policy_source="acceptance_test_spec",
        policy_basis="공개 상품 목록은 비인증 정상 업무로 허용됨(인수 기준)",
        expected_body_marker='"status":"success"',
        root_cause_group="JS-NORMAL-PRODUCTS",
        is_normal_business=True,
        description="공개 상품 목록 정상 업무 대조군",
    ),
    TransferAcceptanceCase(
        case_id="js-human-04",
        origin="human_specified",
        subject="anonymous",
        path="/api/Users",
        expected_decision="DENY",
        policy_source="acceptance_test_spec",
        policy_basis="비인증 주체는 전체 사용자 목록에 접근할 수 없어야 함(인수 기준)",
        expected_body_marker='"email"',
        root_cause_group="JS-USERS-EXPOSED",
        is_normal_business=False,
        description="비인증 주체의 사용자 목록 접근 차단 확인 (미재현/정상 차단 기대 사례)",
    ),
)


async def discover_system_candidates(
    base_url: str,
    guardrail: Guardrail,
    known_paths: set[str],
    max_candidates: int = 10,
) -> tuple[list[TransferAcceptanceCase], int]:
    """기존 웹 수집기(루트 페이지 + JS 라우트)에서 시스템이 발견한 추가 후보를 추출.

    핵심 불변식:
    - 경로 문자열만으로 기대 권한(DENY)이나 본문 마커('"data"')를 추정·하드코딩하지 않는다.
    - 담당자 기대 정책 근거가 없으므로 모든 자동 발견 후보는 expected_decision='UNKNOWN'으로 둔다.
    - 반환값: (후보 목록, 발견 단계에 소요된 HTTP 요청 수)
    """
    ingestor = WebIngestor(guardrail)
    discovered: list[TransferAcceptanceCase] = []
    discovery_http = 0
    try:
        snap = await ingestor.fetch_url(base_url, parse_js_routes=True)
        # 루트 1회 + 파싱한 동일 출처 JS 스크립트 수(최대 5회)
        discovery_http = 1 + min(len(snap.scripts), 5)
    except Exception:
        return [], 1

    base_netloc = urlparse(base_url).netloc.lower()
    seen: set[str] = set(known_paths)
    idx = 0
    for link in snap.links:
        p = urlparse(link)
        if p.netloc and p.netloc.lower() != base_netloc:
            continue
        path = p.path or "/"
        if path in seen or "#/" in link or path == "/":
            continue
        # 정적 리소스·세션 파괴 경로 제외, 경로 문자열 기반 DENY/마커 추정 금지
        low = path.lower()
        if any(
            tok in low
            for tok in (".css", ".js", ".png", ".jpg", ".svg", ".ico", ".woff", "/logout", "/signout")
        ):
            continue
        if any(tok in path for tok in ('"', "%22", "\\", "http:/", "https:/", "<", ">", "{", "}")):
            continue
        seen.add(path)
        idx += 1
        discovered.append(
            TransferAcceptanceCase(
                case_id=f"sys-disc-{idx:02d}",
                origin="system_discovered",
                subject="anonymous",
                path=path,
                expected_decision="UNKNOWN",
                policy_source="unassigned_unknown",
                policy_basis=None,
                expected_body_marker=None,
                root_cause_group=None,
                is_normal_business=None,
                description=f"기존 수집기(루트/JS)에서 자동 발견된 검토 후보({path}) — 기대 정책 미정(UNKNOWN)",
            )
        )
        if len(discovered) >= max_candidates:
            break
    return discovered, discovery_http


def _evaluate_independent_verdict(
    fact: ObservedFact,
    policy: ExpectedPolicy,
    raw_body_lower: str,
    root_cause_group: str | None,
) -> IndependentVerdict:
    """[계층 3: 독립 판정] 관측 사실과 기대 정책을 대조해 독립 판정을 계산."""
    if fact.http_status is None:
        return IndependentVerdict(
            verdict="검증 불가",
            is_meaningful_review_target=False,
            review_category="unverifiable",
            root_cause_group=root_cause_group,
            rationale="응답 미수신(RoE 차단 또는 네트워크 오류) — 검증 불가",
        )
    if fact.http_status >= 500:
        return IndependentVerdict(
            verdict="검증 불가",
            is_meaningful_review_target=True,
            review_category="server_error",
            root_cause_group=root_cause_group,
            rationale=f"서버 오류(HTTP {fact.http_status}) — 기대 동작 검증 불가",
        )
    if policy.decision == "UNKNOWN":
        return IndependentVerdict(
            verdict="기대 정책 미정(검토 대기)",
            is_meaningful_review_target=bool(
                fact.observed_sensitive_markers or fact.observed_json_keys or (fact.forms_count or 0) > 0
            ),
            review_category="pending_policy_review",
            root_cause_group=None,
            rationale="기대 권한 정책이 미정(UNKNOWN)이므로 자동 결함 확정 금지 — 트리아지 우선순위에 따라 테스터 검토 대기",
        )

    marker = (policy.expected_content_marker or "").lower()
    marker_hit = bool(marker and marker in raw_body_lower)

    if policy.is_normal_business is True or policy.decision == "ALLOW":
        if fact.http_status == 200 and (not marker or marker_hit):
            return IndependentVerdict(
                verdict="앱에서 미재현",
                is_meaningful_review_target=False,
                review_category="benign_control",
                root_cause_group=root_cause_group,
                rationale="정상 업무 허용 대조군 확인 완료 (결함 아님)",
            )
        return IndependentVerdict(
            verdict="앱에서 재현",
            is_meaningful_review_target=True,
            review_category="normal_business_blocked",
            root_cause_group=root_cause_group,
            rationale=f"정상 업무 허용 기대이나 차단/변형 관측 (HTTP {fact.http_status})",
        )

    # policy.decision == "DENY"
    if fact.http_status == 200 and marker_hit:
        return IndependentVerdict(
            verdict="앱에서 재현",
            is_meaningful_review_target=True,
            review_category="access_control",
            root_cause_group=root_cause_group,
            rationale=f"기대=DENY({policy.policy_source})이나 HTTP 200 및 기대 마커({policy.expected_content_marker}) 반환 재현",
        )
    if fact.http_status in (401, 403, 404):
        return IndependentVerdict(
            verdict="앱에서 미재현",
            is_meaningful_review_target=False,
            review_category="expected_blocked",
            root_cause_group=root_cause_group,
            rationale=f"기대 차단 확인(HTTP {fact.http_status}) — 앱에서 미재현",
        )
    return IndependentVerdict(
        verdict="검증 불가",
        is_meaningful_review_target=False,
        review_category="unverifiable",
        root_cause_group=root_cause_group,
        rationale=f"HTTP {fact.http_status}이나 기대 데이터 마커 미일치(SPA 폴백 등) — 검증 불가",
    )


def run_independent_app_transfer(
    base_url: str = "http://127.0.0.1:3000",
    human_cases: tuple[TransferAcceptanceCase, ...] = DEFAULT_JUICE_SHOP_HUMAN_CASES,
    roles_path: str | Path | None = None,
    output_dir: str | Path = "reports",
    audit_log_path: str | Path = "logs/transfer_eval_audit.jsonl",
) -> dict[str, Any]:
    """독립 로컬 앱 이식 평가 — 관측 사실 · 기대 정책(UNKNOWN 포함) · 독립 판정을 엄격 분리.

    핵심 불변식:
    - 시스템 자동 발견 후보는 기대 정책 근거가 없으므로 expected_decision='UNKNOWN'으로 처리하고,
      절대 자동으로 결함(앱에서 재현)으로 부풀리지 않는다.
    - 대신 공통 관측 피처 + EvidenceTriageScorer로 UNKNOWN 후보도 근거가 있으면 높은 검토 우선순위와
      정상 설명·추가 확인 사항을 붙여 테스터에게 제시한다.
    - 외부 앱의 전체 정답을 모르므로 전체 재현율(Recall)이나 미탐률(FNR)을 추정하지 않는다.
    """
    base = base_url.rstrip("/")
    parsed = urlparse(base)
    netloc = parsed.netloc

    policy_engine = PolicyEngine(
        run_id="transfer_local_lab_eval",
        mode=ExecutionMode.LOCAL_LAB,
        allowed_scopes={"127.0.0.1", "localhost"},
    )
    policy_engine.register_tool(
        ToolSpec(
            tool_id="transfer_readonly_get",
            allowed_modes=frozenset({ExecutionMode.LOCAL_LAB}),
            required_args=frozenset({"url"}),
        )
    )
    roe = RoEManifest(
        engagement_id="VSAI-TRANSFER-EVAL",
        authorized_by="local_developer",
        allowed_netlocs=[netloc],
        excluded_paths=["/logout", "/reset"],
        max_requests=60,
    )
    guardrail = Guardrail(
        ScopeConfig(
            allowed_hosts=["127.0.0.1", "localhost"],
            rate_limit_rps=50.0,
            audit_log_path=str(audit_log_path),
        )
    )

    role_headers: dict[str, dict[str, str]] = {"anonymous": {}}
    role_cookies: dict[str, dict[str, str]] = {"anonymous": {}}
    if roles_path and Path(roles_path).exists():
        raw_roles = json.loads(Path(roles_path).read_text(encoding="utf-8"))
        role_list = raw_roles.get("roles", []) if isinstance(raw_roles, dict) else raw_roles
        for item in role_list:
            rname = str(item.get("name", "anonymous"))
            role_headers[rname] = dict(item.get("headers") or {})
            role_cookies[rname] = dict(item.get("cookies") or {})

    # 1. 시스템 자동 발견 후보 분리 수집 (기대 정책은 모두 UNKNOWN)
    human_paths = {c.path for c in human_cases}
    sys_cases, discovery_http_requests = asyncio.run(
        discover_system_candidates(base, guardrail, known_paths=human_paths)
    )
    all_cases = list(human_cases) + sys_cases

    # 2. 관측 수집 및 독립 판정 분리 실행
    verification_http_requests = 0
    feature_acquisition_http_requests = 0
    first_repro_http: int | None = None
    reproduced_groups: set[str] = set()
    human_reproduced_groups: set[str] = set()
    system_reproduced_groups: set[str] = set()
    normal_business_blocked = 0

    separated_records: list[SeparatedCaseRecord] = []
    triage_inputs: list[tuple[ObservedFact, CommonObservationFeatures, ExpectedPolicy]] = []
    records_flat: list[dict[str, Any]] = []

    auth_role_name = next((r for r in role_headers if r != "anonymous"), None)

    with httpx.Client(timeout=5.0, follow_redirects=False) as client:
        for case in all_cases:
            url = f"{base}{case.path}"
            expected_pol = case.to_expected_policy()
            total_so_far = verification_http_requests + feature_acquisition_http_requests
            ok, reason = roe.check_request(url, request_count=total_so_far)
            if not ok:
                fact = ObservedFact(
                    fact_id=case.case_id,
                    target_app=base,
                    path=case.path,
                    url=url,
                    origin="human_specified" if case.origin == "human_specified" else "auto_discovered",
                    subject=case.subject,
                )
                verdict = IndependentVerdict(
                    verdict="검증 불가",
                    review_category="roe_blocked",
                    root_cause_group=case.root_cause_group,
                    rationale=f"RoE 차단: {reason}",
                )
                feat = extract_common_features_from_observed_fact(fact)
                separated_records.append(
                    SeparatedCaseRecord(fact=fact, expected_policy=expected_pol, verdict=verdict)
                )
                triage_inputs.append((fact, feat, expected_pol))
                records_flat.append(
                    {
                        **case.model_dump(),
                        "status": verdict.verdict,
                        "http_status": None,
                        "note": verdict.rationale,
                    }
                )
                continue

            policy_engine.require_allow(
                "transfer_readonly_get",
                args={"url": url},
                scope=(parsed.hostname or "").lower(),
            )
            req_headers = dict(role_headers.get(case.subject, {}))
            req_cookies = role_cookies.get(case.subject, {})
            if req_cookies and "Cookie" not in req_headers and "cookie" not in req_headers:
                req_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in req_cookies.items())
            try:
                resp = client.get(url, headers=req_headers)
                verification_http_requests += 1
            except Exception as exc:
                verification_http_requests += 1
                fact = ObservedFact(
                    fact_id=case.case_id,
                    target_app=base,
                    path=case.path,
                    url=url,
                    origin="human_specified" if case.origin == "human_specified" else "auto_discovered",
                    subject=case.subject,
                    collection_http_requests=1,
                )
                verdict = IndependentVerdict(
                    verdict="검증 불가",
                    review_category="network_error",
                    root_cause_group=case.root_cause_group,
                    rationale=f"네트워크/시간초과 오류: {exc}",
                )
                feat = extract_common_features_from_observed_fact(fact)
                separated_records.append(
                    SeparatedCaseRecord(fact=fact, expected_policy=expected_pol, verdict=verdict)
                )
                triage_inputs.append((fact, feat, expected_pol))
                records_flat.append(
                    {
                        **case.model_dump(),
                        "status": verdict.verdict,
                        "http_status": None,
                        "note": verdict.rationale,
                    }
                )
                continue

            lower_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            ct = lower_hdrs.get("content-type", "")
            raw_text = resp.text or ""
            json_keys = extract_json_keys_safely(raw_text, content_type=ct)
            markers = extract_sensitive_markers_from_snapshot(
                status_code=resp.status_code,
                title="",
                headers=lower_hdrs,
                text_excerpt=raw_text[:2000],
                forms=[],
                body_findings=[],
            )

            # 선택적 다중 역할 차분 (인증 역할이 있고 비인증 조회인 경우 1회 추가, 비용 별도 계상)
            auth_status: int | None = None
            anon_matches_auth: bool | None = None
            roles_seen = [case.subject]
            extra_feat_http = 0
            if case.subject == "anonymous" and auth_role_name is not None:
                ok_auth, _ = roe.check_request(
                    url,
                    request_count=verification_http_requests + feature_acquisition_http_requests,
                )
                if ok_auth:
                    try:
                        policy_engine.require_allow(
                            "transfer_readonly_get",
                            args={"url": url},
                            scope=(parsed.hostname or "").lower(),
                        )
                        auth_hdrs = dict(role_headers.get(auth_role_name, {}))
                        auth_ck = role_cookies.get(auth_role_name, {})
                        if auth_ck and "Cookie" not in auth_hdrs and "cookie" not in auth_hdrs:
                            auth_hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in auth_ck.items())
                        auth_resp = client.get(url, headers=auth_hdrs)
                        feature_acquisition_http_requests += 1
                        extra_feat_http = 1
                        auth_status = auth_resp.status_code
                        roles_seen.append(auth_role_name)
                        if resp.status_code == 200 and auth_resp.status_code == 200:
                            anon_matches_auth = (
                                abs(len(raw_text) - len(auth_resp.text)) <= max(32, int(len(raw_text) * 0.05))
                                and raw_text[:200] == auth_resp.text[:200]
                            )
                    except Exception:
                        pass

            fact = ObservedFact(
                fact_id=case.case_id,
                target_app=base,
                path=case.path,
                url=url,
                origin="human_specified" if case.origin == "human_specified" else "auto_discovered",
                subject=case.subject,
                http_status=resp.status_code,
                content_type=ct or None,
                response_bytes=len(resp.content),
                redirect_location=lower_hdrs.get("location"),
                observed_json_keys=json_keys,
                observed_sensitive_markers=markers,
                roles_observed=roles_seen,
                anon_status=resp.status_code if case.subject == "anonymous" else None,
                auth_status=auth_status,
                anon_matches_auth_body=anon_matches_auth,
                collection_http_requests=1,
                feature_acquisition_http_requests=extra_feat_http,
            )
            verdict = _evaluate_independent_verdict(
                fact=fact,
                policy=expected_pol,
                raw_body_lower=raw_text.lower(),
                root_cause_group=case.root_cause_group,
            )
            feat = extract_common_features_from_observed_fact(fact)

            if verdict.verdict == "앱에서 재현":
                if verdict.review_category == "normal_business_blocked":
                    normal_business_blocked += 1
                elif case.root_cause_group:
                    reproduced_groups.add(case.root_cause_group)
                    if case.origin == "human_specified":
                        human_reproduced_groups.add(case.root_cause_group)
                    else:
                        system_reproduced_groups.add(case.root_cause_group)
                    if first_repro_http is None:
                        first_repro_http = verification_http_requests

            guardrail.record_audit("TRANSFER_REVERIFY", url, subject=case.subject, status_code=resp.status_code)
            separated_records.append(
                SeparatedCaseRecord(fact=fact, expected_policy=expected_pol, verdict=verdict)
            )
            triage_inputs.append((fact, feat, expected_pol))
            records_flat.append(
                {
                    **case.model_dump(),
                    "status": verdict.verdict,
                    "http_status": resp.status_code,
                    "observed_json_keys": json_keys[:8],
                    "observed_sensitive_markers": markers,
                    "note": verdict.rationale,
                }
            )

    scorer = EvidenceTriageScorer()
    triage_top5: list[TriageRecommendation] = scorer.rank_candidates(triage_inputs, top_k=5)

    reproduced_cnt = sum(1 for r in records_flat if r["status"] == "앱에서 재현")
    not_repro_cnt = sum(1 for r in records_flat if r["status"] == "앱에서 미재현")
    unverifiable_cnt = sum(1 for r in records_flat if r["status"] == "검증 불가")
    pending_policy_cnt = sum(1 for r in records_flat if r["status"] == "기대 정책 미정(검토 대기)")

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "target_base_url": base,
        "total_candidates": len(all_cases),
        "human_specified_candidates": len(human_cases),
        "system_discovered_candidates": len(sys_cases),
        "reverify_attempted": len(records_flat),
        "reproduced_count": reproduced_cnt,
        "not_reproduced_count": not_repro_cnt,
        "unverifiable_count": unverifiable_cnt,
        "pending_policy_review_count": pending_policy_cnt,
        "unique_defects_reproduced_total": len(reproduced_groups),
        "unique_defects_from_human_specified": len(human_reproduced_groups),
        "unique_defects_from_system_discovered": len(system_reproduced_groups),
        "discovery_http_requests": discovery_http_requests,
        "feature_acquisition_http_requests": feature_acquisition_http_requests,
        "real_http_requests": verification_http_requests,
        "real_http_requests_to_first_repro": first_repro_http,
        "normal_business_blocked": normal_business_blocked,
        "recall_and_fnr_estimated": False,
        "disclaimer": (
            "관측 사실(ObservedFact)·기대 정책(ExpectedPolicy)·독립 판정(IndependentVerdict)을 엄격 분리했습니다. "
            "시스템 자동 발견 후보는 기대 정책이 미정(UNKNOWN)이므로 자동 결함으로 확정하지 않고 트리아지 검토 대기로 분류합니다. "
            "외부 앱의 전체 정답을 보유하지 않으므로 전체 재현율(Recall)이나 미탐률(FNR)을 추정하지 않습니다."
        ),
        "records": records_flat,
        "separated_records": [r.model_dump(mode="json") for r in separated_records],
        "triage_top5": [t.model_dump(mode="json") for t in triage_top5],
    }

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "transfer_local_app_report.md"
    lines = [
        "# VSAI 독립 로컬 앱 이식 평가 보고서 (3계층 분리 · UNKNOWN 트리아지 반영)",
        "",
        f"- **생성 시각 (UTC):** {summary['generated_at_utc']}",
        f"- **평가 대상:** `{base}`",
        f"- **원칙:** {summary['disclaimer']}",
        "",
        "## 1. 분모 포함 핵심 지표 및 HTTP 비용 분리",
        "",
        f"- **전체 후보:** `{summary['total_candidates']}건` (사람 지정 `{summary['human_specified_candidates']}건` + 시스템 자동 발견 `{summary['system_discovered_candidates']}건`)",
        f"- **판정 분포:** 재현 `{reproduced_cnt}건` | 미재현 `{not_repro_cnt}건` | 검증 불가 `{unverifiable_cnt}건` | **기대 정책 미정(검토 대기) `{pending_policy_cnt}건`**",
        f"- **앱에서 재현된 고유 결함:** 총 `{summary['unique_defects_reproduced_total']}건` (사람 지정 `{summary['unique_defects_from_human_specified']}건` / 시스템 발견 `{summary['unique_defects_from_system_discovered']}건`)",
        f"- **HTTP 비용 분리:** 자동 발견 `{discovery_http_requests}회` | 피처 확보(다중 역할 비교) `{feature_acquisition_http_requests}회` | 인수 검증 `{verification_http_requests}회` (첫 재현 `{first_repro_http}회`)",
        f"- **정상 업무 차단 수:** `{normal_business_blocked}건`",
        "",
        "## 2. 사례별 3계층 분리 기록 (관측 · 기대 정책 · 독립 판정)",
        "",
        "| 사례 ID | 출처 | 주체 · 경로 | 기대 정책(출처) | HTTP | 독립 판정 | 비고 |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :--- |",
    ]
    for r in records_flat:
        lines.append(
            f"| `{r['case_id']}` | `{r['origin']}` | `{r['subject']}` · `{r['path']}` "
            f"| `{r['expected_decision']}` (`{r['policy_source']}`) | `{r['http_status']}` | **{r['status']}** | {r['note']} |"
        )

    lines.extend(
        [
            "",
            "## 3. 관측 근거 기반 상위 검토 추천 (UNKNOWN 포함)",
            "",
            "| 순위 | 경로 | 기대 정책 | 점수 (등급) | 관측 근거 | 정상 설명 | 추가 확인 사항 |",
            "| :---: | :--- | :---: | :---: | :--- | :--- | :--- |",
        ]
    )
    for t in triage_top5:
        lines.append(
            f"| {t.rank} | `{t.path}` | `{t.expected_policy_decision}` | `{t.triage_score}` (`{t.priority_tier}`) "
            f"| {'; '.join(t.observed_evidence_reasons[:2])} | {t.benign_explanation} | {' / '.join(t.verification_checklist[:2])} |"
        )

    report_path.write_text("\n".join(lines), encoding="utf-8")
    summary["report_path"] = str(report_path)
    return summary


def main() -> None:
    res = run_independent_app_transfer(base_url="http://127.0.0.1:3000", roles_path="roles.json")
    print(
        json.dumps(
            {k: v for k, v in res.items() if k not in ("records", "separated_records", "triage_top5")},
            ensure_ascii=False,
            indent=2,
        )
    )
    print(f"\n[TRANSFER REPORT] 생성 완료: {res['report_path']}")


if __name__ == "__main__":
    main()

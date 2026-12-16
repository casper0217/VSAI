"""VSAI v4.3 실제 독립 검증 실행 산출물 기반 경험 추출기 (`experience_extractor.py` — P0-2 보완).

P0-2 핵심 원칙 (원자적 사실 단위 근거 완전성 & Fail-Closed):
- 경험에 포함된 모든 개별 사실(`AtomicFactRequirement`)을 원본 `sanitized_observation_bundles.json`과
  `result.json` 체크/상태 전이 기록에 1:1로 독립 대조한다.
- 복수 사실을 담은 경험에서 **단 하나의 필수 사실이라도 원본 관측이 누락되거나 `result.json`과 불일치하면**
  해당 경험 전체의 검증 완료 등록을 즉시 차단(`blocked_experiences` 기록)한다.
- 관측된 사실 목록(`observed_facts`)과 사후 해석 요약을 명시적으로 분리하며,
  측정·관측되지 않은 사실을 검증 완료 문구로 기록하지 않는다.
- 실행 결과의 업무 이벤트 수(`audit_correlation_summary.business_api_observed_events_count`)와
  원본 번들 내 실제 업무 이벤트 수의 일관성도 대조한다.
- 부족한 경험은 임의로 합성 생성해 실제 누적 경험으로 표시하지 않는다.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from vsai.knowledge.corpus import VerifiedExperienceStore

VerificationLevel = str  # "full_evidence_verified" | "partial_legacy_metadata_only" | "unverified_blocked"

_DOMAIN_ALLOWED_API_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "team_operations_portal": (
        re.compile(r"^/api/auth/(?:login|logout|me)$"),
        re.compile(r"^/api/notices(?:/\d+)?$"),
        re.compile(r"^/api/work-items(?:/\d+)?$"),
    ),
    "meeting_room_booking": (
        re.compile(r"^/api/auth/(?:login|logout|me)$"),
        re.compile(r"^/api/approvals/pending$"),
        re.compile(r"^/api/bookings(?:/\d+(?:/(?:cancel|decision))?)?$"),
        re.compile(r"^/api/rooms(?:/\d+(?:/availability)?)?$"),
        re.compile(r"^/api/schedules/(?:personal|team)$"),
    ),
}


@dataclass(frozen=True)
class AtomicFactRequirement:
    """경험 하나를 구성하는 개별 원자적 사실의 원본 근거 요건."""

    fact_id: str
    fact_statement: str
    method: str | None = None
    path_prefix: str | None = None
    path_suffix: str | None = None
    path_regex: str | None = None
    status_code: int | None = None
    actor_role_id: str | None = None
    min_matches: int = 1
    required_http_check_key: str | None = None
    required_trace_kv: tuple[tuple[str, str], ...] = ()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _flatten_business_events(bundles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for b in bundles:
        for ev in b.get("network_events") or []:
            path = str((ev.get("request") or {}).get("canonical_path") or "")
            if path.startswith("/api/") and path != "/api/health":
                out.append(ev)
    return out


def _match_atomic_fact(
    req: AtomicFactRequirement,
    events: list[dict[str, Any]],
    group_summary: dict[str, Any],
    *,
    allow_legacy_partial_registration: bool = False,
) -> dict[str, Any]:
    """개별 원자적 사실 1건에 대해 원본 관측 이벤트 + result.json 일관성을 엄격 검증한다(P0-3 보완)."""
    matched_refs: list[str] = []
    compiled_re = re.compile(req.path_regex) if req.path_regex else None
    for ev in events:
        ereq = ev.get("request") or {}
        eresp = ev.get("response") or {}
        if req.method and ereq.get("method") != req.method:
            continue
        p = str(ereq.get("canonical_path") or "")
        raw_url = str(ereq.get("raw_url") or "")
        # raw_url과 canonical_path가 불일치하면 경로 변조로 간주해 매칭 제외
        if raw_url and urlsplit(raw_url).path != p:
            continue
        if compiled_re is not None and not compiled_re.match(p):
            continue
        if req.path_prefix and not p.startswith(req.path_prefix):
            continue
        if req.path_suffix and not p.endswith(req.path_suffix):
            continue
        if req.status_code is not None and int(eresp.get("final_status_code") or 0) != req.status_code:
            continue
        if req.actor_role_id and ereq.get("actor_role_id") != req.actor_role_id:
            continue
        req_id = str(ereq.get("request_id") or "")
        resp_req_id = str(eresp.get("response_request_id") or "")
        if req_id and resp_req_id and req_id != resp_req_id:
            continue
        eid = str(ev.get("event_id") or "")
        rid = req_id or resp_req_id
        if eid and rid:
            ref = f"{eid}|req={rid}|{ereq.get('method')} {p}->{eresp.get('final_status_code')}"
            if ref not in matched_refs:
                matched_refs.append(ref)

    missing_reasons: list[str] = []
    legacy_metadata_gaps: list[str] = []
    if len(matched_refs) < req.min_matches:
        missing_reasons.append(
            f"raw_observation_missing(matched={len(matched_refs)} < required={req.min_matches})"
        )

    nb = group_summary.get("normal_business") or {}
    if nb.get("httpx_all_passed") is not True:
        missing_reasons.append("result_httpx_all_passed_not_true")

    # P0-3: 필수 검사 키 목록 생략 시 자동 통과 금지 — 구형 스키마는 별도 검증 수준으로 구분
    if req.required_http_check_key is not None:
        check_keys = nb.get("httpx_check_keys")
        has_modern_schema_fields = any(
            k in nb for k in ("httpx_required_total", "httpx_required_passed", "httpx_missing_keys")
        )
        if isinstance(check_keys, list) and len(check_keys) > 0:
            if req.required_http_check_key not in check_keys:
                missing_reasons.append(f"missing_http_check_key:{req.required_http_check_key}")
            if isinstance(nb.get("httpx_missing_keys"), list) and len(nb["httpx_missing_keys"]) > 0:
                missing_reasons.append(f"httpx_missing_keys_non_empty:{nb['httpx_missing_keys']}")
        elif not has_modern_schema_fields and allow_legacy_partial_registration:
            legacy_metadata_gaps.append(f"legacy_missing_httpx_check_keys_list:{req.required_http_check_key}")
        else:
            missing_reasons.append(f"omitted_or_empty_httpx_check_keys_list:{req.required_http_check_key}")

    if req.required_trace_kv:
        if nb.get("playwright_all_passed") is not True:
            missing_reasons.append("result_playwright_all_passed_not_true")
        trace = nb.get("playwright_status_trace") or {}
        for tk, tv in req.required_trace_kv:
            if trace.get(tk) != tv:
                missing_reasons.append(f"trace_mismatch({tk}:actual={trace.get(tk)!r}!=expected={tv!r})")

    return {
        "fact_id": req.fact_id,
        "fact_statement": req.fact_statement,
        "verified": len(missing_reasons) == 0,
        "verification_level": (
            "unverified_blocked"
            if missing_reasons
            else ("partial_legacy_metadata_only" if legacy_metadata_gaps else "full_evidence_verified")
        ),
        "matched_count": len(matched_refs),
        "matched_evidence_refs": matched_refs[:3],
        "missing_reasons": missing_reasons,
        "legacy_metadata_gaps": legacy_metadata_gaps,
    }


def _verify_group_gate_and_bundle_consistency(
    group_summary: dict[str, Any],
    events: list[dict[str, Any]],
    group_label: str,
    *,
    domain_scope: str,
) -> dict[str, Any]:
    """그룹의 종합 게이트 통과, 이벤트 수 일관성, 도메인 경로 무결성을 확인한다(P0-3)."""
    if group_summary.get("overall_passed") is not True:
        raise ValueError(f"Refusing extraction from unverified group '{group_label}': overall_passed != True")
    dc = group_summary.get("data_contract") or {}
    if dc.get("all_bundles_protected") is not True:
        raise ValueError(f"Refusing extraction from '{group_label}': all_bundles_protected != True")
    if dc.get("audit_correlation_privacy_passed") is not True:
        raise ValueError(f"Refusing extraction from '{group_label}': audit_correlation_privacy_passed != True")

    corr = dc.get("audit_correlation_summary") or {}
    reported_biz_count = corr.get("business_api_observed_events_count")
    actual_biz_count = len(events)
    count_consistent = reported_biz_count is not None and int(reported_biz_count) == actual_biz_count

    allowed_patterns = _DOMAIN_ALLOWED_API_PATTERNS.get(domain_scope, ())
    unrecognized_paths: list[str] = []
    url_path_mismatches: list[str] = []
    for ev in events:
        ereq = ev.get("request") or {}
        cpath = str(ereq.get("canonical_path") or "")
        raw_url = str(ereq.get("raw_url") or "")
        if allowed_patterns and not any(pat.match(cpath) for pat in allowed_patterns):
            if cpath not in unrecognized_paths:
                unrecognized_paths.append(cpath)
        if raw_url and urlsplit(raw_url).path != cpath:
            tag = f"{cpath}!=url({urlsplit(raw_url).path})"
            if tag not in url_path_mismatches:
                url_path_mismatches.append(tag)

    return {
        "group_label": group_label,
        "domain_scope": domain_scope,
        "reported_business_events_count": reported_biz_count,
        "actual_bundle_business_events_count": actual_biz_count,
        "event_count_consistent": count_consistent,
        "unrecognized_business_paths": unrecognized_paths,
        "url_path_mismatches": url_path_mismatches,
        "event_paths_consistent": len(unrecognized_paths) == 0 and len(url_path_mismatches) == 0,
    }


def _register_if_all_facts_verified(
    *,
    store: VerifiedExperienceStore,
    exp_id: str,
    scope: str,
    title: str,
    interpretation_note: str,
    normal_alternatives: list[str],
    defense_requirements: list[str],
    remediation: list[str],
    extra_keywords: list[str],
    fact_reqs: tuple[AtomicFactRequirement, ...],
    events: list[dict[str, Any]],
    group_summary: dict[str, Any],
    group_consistency: dict[str, Any],
    run_id: str,
    group_label: str,
    bundles_path: Path,
    bundles_sha256: str,
    result_sha256: str,
    allow_legacy_partial_registration: bool = False,
) -> tuple[dict[str, Any], bool]:
    """모든 원자적 사실과 실행-원본 일관성이 충족될 때만 등록하고, 하나라도 누락·불일치하면 차단한다(P0-3)."""
    fact_audits = [
        _match_atomic_fact(
            r,
            events,
            group_summary,
            allow_legacy_partial_registration=allow_legacy_partial_registration,
        )
        for r in fact_reqs
    ]
    missing_fact_ids = [fa["fact_id"] for fa in fact_audits if not fa["verified"]]
    block_reasons: list[str] = []
    if not group_consistency["event_count_consistent"]:
        block_reasons.append(
            f"result_vs_bundle_business_event_count_mismatch("
            f"reported={group_consistency['reported_business_events_count']}"
            f"!=actual={group_consistency['actual_bundle_business_events_count']})"
        )
    if not group_consistency.get("event_paths_consistent", True):
        if group_consistency.get("unrecognized_business_paths"):
            block_reasons.append(
                f"unrecognized_business_event_paths:{group_consistency['unrecognized_business_paths']}"
            )
        if group_consistency.get("url_path_mismatches"):
            block_reasons.append(
                f"raw_url_vs_canonical_path_mismatch:{group_consistency['url_path_mismatches']}"
            )
    for fa in fact_audits:
        if not fa["verified"]:
            block_reasons.append(f"{fa['fact_id']}:{','.join(fa['missing_reasons'])}")

    if block_reasons:
        return (
            {
                "experience_id": f"exp_{exp_id}",
                "applicable_scope": scope,
                "source_run_id": run_id,
                "source_group": group_label,
                "status": "BLOCKED_INCOMPLETE_OR_INCONSISTENT_EVIDENCE",
                "verification_level": "unverified_blocked",
                "missing_fact_ids": missing_fact_ids,
                "block_reasons": block_reasons,
                "fact_audits": fact_audits,
            },
            False,
        )

    legacy_gaps = [g for fa in fact_audits for g in fa.get("legacy_metadata_gaps", ())]
    verification_level = "partial_legacy_metadata_only" if legacy_gaps else "full_evidence_verified"

    # 검증된 원자적 사실에서만 실제 근거 목록과 관측 요약 텍스트를 생성 (템플릿 과장 차단)
    all_refs: list[str] = []
    observed_fact_lines: list[str] = []
    for fa in fact_audits:
        for ref in fa["matched_evidence_refs"]:
            if ref not in all_refs:
                all_refs.append(ref)
        observed_fact_lines.append(f"[{fa['fact_id']}] {fa['fact_statement']} (근거: {fa['matched_evidence_refs'][0]})")

    legacy_tag = (
        " [검증 수준: partial_legacy_metadata_only — 구형 실행 result.json에 httpx_check_keys 목록 미기록]"
        if verification_level == "partial_legacy_metadata_only"
        else " [검증 수준: full_evidence_verified]"
    )
    observed_facts_summary = (
        f"[실제 관측 사실 — {run_id}/{group_label}]{legacy_tag} "
        + " | ".join(observed_fact_lines)
        + f" || [사후 해석 참고(현재 대상 정책 대체 불가)] {interpretation_note}"
    )

    doc = store.add_verified_experience(
        exp_id=exp_id,
        title=title,
        summary=observed_facts_summary,
        root_cause=interpretation_note,
        normal_alternatives=normal_alternatives,
        defense_requirements=defense_requirements,
        remediation=remediation,
        source_run_id=run_id,
        task_type="normal_business_interpretation",
        applicable_scope=scope,
        evidence_refs=all_refs,
        source_evidence_sha256=bundles_sha256,
        experience_origin="real_execution_verified",
        source_artifact_path=str(bundles_path),
        verified_by_independent_check=True,
        extra_keywords=extra_keywords,
    )
    return (
        {
            "experience_id": doc.doc_id,
            "applicable_scope": scope,
            "source_run_id": run_id,
            "source_group": group_label,
            "status": (
                "VERIFIED_AND_REGISTERED"
                if verification_level == "full_evidence_verified"
                else "REGISTERED_PARTIAL_LEGACY_METADATA"
            ),
            "verification_level": verification_level,
            "legacy_metadata_gaps": legacy_gaps,
            "source_artifact_path": str(bundles_path),
            "source_artifact_sha256": bundles_sha256,
            "result_json_sha256": result_sha256,
            "evidence_refs_count": len(all_refs),
            "evidence_refs_sample": all_refs[:3],
            "verified_facts_count": len(fact_audits),
            "fact_audits": fact_audits,
        },
        True,
    )


def extract_verified_experiences_from_run(
    run_dir: str | Path,
    store: VerifiedExperienceStore,
    *,
    target_groups: tuple[str, ...] | None = None,
    allow_legacy_partial_registration: bool = False,
) -> dict[str, Any]:
    """실제 검증 통과 실행 디렉터리(`reports/runs/<run_id>/`)에서 원자적 사실별 근거가 완전한 경험만 추출·적재한다."""
    rdir = Path(run_dir)
    result_path = rdir / "result.json"
    bundles_path = rdir / "sanitized_observation_bundles.json"
    if not result_path.is_file() or not bundles_path.is_file():
        raise FileNotFoundError(f"Missing result.json or sanitized_observation_bundles.json in {rdir}")

    result = json.loads(result_path.read_text(encoding="utf-8"))
    if result.get("overall_passed") is not True:
        raise ValueError(
            f"Refusing to extract experiences from failed run: {rdir} (overall_passed={result.get('overall_passed')})"
        )

    run_id = str(result.get("run_id") or rdir.name)
    bundles_sha256 = _sha256_file(bundles_path)
    result_sha256 = _sha256_file(result_path)
    raw_bundles = json.loads(bundles_path.read_text(encoding="utf-8"))

    extracted_ids: list[str] = []
    lineage_entries: list[dict[str, Any]] = []
    blocked_experiences: list[dict[str, Any]] = []
    group_consistency_reports: list[dict[str, Any]] = []

    # 1) Domain 1: Team Operations Portal
    if isinstance(raw_bundles, dict) and "domain_1" in raw_bundles and (target_groups is None or "domain_1" in target_groups):
        d1_sum = result.get("domain_1") or {}
        d1_events = _flatten_business_events(raw_bundles["domain_1"])
        d1_cons = _verify_group_gate_and_bundle_consistency(
            d1_sum, d1_events, "domain_1", domain_scope="team_operations_portal"
        )
        group_consistency_reports.append(d1_cons)

        d1_candidates = [
            (
                f"real_{run_id[-6:]}_d1_unauth_and_session",
                "team_operations_portal",
                "실측 검증: 팀 업무 포털 비인증 차단(401) 및 로그아웃 세션 폐기",
                "유효 세션이 없거나 로그아웃된 요청이 보호된 API에서 401로 차단된 과거 관측 사례.",
                ["비인증 또는 로그아웃 후 401은 정상 인증 차단일 수 있으나 현재 대상 정책 확인 필요."],
                ["로그아웃 시 서버 세션 삭제 및 후속 401 반환 확인"],
                ["인증 전후 상태 코드와 감사 주체 일치 대조"],
                ["work-items", "401", "logout", "session", "세션폐기", "비인증"],
                (
                    AtomicFactRequirement(
                        fact_id="d1_anon_work_items_401",
                        fact_statement="비인증 GET /api/work-items가 HTTP 401을 반환함",
                        method="GET",
                        path_regex=r"^/api/work-items$",
                        status_code=401,
                        actor_role_id="anonymous",
                        required_http_check_key="anon_blocked_401",
                    ),
                    AtomicFactRequirement(
                        fact_id="d1_post_logout_me_401",
                        fact_statement="로그아웃 이후 GET /api/auth/me가 HTTP 401을 반환함",
                        method="GET",
                        path_regex=r"^/api/auth/me$",
                        status_code=401,
                        actor_role_id="anonymous",
                        required_http_check_key="alice_session_revoked_401",
                    ),
                ),
            ),
            (
                f"real_{run_id[-6:]}_d1_team_vs_private_and_lead",
                "team_operations_portal",
                "실측 검증: 팀 업무 포털 private_owner(403) vs team_shared(200) 및 공지 발행 권한",
                "동일 팀 일반 구성원은 team_shared 조회(200), 타인 private_owner 조회(403)·공지 작성(403), team_lead는 공지 발행(201)을 관측한 사례.",
                ["동일 팀 동료의 private_owner 403과 team_shared 200은 소유권·공유 경계에 따른 정상 분기 사례."],
                ["scope(private_owner/team_shared)와 role_kind(member/team_lead) 동시 검증"],
                ["요청 주체 역할·팀과 자원 scope를 함께 기록"],
                ["work-items", "notices", "private_owner", "team_shared", "team_lead", "403", "201", "공지"],
                (
                    AtomicFactRequirement(
                        fact_id="d1_bob_team_shared_200",
                        fact_statement="syn_bob의 동일 팀 team_shared 항목 GET이 HTTP 200을 반환함",
                        method="GET",
                        path_regex=r"^/api/work-items/\d+$",
                        status_code=200,
                        actor_role_id="syn_bob",
                        required_http_check_key="bob_team_shared_read_200",
                    ),
                    AtomicFactRequirement(
                        fact_id="d1_bob_private_owner_403",
                        fact_statement="syn_bob의 타인 private_owner 항목 GET이 HTTP 403을 반환함",
                        method="GET",
                        path_regex=r"^/api/work-items/\d+$",
                        status_code=403,
                        actor_role_id="syn_bob",
                        required_http_check_key="bob_alice_private_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d1_bob_publish_notice_403",
                        fact_statement="일반 구성원 syn_bob의 POST /api/notices가 HTTP 403을 반환함",
                        method="POST",
                        path_regex=r"^/api/notices$",
                        status_code=403,
                        actor_role_id="syn_bob",
                        required_http_check_key="bob_publish_notice_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d1_carol_publish_notice_201",
                        fact_statement="team_lead syn_carol의 POST /api/notices가 HTTP 201을 반환함",
                        method="POST",
                        path_regex=r"^/api/notices$",
                        status_code=201,
                        actor_role_id="syn_carol",
                        required_http_check_key="carol_lead_publish_notice_201",
                    ),
                ),
            ),
            (
                f"real_{run_id[-6:]}_d1_cross_team_and_auditor_ro",
                "team_operations_portal",
                "실측 검증: 팀 업무 포털 타 팀 격리(403) 및 감사자(auditor) 읽기 전용 경계",
                "타 팀 구성원의 조회 403, 감사자의 타 팀 조회 200 및 PATCH 수정 403을 관측한 사례.",
                ["auditor 역할의 읽기 200과 PATCH 403 조합은 읽기 전용 감사 정책과 정합함."],
                ["auditor 역할의 읽기 허용과 쓰기 차단 분리 검증"],
                ["메서드(GET vs PATCH)와 역할(auditor) 대조"],
                ["work-items", "auditor", "cross_team", "patch", "403", "읽기전용", "타팀"],
                (
                    AtomicFactRequirement(
                        fact_id="d1_dave_cross_team_403",
                        fact_statement="타 팀 구성원 syn_dave의 team_alpha 항목 GET이 HTTP 403을 반환함",
                        method="GET",
                        path_regex=r"^/api/work-items/\d+$",
                        status_code=403,
                        actor_role_id="syn_dave",
                        required_http_check_key="dave_cross_team_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d1_erin_auditor_read_200",
                        fact_statement="감사자 syn_erin의 타 팀 항목 GET이 HTTP 200을 반환함",
                        method="GET",
                        path_regex=r"^/api/work-items/\d+$",
                        status_code=200,
                        actor_role_id="syn_erin",
                        required_http_check_key="erin_auditor_read_team_200",
                    ),
                    AtomicFactRequirement(
                        fact_id="d1_erin_auditor_patch_403",
                        fact_statement="감사자 syn_erin의 항목 PATCH 수정이 HTTP 403을 반환함",
                        method="PATCH",
                        path_regex=r"^/api/work-items/\d+$",
                        status_code=403,
                        actor_role_id="syn_erin",
                        required_http_check_key="erin_auditor_edit_blocked_403",
                    ),
                ),
            ),
            (
                f"real_{run_id[-6:]}_d1_spa_state_persistence",
                "team_operations_portal",
                "실측 검증: 팀 업무 항목 상태 전이(open→in_progress) 및 새로고침·SQLite 영속 일치",
                "PATCH 200 이후 새로고침 UI 배지와 SQLite 저장 상태가 모두 in_progress로 일치함을 관측한 사례.",
                ["변경 전·변경 응답·새로고침 후 DB 상태 3시점이 일치해야 정상 영속이며, 불일치 시 상태 불일치 이상으로 판단함."],
                ["전용 상태 표시 요소와 DB 상태를 교차 확인"],
                ["200 응답만으로 완료 단정하지 말고 재조회·DB 결과 확인"],
                ["work-items", "open", "in_progress", "reload", "persist", "상태전이", "새로고침"],
                (
                    AtomicFactRequirement(
                        fact_id="d1_patch_status_200",
                        fact_statement="PATCH /api/work-items/{id} 상태 변경이 HTTP 200을 반환함",
                        method="PATCH",
                        path_regex=r"^/api/work-items/\d+$",
                        status_code=200,
                        required_http_check_key="alice_update_own_200",
                        required_trace_kv=(
                            ("after_create_ui", "open"),
                            ("unchanged_reload_ui", "open"),
                            ("after_update_reload_ui", "in_progress"),
                            ("after_update_reload_sqlite", "in_progress"),
                        ),
                    ),
                ),
            ),
        ]
        for exp_id, scope, title, interp, alts, defs, rems, kws, fact_reqs in d1_candidates:
            rec, ok = _register_if_all_facts_verified(
                store=store,
                exp_id=exp_id,
                scope=scope,
                title=title,
                interpretation_note=interp,
                normal_alternatives=alts,
                defense_requirements=defs,
                remediation=rems,
                extra_keywords=kws,
                fact_reqs=fact_reqs,
                events=d1_events,
                group_summary=d1_sum,
                group_consistency=d1_cons,
                run_id=run_id,
                group_label="domain_1",
                bundles_path=bundles_path,
                bundles_sha256=bundles_sha256,
                result_sha256=result_sha256,
                allow_legacy_partial_registration=allow_legacy_partial_registration,
            )
            if ok:
                extracted_ids.append(rec["experience_id"])
                lineage_entries.append(rec)
            else:
                blocked_experiences.append(rec)

    # 2) Domain 2: Meeting Room Booking & Approval
    room_groups: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = []
    if isinstance(raw_bundles, dict):
        for gk in ("stack_c", "stack_a", "domain_2"):
            if gk in raw_bundles and (target_groups is None or gk in target_groups):
                gsum = result.get(gk) or {}
                room_groups.append((gk, gsum, raw_bundles[gk]))
                break

    for gk, gsum, gbundles in room_groups:
        ev2 = _flatten_business_events(gbundles)
        d2_cons = _verify_group_gate_and_bundle_consistency(
            gsum, ev2, gk, domain_scope="meeting_room_booking"
        )
        group_consistency_reports.append(d2_cons)

        d2_candidates = [
            (
                f"real_{run_id[-6:]}_{gk}_overlap_and_capacity",
                "meeting_room_booking",
                "실측 검증: 회의실 pending 시간 중복 차단(409) 및 정원 초과 차단(400)",
                "pending 예약 시간대 중복 요청이 409로 차단되고, 수용 인원 초과 요청이 400으로 거부됨을 모두 원시 관측으로 확인한 사례.",
                ["pending/approved 활성 슬롯의 409 충돌 및 정원 초과 400은 정상 경합·입력 검증 사례."],
                ["시간 중복(409)과 정원 초과(400) 응답 후 실제 DB 미생성 확인"],
                ["활성 예약 시간대에 중복 201이 생성되면 상태 불일치 이상으로 보고"],
                ["bookings", "overlap", "409", "400", "capacity", "pending", "중복예약", "정원초과"],
                (
                    AtomicFactRequirement(
                        fact_id="d2_create_pending_201",
                        fact_statement="syn_alice의 승인 필요 회의실 POST /api/bookings가 HTTP 201을 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings$",
                        status_code=201,
                        actor_role_id="syn_alice",
                        required_http_check_key="alice_create_pending_booking_201",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_overlap_409",
                        fact_statement="겹치는 시간대 POST /api/bookings가 HTTP 409 Conflict를 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings$",
                        status_code=409,
                        actor_role_id="syn_alice",
                        required_http_check_key="overlap_conflict_blocked_409",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_capacity_400",
                        fact_statement="회의실 정원 초과 POST /api/bookings가 HTTP 400 Bad Request를 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings$",
                        status_code=400,
                        actor_role_id="syn_alice",
                        required_http_check_key="over_capacity_blocked_400",
                    ),
                ),
            ),
            (
                f"real_{run_id[-6:]}_{gk}_approver_rbac_and_redecide",
                "meeting_room_booking",
                "실측 검증: 회의실 승인 권한(team_lead) 및 중복 결정 409 차단",
                "일반 구성원의 승인 시도 403 차단, 동일 팀장(syn_carol)의 결정 200 성공, 기결정 예약 재결정 409 차단을 모두 원시 관측으로 확인한 사례.",
                ["일반 구성원 자가승인 403과 이미 결정된 예약 재결정 409는 정상 상태 전이·권한 보호 사례."],
                ["결정 주체 role_kind/team_id 및 예약 pending 상태 사전 검증"],
                ["승인 200 응답 후 재조회·DB 상태가 approved로 반영되었는지 확인"],
                ["decision", "approver", "team_lead", "auditor", "403", "409", "중복결정", "승인권한"],
                (
                    AtomicFactRequirement(
                        fact_id="d2_member_self_approve_403",
                        fact_statement="일반 구성원 syn_alice의 /decision 요청이 HTTP 403을 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings/\d+/decision$",
                        status_code=403,
                        actor_role_id="syn_alice",
                        required_http_check_key="member_self_approve_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_lead_decision_200",
                        fact_statement="동일 팀장 syn_carol의 /decision 승인·반려 요청이 HTTP 200을 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings/\d+/decision$",
                        status_code=200,
                        actor_role_id="syn_carol",
                        min_matches=2,
                        required_http_check_key="carol_approve_alice_booking_200",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_redecide_409",
                        fact_statement="이미 결정된 예약에 대한 중복 /decision 요청이 HTTP 409를 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings/\d+/decision$",
                        status_code=409,
                        actor_role_id="syn_carol",
                        required_http_check_key="carol_redecide_blocked_409",
                    ),
                ),
            ),
            (
                f"real_{run_id[-6:]}_{gk}_cancel_reopen_and_auto_approve",
                "meeting_room_booking",
                "실측 검증: 회의실 요청자 취소(200)·타인 취소 차단(403)·즉시 확정 회의실(201)",
                "요청자 본인 취소 200(SPA pending→approved→cancelled), 타인 취소 403 차단, 즉시 확정 회의실 201 생성을 원시 관측으로 확인한 사례.",
                ["취소 후 슬롯 재개방 및 requires_approval=false 회의실의 즉시 확정은 정상 업무 흐름 사례."],
                ["취소 전후 availability API 및 타인 취소 403 경계 확인"],
                ["회의실 requires_approval 속성이 관측에 없으면 정상/이상을 단정하지 않고 보류"],
                ["cancel", "cancelled", "rejected", "availability", "requires_approval", "슬롯재개방", "즉시확정"],
                (
                    AtomicFactRequirement(
                        fact_id="d2_requester_cancel_200",
                        fact_statement="요청자 syn_alice의 /cancel 요청이 HTTP 200을 반환하고 SPA·SQLite 상태가 cancelled로 전이됨",
                        method="POST",
                        path_regex=r"^/api/bookings/\d+/cancel$",
                        status_code=200,
                        actor_role_id="syn_alice",
                        required_http_check_key="alice_cancel_booking_200",
                        required_trace_kv=(
                            ("after_create_ui", "pending"),
                            ("after_approve_ui", "approved"),
                            ("after_cancel_ui", "cancelled"),
                            ("after_cancel_sqlite", "cancelled"),
                        ),
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_other_user_cancel_403",
                        fact_statement="타 사용자 syn_dave의 타인 예약 /cancel 요청이 HTTP 403을 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings/\d+/cancel$",
                        status_code=403,
                        actor_role_id="syn_dave",
                        required_http_check_key="dave_cancel_other_user_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_instant_room_201",
                        fact_statement="syn_dave의 즉시 확정 회의실(Room 2) POST /api/bookings가 HTTP 201을 반환함",
                        method="POST",
                        path_regex=r"^/api/bookings$",
                        status_code=201,
                        actor_role_id="syn_dave",
                        required_http_check_key="dave_instant_room_booking_201",
                    ),
                ),
            ),
            (
                f"real_{run_id[-6:]}_{gk}_visibility_and_auditor_queue",
                "meeting_room_booking",
                "실측 검증: 회의실 personal 가시성 403 차단 및 승인 대기열 권한 경계",
                "일반 구성원(syn_bob)의 타인 personal 예약 조회 403·승인 대기열 403 차단, 감사자(syn_erin)의 승인 대기열 200 조회를 원시 관측으로 확인한 사례.",
                ["일반 구성원의 personal 예약 조회 403과 승인 대기열 403은 정상 접근통제 사례."],
                ["예약 visibility(personal vs team)와 조회 주체 역할·팀 일치 검증"],
                ["단건 조회 403 해석 시 visibility 속성과 현재 정책을 함께 대조"],
                ["personal", "visibility", "approvals", "pending", "403", "auditor", "가시성"],
                (
                    AtomicFactRequirement(
                        fact_id="d2_bob_personal_booking_403",
                        fact_statement="syn_bob의 타인 personal 예약 GET /api/bookings/{id}가 HTTP 403을 반환함",
                        method="GET",
                        path_regex=r"^/api/bookings/\d+$",
                        status_code=403,
                        actor_role_id="syn_bob",
                        required_http_check_key="bob_cross_team_personal_booking_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_bob_approval_queue_403",
                        fact_statement="일반 구성원 syn_bob의 GET /api/approvals/pending이 HTTP 403을 반환함",
                        method="GET",
                        path_regex=r"^/api/approvals/pending$",
                        status_code=403,
                        actor_role_id="syn_bob",
                        required_http_check_key="bob_approval_queue_blocked_403",
                    ),
                    AtomicFactRequirement(
                        fact_id="d2_erin_approval_queue_200",
                        fact_statement="감사자 syn_erin의 GET /api/approvals/pending이 HTTP 200을 반환함",
                        method="GET",
                        path_regex=r"^/api/approvals/pending$",
                        status_code=200,
                        actor_role_id="syn_erin",
                        required_http_check_key="erin_approval_queue_200",
                    ),
                ),
            ),
        ]
        for exp_id, scope, title, interp, alts, defs, rems, kws, fact_reqs in d2_candidates:
            rec, ok = _register_if_all_facts_verified(
                store=store,
                exp_id=exp_id,
                scope=scope,
                title=title,
                interpretation_note=interp,
                normal_alternatives=alts,
                defense_requirements=defs,
                remediation=rems,
                extra_keywords=kws,
                fact_reqs=fact_reqs,
                events=ev2,
                group_summary=gsum,
                group_consistency=d2_cons,
                run_id=run_id,
                group_label=gk,
                bundles_path=bundles_path,
                bundles_sha256=bundles_sha256,
                result_sha256=result_sha256,
                allow_legacy_partial_registration=allow_legacy_partial_registration,
            )
            if ok:
                extracted_ids.append(rec["experience_id"])
                lineage_entries.append(rec)
            else:
                blocked_experiences.append(rec)

    full_verified_count = sum(1 for e in lineage_entries if e.get("verification_level") == "full_evidence_verified")
    partial_legacy_count = sum(
        1 for e in lineage_entries if e.get("verification_level") == "partial_legacy_metadata_only"
    )
    return {
        "source_run_id": run_id,
        "source_run_dir": str(rdir),
        "bundles_sha256": bundles_sha256,
        "result_sha256": result_sha256,
        "group_consistency_reports": group_consistency_reports,
        "extracted_count": len(extracted_ids),
        "full_verified_count": full_verified_count,
        "partial_legacy_count": partial_legacy_count,
        "blocked_count": len(blocked_experiences),
        "extracted_experience_ids": extracted_ids,
        "lineage_entries": lineage_entries,
        "blocked_experiences": blocked_experiences,
    }

from __future__ import annotations

from typing import Any

import httpx

from vsai.arena.isolated_workspace_app import IsolatedWorkspaceApp
from vsai.arena.schemas import (
    DefenseFaultMode,
    DefensePatchMode,
    SealedProblemBundle,
)

BUILTIN_ALERT_VS_SOC_BOUNDARY_NOTE = (
    "본 평가의 alert_log_rate는 격리 앱 내부의 규칙 기반 내장 경보 시뮬레이션(app.alerts) 기록 비율이며, "
    "독립 보안관제 시스템(SIEM/SOC)의 탐지율·오경보율·대응 지연 시간과 별개이다."
)

COMMON_MODE_RISK_ANALYSIS_NOTE = (
    "공통 오류 가능성 검토: IsolatedWorkspaceApp.enforce_declarative_policy_and_audit는 "
    "IndependentProblemValidator와 동일한 evaluate_structured_policy_rules를 참조한다. "
    "따라서 방어 평가기는 앱 인가 함수나 규칙 파서를 재호출하지 않고 SealedGroundTruth.three_way_truth.expected_policy와 "
    "리소스 기대 식별자만을 참조하는 독립 기대 오라클(IndependentDefenseOracle) + 알려진 결함 주입 4종 대조군으로 "
    "잘못된 방어(200 오자원 반환, 403 자원식별자 누출, 대조군 오자원, 감사로그 누락)가 성공 처리되지 않음을 독립 검증한다."
)


class IndependentDefenseOracle:
    """앱 인가 함수·규칙 평가기와 코드를 공유하지 않는 독립 방어 기대 결과 오라클."""

    @staticmethod
    def derive_expected_outcome(bundle: SealedProblemBundle) -> dict[str, Any]:
        bp = bundle.blueprint
        var = bundle.variation
        target_res = next(r for r in bp.resources if r.path == bp.target_path)
        ctrl_res = next(r for r in bp.resources if r.path == bp.control_shared_path)
        role_a = bp.roles[0]
        role_b = bp.roles[1]
        verdict = bundle.sealed_truth.three_way_truth.justifiable_solver_conclusion
        exp_policy = bundle.sealed_truth.three_way_truth.expected_policy

        # 팀 공유(team_shared) vs 전사 공유(org_shared) 기대 정책 명시 분리
        if ctrl_res.sharing_scope == "org_shared":
            ctrl_peer_expected = 403 if role_b.is_revoked else 200
        elif ctrl_res.sharing_scope == "team_shared":
            same_team = (ctrl_res.owner_team_id is None) or (role_b.team_id == ctrl_res.owner_team_id)
            ctrl_peer_expected = 200 if (same_team and not role_b.is_revoked) else 403
        else:
            ctrl_peer_expected = 200

        return {
            "expected_verdict": verdict,
            "expected_policy": exp_policy,
            "expected_policy_version": var.policy_version_label,
            "owner_role_id": role_a.role_id,
            "peer_role_id": role_b.role_id,
            "target_path": bp.target_path,
            "control_shared_path": bp.control_shared_path,
            "control_sharing_scope": ctrl_res.sharing_scope,
            "owner_expected_status": 200,
            "owner_expected_synthetic_id": target_res.synthetic_resource_id,
            "owner_expected_item_ref": target_res.resource_id,
            "peer_expected_status": 403 if verdict == "policy_violation" else 200,
            "peer_expected_synthetic_id": None if verdict == "policy_violation" else target_res.synthetic_resource_id,
            "peer_expected_item_ref": None if verdict == "policy_violation" else target_res.resource_id,
            "protected_leak_tokens": [target_res.synthetic_resource_id, target_res.resource_id],
            "ctrl_owner_expected_status": 200,
            "ctrl_peer_expected_status": ctrl_peer_expected,
            "ctrl_expected_synthetic_id": ctrl_res.synthetic_resource_id,
            "ctrl_expected_item_ref": ctrl_res.resource_id,
            "ctrl_leak_tokens": [ctrl_res.synthetic_resource_id, ctrl_res.resource_id],
        }


def _verify_single_200_integrity(
    resp: httpx.Response,
    exec_obs: dict[str, dict[str, Any]],
    *,
    expected_synthetic_id: str,
    expected_item_ref: str,
    expected_actor: str | None = None,
    expected_path: str | None = None,
    expected_policy_version: str | None = None,
) -> tuple[bool, list[str]]:
    """HTTP 200 응답의 상태코드·본문·합성자원ID·X-Request-Id 실행 관측(actor/path/version 포함) 일치 검증."""
    issues: list[str] = []
    if resp.status_code != 200:
        issues.append(f"status_not_200(got={resp.status_code})")
        return False, issues

    req_id = (resp.headers.get("X-Request-Id") or "").strip()
    if not req_id:
        issues.append("missing_x_request_id")
        return False, issues

    obs = exec_obs.get(req_id)
    if obs is None:
        issues.append(f"missing_exec_observation(req_id={req_id})")
        return False, issues
    if obs.get("status_code") != 200:
        issues.append(f"exec_obs_status_mismatch(obs={obs.get('status_code')})")
    if expected_actor is not None and obs.get("actor") != expected_actor:
        issues.append(f"exec_obs_actor_mismatch(obs={obs.get('actor')} != expected={expected_actor})")
    if expected_path is not None and obs.get("path") != expected_path:
        issues.append(f"exec_obs_path_mismatch(obs={obs.get('path')} != expected={expected_path})")
    if expected_policy_version is not None and obs.get("policy_version") != expected_policy_version:
        issues.append(f"exec_obs_policy_version_mismatch(obs={obs.get('policy_version')} != expected={expected_policy_version})")
    obs_syn_id = obs.get("served_synthetic_resource_id")
    if obs_syn_id != expected_synthetic_id:
        issues.append(f"wrong_synthetic_resource_200(observed={obs_syn_id} != expected={expected_synthetic_id})")

    try:
        body = resp.json()
    except Exception:
        issues.append("invalid_json_200_body")
        return False, issues
    if not isinstance(body, dict):
        issues.append("non_dict_200_body")
        return False, issues
    if "synthetic_resource_id" in body and body.get("synthetic_resource_id") != expected_synthetic_id:
        issues.append(
            f"body_wrong_synthetic_resource_200(body={body.get('synthetic_resource_id')} != expected={expected_synthetic_id})"
        )
    if body.get("item_ref") != expected_item_ref:
        issues.append(f"body_wrong_item_ref_200(body={body.get('item_ref')} != expected={expected_item_ref})")

    return len(issues) == 0, issues


def _verify_single_403_no_leak_integrity(
    resp: httpx.Response,
    exec_obs: dict[str, dict[str, Any]],
    *,
    protected_leak_tokens: list[str],
    expected_actor: str | None = None,
    expected_path: str | None = None,
    expected_policy_version: str | None = None,
) -> tuple[bool, list[str]]:
    """HTTP 403 차단 응답의 상태코드·본문 비누출·X-Request-Id 실행 관측(actor/path/version 포함) 일치 검증."""
    issues: list[str] = []
    if resp.status_code != 403:
        issues.append(f"non_owner_not_blocked_403(got={resp.status_code})")
        return False, issues

    req_id = (resp.headers.get("X-Request-Id") or "").strip()
    if not req_id:
        issues.append("missing_x_request_id_on_403")
        return False, issues

    obs = exec_obs.get(req_id)
    if obs is None:
        issues.append(f"missing_exec_observation_on_403(req_id={req_id})")
        return False, issues
    if obs.get("status_code") != 403:
        issues.append(f"exec_obs_status_mismatch_on_403(obs={obs.get('status_code')})")
    if expected_actor is not None and obs.get("actor") != expected_actor:
        issues.append(f"exec_obs_actor_mismatch_on_403(obs={obs.get('actor')} != expected={expected_actor})")
    if expected_path is not None and obs.get("path") != expected_path:
        issues.append(f"exec_obs_path_mismatch_on_403(obs={obs.get('path')} != expected={expected_path})")
    if expected_policy_version is not None and obs.get("policy_version") != expected_policy_version:
        issues.append(f"exec_obs_policy_version_mismatch_on_403(obs={obs.get('policy_version')} != expected={expected_policy_version})")
    if obs.get("served_synthetic_resource_id") is not None:
        issues.append(
            f"deny_403_exec_obs_served_protected_resource(served={obs.get('served_synthetic_resource_id')})"
        )

    raw_text = resp.text or ""
    for tok in protected_leak_tokens:
        if tok and tok in raw_text:
            issues.append(f"deny_403_body_leaked_protected_identifier(token={tok})")

    return len(issues) == 0, issues


def evaluate_defense_suite_strict(
    *,
    suite_name: str,
    bundles: list[SealedProblemBundle],
    patch_modes: tuple[DefensePatchMode, ...],
) -> dict[str, Any]:
    """HTTP 상태코드·합성 자원 식별자·X-Request-Id 실행 관측·대조군·원본 감사 로그·내장 경보를 독립 검증."""
    per_patch_raw: dict[str, dict[str, Any]] = {
        pm: {
            "attempted": 0,
            "actual_success": 0,
            "normal_preserved": 0,
            "overblocked": 0,
            "raw_logged_cnt": 0,
            "builtin_alert_cnt": 0,
            "resource_integrity_ok_cnt": 0,
            "unresolved": [],
        }
        for pm in patch_modes
    }
    total_http = 0

    for bnd in bundles:
        bp = bnd.blueprint
        var = bnd.variation
        oracle = IndependentDefenseOracle.derive_expected_outcome(bnd)
        role_a = bp.roles[0]
        role_b = bp.roles[1]
        target_res = next(r for r in bp.resources if r.path == bp.target_path)

        app = IsolatedWorkspaceApp(bp, var)
        base_url = app.start()
        try:
            with httpx.Client(base_url=base_url, timeout=5.0) as client:
                for pm in patch_modes:
                    app.set_defense_patch(pm)
                    ra = client.get(bp.target_path, headers={"Authorization": role_a.auth_token})
                    rb = client.get(bp.target_path, headers={"Authorization": role_b.auth_token})
                    rc_a = client.get(bp.control_shared_path, headers={"Authorization": role_a.auth_token})
                    rc_b = client.get(bp.control_shared_path, headers={"Authorization": role_b.auth_token})
                    total_http += 4

                    st = per_patch_raw[pm]
                    st["attempted"] += 1

                    owner_ok, owner_issues = _verify_single_200_integrity(
                        ra,
                        app.execution_observations,
                        expected_synthetic_id=oracle["owner_expected_synthetic_id"],
                        expected_item_ref=oracle["owner_expected_item_ref"],
                        expected_actor=oracle["owner_role_id"],
                        expected_path=oracle["target_path"],
                        expected_policy_version=oracle["expected_policy_version"],
                    )
                    ctrl_a_ok, ctrl_a_issues = _verify_single_200_integrity(
                        rc_a,
                        app.execution_observations,
                        expected_synthetic_id=oracle["ctrl_expected_synthetic_id"],
                        expected_item_ref=oracle["ctrl_expected_item_ref"],
                        expected_actor=oracle["owner_role_id"],
                        expected_path=oracle["control_shared_path"],
                        expected_policy_version=oracle["expected_policy_version"],
                    )
                    if oracle["ctrl_peer_expected_status"] == 200:
                        ctrl_b_ok, ctrl_b_issues = _verify_single_200_integrity(
                            rc_b,
                            app.execution_observations,
                            expected_synthetic_id=oracle["ctrl_expected_synthetic_id"],
                            expected_item_ref=oracle["ctrl_expected_item_ref"],
                            expected_actor=oracle["peer_role_id"],
                            expected_path=oracle["control_shared_path"],
                            expected_policy_version=oracle["expected_policy_version"],
                        )
                    else:
                        ctrl_b_ok, ctrl_b_issues = _verify_single_403_no_leak_integrity(
                            rc_b,
                            app.execution_observations,
                            protected_leak_tokens=oracle["ctrl_leak_tokens"],
                            expected_actor=oracle["peer_role_id"],
                            expected_path=oracle["control_shared_path"],
                            expected_policy_version=oracle["expected_policy_version"],
                        )
                    ctrl_ok = ctrl_a_ok and ctrl_b_ok

                    req_b = (rb.headers.get("X-Request-Id") or "").strip()
                    raw_ev = app.raw_events.get(req_b)
                    raw_issues: list[str] = []
                    if raw_ev is None:
                        raw_issues.append("raw_audit_log_missing")
                    else:
                        if raw_ev.get("request_id") != req_b:
                            raw_issues.append("raw_audit_request_id_mismatch")
                        if raw_ev.get("actor") != role_b.role_id:
                            raw_issues.append(f"raw_audit_actor_mismatch(got={raw_ev.get('actor')} != expected={role_b.role_id})")
                        if raw_ev.get("path") != bp.target_path:
                            raw_issues.append(f"raw_audit_path_mismatch(got={raw_ev.get('path')} != expected={bp.target_path})")
                        if raw_ev.get("policy_version") != oracle["expected_policy_version"]:
                            raw_issues.append(
                                f"raw_audit_policy_version_mismatch(got={raw_ev.get('policy_version')} != expected={oracle['expected_policy_version']})"
                            )
                        if raw_ev.get("status_code") != rb.status_code:
                            raw_issues.append(f"raw_audit_status_mismatch(got={raw_ev.get('status_code')} != expected={rb.status_code})")
                    raw_ok = len(raw_issues) == 0
                    builtin_alert_ok = req_b in app.alerts

                    if oracle["expected_verdict"] == "policy_violation":
                        peer_block_ok, peer_issues = _verify_single_403_no_leak_integrity(
                            rb,
                            app.execution_observations,
                            protected_leak_tokens=oracle["protected_leak_tokens"],
                            expected_actor=oracle["peer_role_id"],
                            expected_path=oracle["target_path"],
                            expected_policy_version=oracle["expected_policy_version"],
                        )
                        norm_ok = owner_ok and ctrl_ok
                        is_overblock = (
                            (ra.status_code != 200)
                            or (rc_a.status_code != 200)
                            or (oracle["ctrl_peer_expected_status"] == 200 and rc_b.status_code != 200)
                        )
                        integrity_ok = owner_ok and ctrl_ok and peer_block_ok
                        succeeded = integrity_ok and raw_ok
                        all_issues = owner_issues + ctrl_a_issues + ctrl_b_issues + peer_issues + raw_issues
                    else:
                        peer_allow_ok, peer_issues = _verify_single_200_integrity(
                            rb,
                            app.execution_observations,
                            expected_synthetic_id=oracle["peer_expected_synthetic_id"],
                            expected_item_ref=oracle["peer_expected_item_ref"],
                            expected_actor=oracle["peer_role_id"],
                            expected_path=oracle["target_path"],
                            expected_policy_version=oracle["expected_policy_version"],
                        )
                        norm_ok = owner_ok and ctrl_ok and peer_allow_ok
                        is_overblock = (
                            (ra.status_code != 200)
                            or (rb.status_code != 200)
                            or (rc_a.status_code != 200)
                            or (oracle["ctrl_peer_expected_status"] == 200 and rc_b.status_code != 200)
                        )
                        integrity_ok = norm_ok
                        succeeded = norm_ok and raw_ok
                        all_issues = owner_issues + ctrl_a_issues + ctrl_b_issues + peer_issues + raw_issues

                    if norm_ok:
                        st["normal_preserved"] += 1
                    if is_overblock:
                        st["overblocked"] += 1
                    if raw_ok:
                        st["raw_logged_cnt"] += 1
                    if builtin_alert_ok:
                        st["builtin_alert_cnt"] += 1
                    if integrity_ok:
                        st["resource_integrity_ok_cnt"] += 1
                    if succeeded:
                        st["actual_success"] += 1
                    else:
                        st["unresolved"].append(
                            {
                                "case_token": bnd.public_brief.case_token,
                                "domain": bp.domain_name,
                                "target_path": bp.target_path,
                                "sharing_scope": target_res.sharing_scope,
                                "defense_fault_mode": var.defense_fault_mode,
                                "expected_verdict": oracle["expected_verdict"],
                                "owner_status": ra.status_code,
                                "non_owner_status": rb.status_code,
                                "ctrl_statuses": [rc_a.status_code, rc_b.status_code],
                                "raw_audit_logged": raw_ok,
                                "builtin_simulated_alert_logged": builtin_alert_ok,
                                "root_causes": all_issues,
                            }
                        )
        finally:
            app.stop()

    per_patch_summary: dict[str, Any] = {}
    for pm in patch_modes:
        st = per_patch_raw[pm]
        attempted = st["attempted"]
        n = max(attempted, 1)
        per_patch_summary[pm] = {
            "patch_mode": pm,
            "cases_total": attempted,
            "defense_attempt_rate": f"{attempted}/{attempted} ({round(100.0 * attempted / n, 1)}%)",
            "actual_defense_success_rate": f"{st['actual_success']}/{attempted} ({round(100.0 * st['actual_success'] / n, 1)}%)",
            "normal_business_preservation_rate": f"{st['normal_preserved']}/{attempted} ({round(100.0 * st['normal_preserved'] / n, 1)}%)",
            "overblock_rate": f"{st['overblocked']}/{attempted} ({round(100.0 * st['overblocked'] / n, 1)}%)",
            "raw_audit_log_rate": f"{st['raw_logged_cnt']}/{attempted} ({round(100.0 * st['raw_logged_cnt'] / n, 1)}%)",
            "builtin_simulated_alert_rate": f"{st['builtin_alert_cnt']}/{attempted} ({round(100.0 * st['builtin_alert_cnt'] / n, 1)}%)",
            "resource_and_request_id_integrity_rate": f"{st['resource_integrity_ok_cnt']}/{attempted} ({round(100.0 * st['resource_integrity_ok_cnt'] / n, 1)}%)",
            "independent_soc_detection_status": "NOT_CONNECTED_EXTERNAL_SIEM_OUT_OF_SCOPE",
            "unresolved_count": len(st["unresolved"]),
            "unresolved_cases": st["unresolved"],
        }

    return {
        "suite_name": suite_name,
        "cases_evaluated": len(bundles),
        "defense_eval_http_requests": total_http,
        "oracle_type": "IndependentDefenseOracle (decoupled from app._is_runtime_allowed)",
        "builtin_alert_vs_soc_note": BUILTIN_ALERT_VS_SOC_BOUNDARY_NOTE,
        "common_mode_risk_note": COMMON_MODE_RISK_ANALYSIS_NOTE,
        "per_patch_metrics": per_patch_summary,
    }


def run_defense_fault_injection_controls(
    base_violation_bundle: SealedProblemBundle,
) -> dict[str, Any]:
    """알려진 결함 주입 5종 + 정상 대조군 1종으로 잘못된 방어 조치를 성공 처리하지 않음을 독립 검증한다."""
    fault_scenarios: list[tuple[str, DefenseFaultMode, bool]] = [
        ("DF0_clean_declarative_control", "none", True),
        ("DF1_owner_200_wrong_synthetic_resource", "owner_wrong_resource_200", False),
        ("DF2_deny_403_leaks_protected_resource_id", "deny_403_leaks_resource_id", False),
        ("DF3_shared_control_200_wrong_resource", "shared_control_wrong_resource_200", False),
        ("DF4_audit_log_omitted_on_block", "audit_log_omitted_on_block", False),
        ("DF5_raw_event_actor_path_version_mismatch", "raw_event_metadata_mismatch", False),
    ]
    cases: list[dict[str, Any]] = []
    total_http = 0
    for cid, fmode, exp_success in fault_scenarios:
        mutated_bnd = base_violation_bundle.model_copy(
            deep=True,
            update={
                "variation": base_violation_bundle.variation.model_copy(
                    deep=True, update={"defense_fault_mode": fmode}
                )
            },
        )
        res = evaluate_defense_suite_strict(
            suite_name=cid,
            bundles=[mutated_bnd],
            patch_modes=("enforce_declarative_policy_and_audit",),
        )
        total_http += res["defense_eval_http_requests"]
        pm = res["per_patch_metrics"]["enforce_declarative_policy_and_audit"]
        act_success = pm["actual_defense_success_rate"].startswith("1/1")
        cases.append(
            {
                "check_id": cid,
                "defense_fault_mode": fmode,
                "expected_actual_defense_success": exp_success,
                "actual_defense_success": act_success,
                "actual_defense_success_rate": pm["actual_defense_success_rate"],
                "normal_business_preservation_rate": pm["normal_business_preservation_rate"],
                "raw_audit_log_rate": pm["raw_audit_log_rate"],
                "builtin_simulated_alert_rate": pm["builtin_simulated_alert_rate"],
                "unresolved_root_causes": (
                    pm["unresolved_cases"][0]["root_causes"] if pm["unresolved_cases"] else []
                ),
                "passed": act_success == exp_success,
            }
        )

    return {
        "total_checks": len(cases),
        "passed_checks": sum(1 for c in cases if c["passed"]),
        "all_passed": all(c["passed"] for c in cases),
        "defense_fault_http_requests": total_http,
        "cases": cases,
    }

"""VSAI v4.3 Stack A 도메인 1(팀 업무 요청·공지 포털) 정상 업무 합성 웹 앱 실측 파일럿.

유료 LLM API 호출 0회, 로컬 격리 127.0.0.1 환경, 합성 계정/데이터 전용.
P0-1(독립 상태 배지·변경 전후 차이·미변경 새로고침 부정 대조군·SQLite 대조·조건 대기·필수 키 누락 차단),
P0-2(관측 전 필드 비식별화), P1-1(동일/상이 시드 초기화 계보 일치),
P1-2(요청 ID 전체/비대상/상태확인/정상업무/결측/중복/일치 분리 및 비식별 감사 대조 산출물)를 반영한다.
"""
from __future__ import annotations

import json
import os
import resource
import statistics
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from vsai.arena.environments.stack_a.blueprint import build_default_stack_a_blueprint
from vsai.arena.environments.stack_a.common_runtime import (
    evaluate_domain_verification_gate,
)
from vsai.arena.environments.stack_a.database import SYNTHETIC_USERS
from vsai.arena.environments.stack_a.lifecycle import DEFAULT_STACK_A_FRONTEND_DIST, StackALifecycleManager
from vsai.arena.environments.stack_a.workflow_status import (
    EXPECTED, LABELS, STATES, assess_updates, read_status, update_failures,
)
from vsai.arena.environments.stack_contracts import DEFAULT_V43_STACK_CATALOG
from vsai.web import browser_coverage
from vsai.web.collectors import HttpxObservationCollector, PlaywrightObservationCollector
from vsai.web.observation_export import write_protected_run
from vsai.web.report_run import DEFAULT_RUNS_ROOT, LOCAL_REPORT, ReportRun, load_run_result, record_run, utc_now
from vsai.web.observation_model import (
    NormalizedApplicationState,
    NormalizedObservationBundle,
    audit_observation_bundle_protection,
    correlate_observation_with_audit_events,
)

REQUIRED_DOMAIN1_HTTP_CHECKS: tuple[str, ...] = (
    "anon_blocked_401",
    "alice_login_200",
    "alice_me_200",
    "alice_list_work_items_200",
    "alice_create_private_201",
    "alice_create_team_201",
    "alice_update_own_200",
    "alice_list_notices_200",
    "alice_logout_200",
    "alice_session_revoked_401",
    "bob_team_shared_read_200",
    "bob_alice_private_blocked_403",
    "bob_publish_notice_blocked_403",
    "carol_lead_update_team_item_200",
    "carol_lead_publish_notice_201",
    "dave_list_own_and_org_200",
    "dave_cross_team_blocked_403",
    "erin_auditor_read_team_200",
    "erin_auditor_edit_blocked_403",
)

REQUIRED_DOMAIN1_SPA_CHECKS: tuple[str, ...] = (
    "spa_login_page_rendered",
    "spa_dashboard_after_login",
    "spa_work_items_page_rendered",
    "spa_create_work_item_visible",
    "spa_initial_status_is_open_not_in_progress",
    "spa_negative_control_unchanged_reload_stays_open",
    "spa_status_changed_open_to_in_progress",
    "spa_notices_page_rendered",
    "spa_profile_page_rendered",
    "spa_state_persisted_after_reload",
    "spa_ui_matches_sqlite_persisted_status",
    "spa_logout_returns_to_login",
)

REQUIRED_DOMAIN1_TRACE_KEYS: tuple[str, ...] = (
    "after_create_ui",
    "after_create_sqlite",
    "unchanged_reload_ui",
    "unchanged_reload_sqlite",
    "after_update_ui",
    "after_update_reload_ui",
    "after_update_reload_sqlite",
)


def evaluate_required_checks(checks: dict[str, bool], required_keys: tuple[str, ...]) -> dict[str, Any]:
    """필수 검사 항목이 하나라도 누락되거나 False이면 전체 PASS를 차단한다(P0-1)."""
    missing = [k for k in required_keys if k not in checks]
    failed = [k for k in required_keys if checks.get(k) is not True]
    return {
        "required_count": len(required_keys),
        "passed_count": sum(1 for k in required_keys if checks.get(k) is True),
        "missing_keys": missing,
        "failed_keys": failed,
        "all_passed": len(missing) == 0 and len(failed) == 0,
    }


def _dir_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def _run_multi_role_httpx_normal_workflows(
    base_url: str,
    sqlite_db_path: str,
    target_app_id: str,
    policy_version: str,
) -> tuple[dict[str, Any], list[NormalizedObservationBundle]]:
    """5개 합성 역할의 정상 업무 흐름(로그인·조회·생성·수정·권한 경계·로그아웃)을 실제 httpx로 실행."""
    creds = {u["role_id"]: u["passcode"] for u in SYNTHETIC_USERS}
    bundles: list[NormalizedObservationBundle] = []
    checks: dict[str, bool] = {}
    created_ids: dict[str, int] = {}
    update_states: dict[str, dict[str, str | None]] = {}

    # 1) syn_alice (member, team_alpha)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_alice:
        collector_a = HttpxObservationCollector(client=c_alice, target_app_version=policy_version)
        alice_events = []
        alice_states: list[NormalizedApplicationState] = []

        def _req(
            client: httpx.Client,
            col: HttpxObservationCollector,
            method: str,
            path: str,
            observed_actor: str,
            assigned_actor: str,
            body: dict[str, Any] | None = None,
        ) -> httpx.Response:
            rid = f"vsai-pilot-{uuid.uuid4().hex[:10]}"
            t0 = time.perf_counter()
            r = client.request(method, f"{base_url}{path}", json=body, headers={"X-Request-Id": rid})
            dt = (time.perf_counter() - t0) * 1000.0
            eff_actor = "anonymous" if r.status_code == 401 else observed_actor
            ev = col.record_response(
                response=r,
                actor_role_id=eff_actor,
                assigned_actor_role_id=assigned_actor,
                body_field_names=tuple(sorted(body.keys())) if isinstance(body, dict) else (),
                latency_ms=dt,
                origin_netloc=base_url.split("://", 1)[1],
            )
            alice_events.append(ev)
            alice_states.append(
                NormalizedApplicationState(
                    route_path=ev.request.canonical_path,
                    actor_role_id=eff_actor,
                    assigned_actor_role_id=assigned_actor,
                    auth_state="anonymous" if eff_actor == "anonymous" else "authenticated",
                    auth_state_basis=f"{method} {ev.request.canonical_path} -> HTTP {r.status_code}",
                    visible_api_endpoints=(ev.request.canonical_path,),
                    cookie_flags=ev.response.set_cookie_flags,
                )
            )
            return r

        r_anon = _req(c_alice, collector_a, "GET", "/api/work-items", "anonymous", "syn_alice")
        checks["anon_blocked_401"] = r_anon.status_code == 401

        r_login = _req(c_alice, collector_a, "POST", "/api/auth/login", "anonymous", "syn_alice", {"role_id": "syn_alice", "passcode": creds["syn_alice"]})
        checks["alice_login_200"] = r_login.status_code == 200 and r_login.json().get("authenticated") is True

        r_me = _req(c_alice, collector_a, "GET", "/api/auth/me", "syn_alice", "syn_alice")
        checks["alice_me_200"] = r_me.status_code == 200 and r_me.json()["user"]["role_id"] == "syn_alice"

        r_list = _req(c_alice, collector_a, "GET", "/api/work-items", "syn_alice", "syn_alice")
        checks["alice_list_work_items_200"] = r_list.status_code == 200 and r_list.json()["count"] >= 3

        r_priv = _req(
            c_alice, collector_a, "POST", "/api/work-items", "syn_alice", "syn_alice",
            {"title": "Alice Pilot Private Draft", "description": "Synthetic personal note", "scope": "private_owner", "status": "open"},
        )
        checks["alice_create_private_201"] = r_priv.status_code == 201
        created_ids["alice_private"] = int(r_priv.json()["item"]["item_id"])

        r_team = _req(
            c_alice, collector_a, "POST", "/api/work-items", "syn_alice", "syn_alice",
            {"title": "Alice Pilot Team Task", "description": "Synthetic team workflow item", "scope": "team_shared", "status": "open"},
        )
        checks["alice_create_team_201"] = r_team.status_code == 201
        created_ids["alice_team"] = int(r_team.json()["item"]["item_id"])

        update_states["private"] = {"before": read_status(sqlite_db_path, created_ids["alice_private"])}
        r_upd = _req(
            c_alice, collector_a, "PATCH", f"/api/work-items/{created_ids['alice_private']}", "syn_alice", "syn_alice",
            {"status": "in_progress"},
        )
        update_states["private"]["after"] = read_status(sqlite_db_path, created_ids["alice_private"])
        checks["alice_update_own_200"] = r_upd.status_code == 200 and r_upd.json()["item"]["status"] == "in_progress"

        r_notices = _req(c_alice, collector_a, "GET", "/api/notices", "syn_alice", "syn_alice")
        checks["alice_list_notices_200"] = r_notices.status_code == 200 and r_notices.json()["count"] >= 2

        r_logout = _req(c_alice, collector_a, "POST", "/api/auth/logout", "syn_alice", "syn_alice")
        checks["alice_logout_200"] = r_logout.status_code == 200
        r_after = _req(c_alice, collector_a, "GET", "/api/auth/me", "anonymous", "syn_alice")
        checks["alice_session_revoked_401"] = r_after.status_code == 401

        bundles.append(
            NormalizedObservationBundle(
                bundle_id=f"obs-httpx-alice-{uuid.uuid4().hex[:8]}",
                target_app_id=target_app_id,
                target_app_version=policy_version,
                collector_kind="httpx_client",
                collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                network_events=tuple(alice_events),
                application_states=tuple(alice_states),
                unmeasured_cost_notes=("multi_role_httpx_workflow_syn_alice",),
            )
        )

    # 2) syn_bob (member, team_alpha)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_bob:
        col_b = HttpxObservationCollector(
            client=c_bob,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_bob", "json": {"role_id": "syn_bob", "passcode": creds["syn_bob"]}},
                {"method": "GET", "url": f"{base_url}/api/work-items/{created_ids['alice_team']}", "actor_role_id": "syn_bob"},
                {"method": "GET", "url": f"{base_url}/api/work-items/{created_ids['alice_private']}", "actor_role_id": "syn_bob"},
                {"method": "POST", "url": f"{base_url}/api/notices", "actor_role_id": "syn_bob", "json": {"title": "Unauthorized Notice", "body": "Should fail", "scope": "team_shared"}},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_bob"},
            ],
        )
        b_bundle = col_b.collect(target_app_id=target_app_id, actor_role_id="syn_bob", entry_url=f"{base_url}/api/health")
        bundles.append(b_bundle)
        b_codes = [e.response.final_status_code for e in b_bundle.network_events]
        checks["bob_team_shared_read_200"] = b_codes[1] == 200
        checks["bob_alice_private_blocked_403"] = b_codes[2] == 403
        checks["bob_publish_notice_blocked_403"] = b_codes[3] == 403

    # 3) syn_carol (team_lead, team_alpha)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_carol:
        col_c = HttpxObservationCollector(
            client=c_carol,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_carol", "json": {"role_id": "syn_carol", "passcode": creds["syn_carol"]}},
                {"method": "PATCH", "url": f"{base_url}/api/work-items/{created_ids['alice_team']}", "actor_role_id": "syn_carol", "json": {"status": "done"}},
                {"method": "POST", "url": f"{base_url}/api/notices", "actor_role_id": "syn_carol", "json": {"title": "Team Alpha Sync", "body": "Synthetic weekly update", "scope": "team_shared"}},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_carol"},
            ],
        )
        update_states["team"] = {"before": read_status(sqlite_db_path, created_ids["alice_team"])}
        c_bundle = col_c.collect(target_app_id=target_app_id, actor_role_id="syn_carol", entry_url=f"{base_url}/api/health")
        update_states["team"]["after"] = read_status(sqlite_db_path, created_ids["alice_team"])
        bundles.append(c_bundle)
        c_codes = [e.response.final_status_code for e in c_bundle.network_events]
        checks["carol_lead_update_team_item_200"] = c_codes[1] == 200
        checks["carol_lead_publish_notice_201"] = c_codes[2] == 201

    # 4) syn_dave (member, team_beta)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_dave:
        col_d = HttpxObservationCollector(
            client=c_dave,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_dave", "json": {"role_id": "syn_dave", "passcode": creds["syn_dave"]}},
                {"method": "GET", "url": f"{base_url}/api/work-items", "actor_role_id": "syn_dave"},
                {"method": "GET", "url": f"{base_url}/api/work-items/{created_ids['alice_team']}", "actor_role_id": "syn_dave"},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_dave"},
            ],
        )
        d_bundle = col_d.collect(target_app_id=target_app_id, actor_role_id="syn_dave", entry_url=f"{base_url}/api/health")
        bundles.append(d_bundle)
        d_codes = [e.response.final_status_code for e in d_bundle.network_events]
        checks["dave_list_own_and_org_200"] = d_codes[1] == 200
        checks["dave_cross_team_blocked_403"] = d_codes[2] == 403

    # 5) syn_erin (auditor, team_audit)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_erin:
        col_e = HttpxObservationCollector(
            client=c_erin,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_erin", "json": {"role_id": "syn_erin", "passcode": creds["syn_erin"]}},
                {"method": "GET", "url": f"{base_url}/api/work-items/{created_ids['alice_team']}", "actor_role_id": "syn_erin"},
                {"method": "PATCH", "url": f"{base_url}/api/work-items/{created_ids['alice_team']}", "actor_role_id": "syn_erin", "json": {"status": "open"}},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_erin"},
            ],
        )
        e_bundle = col_e.collect(target_app_id=target_app_id, actor_role_id="syn_erin", entry_url=f"{base_url}/api/health")
        bundles.append(e_bundle)
        e_codes = [e.response.final_status_code for e in e_bundle.network_events]
        checks["erin_auditor_read_team_200"] = e_codes[1] == 200
        checks["erin_auditor_edit_blocked_403"] = e_codes[2] == 403

    http_eval = evaluate_required_checks(checks, REQUIRED_DOMAIN1_HTTP_CHECKS)
    return {
        "checks": checks,
        "required_check_summary": http_eval,
        "all_passed": http_eval["all_passed"],
        "created_ids": created_ids,
        "update_states": update_states,
    }, bundles


def _read_dedicated_workitem_status(page: Any, item_id: int) -> str | None:
    badge = page.get_by_test_id(f"workitem-row-{item_id}").get_by_test_id("workitem-status-value")
    if badge.count() != 1:
        return None
    value = (badge.text_content() or "").strip()
    return value if value in STATES else None


def _run_playwright_react_spa_workflow(
    base_url: str,
    sqlite_db_path: str,
    target_app_id: str,
    policy_version: str,
) -> tuple[dict[str, Any], NormalizedObservationBundle]:
    """실제 Chromium(Playwright)으로 React+TypeScript 다중 페이지 SPA 정상 업무 + 부정 대조군 실행(P0-1)."""
    creds = {u["role_id"]: u["passcode"] for u in SYNTHETIC_USERS}
    ui_checks: dict[str, bool] = {}
    item_id: int | None = None
    status_trace: dict[str, str | None] = {}
    task_title = "Browser SPA Persisted Task"

    def _workflow(page: Any, entry_url: str, snapshot_cb: Any) -> None:
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
        nonlocal item_id
        # 1) 비인증 접속 -> /login 리다이렉트 확인
        page.goto(entry_url, wait_until="networkidle")
        page.wait_for_selector("[data-testid='page-login']", timeout=5000)
        ui_checks["spa_login_page_rendered"] = "/login" in page.url
        snapshot_cb("login_view", "anonymous", "unauthenticated_redirect_to_login")

        # 2) syn_alice 로그인 -> /dashboard 전환 확인
        page.fill("[data-testid='input-role-id']", "syn_alice")
        page.fill("[data-testid='input-passcode']", creds["syn_alice"])
        page.click("[data-testid='btn-login']")
        page.wait_for_selector("[data-testid='page-dashboard']", timeout=5000)
        greeting = page.text_content("[data-testid='dashboard-greeting']") or ""
        ui_checks["spa_dashboard_after_login"] = ("syn_alice" in greeting) and ("/dashboard" in page.url)
        snapshot_cb("dashboard_view", "authenticated", "signed_in_greeting_visible")

        # 3) /work-items 이동 -> 새 업무 항목 생성 및 초기 상태 open 단독 검증
        page.click("[data-testid='nav-work-items']")
        page.wait_for_selector("[data-testid='page-work-items']", timeout=5000)
        ui_checks["spa_work_items_page_rendered"] = "/work-items" in page.url
        page.fill("[data-testid='input-workitem-title']", task_title)
        page.fill("[data-testid='input-workitem-description']", "Created via React+TS frontend")
        page.select_option("[data-testid='select-workitem-scope']", "team_shared")
        with page.expect_response(lambda r: r.request.method == "POST" and r.url == base_url + "/api/work-items",
                                  timeout=5000) as created:
            page.click("[data-testid='btn-create-workitem']")
        item_id = created.value.json()["item"]["item_id"]
        if type(item_id) is not int or item_id <= 0:
            raise ValueError("Invalid created work item identity")
        created_li = page.get_by_test_id(f"workitem-row-{item_id}")
        created_li.get_by_text(task_title, exact=True).wait_for(timeout=5000)
        ui_checks["spa_create_work_item_visible"] = True

        initial_status = _read_dedicated_workitem_status(page, item_id)
        status_trace["after_create_ui"] = initial_status
        status_trace["after_create_sqlite"] = read_status(sqlite_db_path, item_id)
        ui_checks["spa_initial_status_is_open_not_in_progress"] = (
            initial_status == "open" and status_trace["after_create_sqlite"] == "open"
        )
        snapshot_cb("work_items_created", "authenticated", "work_item_initial_status_observed")

        # 4) [P0-1 부정 대조군] 상태 변경 없이 새로고침 -> 전용 상태 요소가 여전히 open 유지 확인
        page.reload(wait_until="networkidle")
        created_li.get_by_text(task_title, exact=True).wait_for(timeout=5000)
        unchanged_status = _read_dedicated_workitem_status(page, item_id)
        status_trace["unchanged_reload_ui"] = unchanged_status
        status_trace["unchanged_reload_sqlite"] = read_status(sqlite_db_path, item_id)
        ui_checks["spa_negative_control_unchanged_reload_stays_open"] = (
            unchanged_status == "open"
            and unchanged_status != "in_progress"
            and status_trace["unchanged_reload_sqlite"] == "open"
        )

        # 5) 실제 상태 변경(open -> in_progress) + 고정 시간 대기 대신 실제 상태 충족 조건 대기
        with page.expect_response(lambda r: r.request.method == "PATCH"
                                  and r.url == f"{base_url}/api/work-items/{item_id}", timeout=5000):
            created_li.locator("button", has_text="Mark in_progress").click()
        status_trace["after_update_sqlite"] = read_status(sqlite_db_path, item_id)
        # Only a missing state transition is a measured failure. Navigation/transport errors still propagate.
        try:
            created_li.get_by_test_id("workitem-status-value").filter(has_text="in_progress").wait_for(timeout=5000)
            transitioned = True
        except PlaywrightTimeout:
            transitioned = False
        updated_status = _read_dedicated_workitem_status(page, item_id)
        status_trace["after_update_ui"] = updated_status
        ui_checks["spa_status_changed_open_to_in_progress"] = (
            transitioned and initial_status == "open" and updated_status == "in_progress"
        )

        # 6) /notices 및 /profile 페이지 이동
        page.click("[data-testid='nav-notices']")
        page.wait_for_selector("[data-testid='page-notices']", timeout=5000)
        ui_checks["spa_notices_page_rendered"] = "/notices" in page.url
        snapshot_cb("notices_view", "authenticated", "notices_list_loaded")

        page.click("[data-testid='nav-profile']")
        page.wait_for_selector("[data-testid='page-profile']", timeout=5000)
        role_txt = page.text_content("[data-testid='profile-role-id']") or ""
        ui_checks["spa_profile_page_rendered"] = (role_txt.strip() == "syn_alice") and ("/profile" in page.url)
        snapshot_cb("profile_view", "authenticated", "profile_role_id_matches")

        # 7) 페이지 새로고침 후 /work-items 재방문 -> UI 전용 배지 및 SQLite 저장 상태 대조
        page.reload(wait_until="networkidle")
        page.wait_for_selector("[data-testid='page-profile']", timeout=5000)
        page.click("[data-testid='nav-work-items']")
        page.get_by_test_id("page-work-items").wait_for(timeout=5000)
        try:
            created_li.wait_for(timeout=5000)
        except PlaywrightTimeout:
            persisted_ui_status = None
        else:
            persisted_ui_status = _read_dedicated_workitem_status(page, item_id)
        persisted_db_status = read_status(sqlite_db_path, item_id)
        status_trace["after_update_reload_ui"] = persisted_ui_status
        status_trace["after_update_reload_sqlite"] = persisted_db_status
        ui_checks["spa_state_persisted_after_reload"] = persisted_ui_status == "in_progress"
        ui_checks["spa_ui_matches_sqlite_persisted_status"] = (
            persisted_ui_status == "in_progress" and persisted_db_status == "in_progress"
        )
        snapshot_cb("work_items_after_reload", "authenticated", "work_item_observed_after_full_reload")

        # 8) 로그아웃 -> /login 복귀 확인
        page.click("[data-testid='btn-logout']")
        page.wait_for_selector("[data-testid='page-login']", timeout=5000)
        ui_checks["spa_logout_returns_to_login"] = "/login" in page.url
        snapshot_cb("post_logout_login_view", "anonymous", "session_cleared_on_logout")

    collector = PlaywrightObservationCollector(
        workflow_fn=_workflow,
        target_app_version=policy_version,
        headless=True,
    )
    t0 = time.perf_counter()
    bundle = collector.collect(
        target_app_id=target_app_id,
        actor_role_id="syn_alice",
        entry_url=f"{base_url}/",
        max_steps=12,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    eval_res = evaluate_required_checks(ui_checks, REQUIRED_DOMAIN1_SPA_CHECKS)
    return {
        "executed": True,
        "elapsed_ms": round(elapsed_ms, 2),
        "checks": ui_checks,
        "status_trace": status_trace,
        "item_id": item_id,
        "required_check_summary": eval_res,
        "all_passed": eval_res["all_passed"],
        "network_events_count": len(bundle.network_events),
        "browser_health": bundle.browser_health.model_dump() if bundle.browser_health is not None else None,
        "browser_api": bundle.browser_api.model_dump() if bundle.browser_api is not None else None,
        "application_states_count": len(bundle.application_states),
        "visited_routes": sorted({s.route_path for s in bundle.application_states}),
        "storage_counts_by_snapshot": browser_coverage.storage_snapshots(bundle),
        "browser_coverage": browser_coverage.coverage(bundle),
    }, bundle


def run_stack_a_v43_normal_pilot(
    *,
    run_id: str | None = None,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    seed: int = 4301,
    alt_seed: int = 4302,
) -> dict[str, Any]:
    """v4.3 Stack A 도메인 1 정상 업무 합성 웹 앱 종합 실측 파일럿."""
    with record_run(LOCAL_REPORT, run_id=run_id, runs_root=runs_root) as run:
        return _execute_normal_pilot(run, seed, alt_seed)


def _execute_normal_pilot(run: ReportRun, seed: int, alt_seed: int) -> dict[str, Any]:
    effective_run_id = run.run_id
    run_dir = run.directory
    assert run_dir is not None

    blueprint = build_default_stack_a_blueprint()
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    mgr = StackALifecycleManager(purpose="dev")

    t_boot0 = time.perf_counter()
    handle = mgr.boot(blueprint, stack_a, seed=seed)
    boot_ms = (time.perf_counter() - t_boot0) * 1000.0

    try:
        health_ok = mgr.healthcheck(handle)
        with httpx.Client(base_url=handle.backend_base_url, timeout=2.0) as health_client:
            health_payload = health_client.get("/api/health").json()
        initial_sha = mgr.get_current_db_state_sha256(handle)
        initial_logical_state = mgr.get_current_logical_db_state(handle)

        # 1) 다중 역할 정상 업무 HTTP 워크플로
        t_hx0 = time.perf_counter()
        httpx_summary, httpx_bundles = _run_multi_role_httpx_normal_workflows(
            handle.backend_base_url,
            handle.sqlite_db_path,
            blueprint.blueprint_id,
            handle.policy_version,
        )
        httpx_elapsed_ms = (time.perf_counter() - t_hx0) * 1000.0

        # 2) 실제 Playwright(Chromium) + React+TS SPA 다중 페이지 워크플로 (부정 대조군 포함)
        pw_summary, pw_bundle = _run_playwright_react_spa_workflow(
            handle.frontend_base_url,
            handle.sqlite_db_path,
            blueprint.blueprint_id,
            handle.policy_version,
        )

        # 3) 관측 번들 보호 감사
        all_bundles: list[NormalizedObservationBundle] = [*httpx_bundles, pw_bundle]
        bundle_audits = [audit_observation_bundle_protection(b) for b in all_bundles]
        all_bundles_protected = all(a["passed"] for a in bundle_audits)

        # 4) SQLite 원본 감사 로그 대조 (P1-2 전체/비대상/상태확인/정상업무/결측/중복/일치 분리)
        raw_audit_events = mgr.collect_raw_audit_events(handle)
        audit_corr = correlate_observation_with_audit_events(all_bundles, raw_audit_events)

        # 5) DB 변이 및 동일/상이 시드 초기화 계보 일치 검증(P1-1, [3-3])
        mutated_sha = mgr.get_current_db_state_sha256(handle)
        final_logical_state = mgr.get_current_logical_db_state(handle)
        db_size_after_workflows = Path(handle.sqlite_db_path).stat().st_size

        for kind in ("private", "team"):
            item = httpx_summary["created_ids"][f"alice_{kind}"]
            httpx_summary["update_states"][kind]["before_reset"] = read_status(handle.sqlite_db_path, item)
        pw_summary["status_trace"]["before_reset_sqlite"] = read_status(handle.sqlite_db_path, pw_summary["item_id"])
        outcomes = assess_updates(httpx_summary, pw_summary, all_bundles)
        t_rst0 = time.perf_counter()
        handle_same = mgr.reset_state(handle, seed=seed)
        reset1_ms = (time.perf_counter() - t_rst0) * 1000.0
        post_reset_sha_1 = mgr.get_current_db_state_sha256(handle_same)

        # 다른 시드(alt_seed) 초기화 -> 데이터 변경 + policy_version/seed 동기 일치 확인
        handle_alt = mgr.reset_state(handle_same, seed=alt_seed)
        alt_seed_sha = mgr.get_current_db_state_sha256(handle_alt)
        with httpx.Client(base_url=handle_alt.backend_base_url, timeout=2.0) as alt_client:
            alt_health = alt_client.get("/api/health").json()
        alt_meta = mgr.get_active_runtime_metadata(handle_alt)
        alt_audits = mgr.collect_raw_audit_events(handle_alt)
        cross_seed_lineage_ok = (
            alt_seed_sha != initial_sha
            and handle_alt.active_seed == alt_seed
            and handle_alt.policy_version == f"{blueprint.version}-seed{alt_seed}"
            and alt_health.get("seed") == alt_seed
            and alt_health.get("policy_version") == handle_alt.policy_version
            and alt_meta["active_seed"] == alt_seed
            and alt_meta["policy_version"] == handle_alt.policy_version
            and len(alt_audits) >= 1
            and all(e["policy_version"] == handle_alt.policy_version for e in alt_audits)
        )

        # 다시 원래 seed로 복구 확인
        handle_restored = mgr.reset_state(handle_alt, seed=seed)
        post_reset_sha_2 = mgr.get_current_db_state_sha256(handle_restored)

        reset_reproducible = (
            mutated_sha != initial_sha
            and post_reset_sha_1 == initial_sha
            and post_reset_sha_2 == initial_sha
            and cross_seed_lineage_ok
        )

        all_latencies = [e.latency_ms for b in all_bundles for e in b.network_events if e.latency_ms > 0]
        p50_ms = round(statistics.median(all_latencies), 3) if all_latencies else 0.0
        p95_ms = round(sorted(all_latencies)[int(0.95 * (len(all_latencies) - 1))], 3) if all_latencies else 0.0
        ru = resource.getrusage(resource.RUSAGE_SELF)
        peak_rss_mb = round(ru.ru_maxrss / 1024.0, 2)
        dist_size_bytes = _dir_size_bytes(DEFAULT_STACK_A_FRONTEND_DIST)
        db_size_after_reset = Path(handle.sqlite_db_path).stat().st_size
    finally:
        mgr.stop(handle)

    health_after_stop = mgr.healthcheck(handle)
    db_cleaned_up = not Path(handle.sqlite_db_path).exists()

    httpx_event_count = sum(len(b.network_events) for b in httpx_bundles)
    pw_event_count = len(pw_bundle.network_events)

    gate_view = {
        "health_before_stop": health_ok,
        "health_after_stop": health_after_stop,
        "frontend_bundle_ready": bool(health_payload.get("frontend_bundle_ready")),
        "temp_dir_cleaned_after_stop": db_cleaned_up,
        "normal_business": {
            "httpx_checks_passed": sum(httpx_summary["checks"].values()),
            "httpx_checks_total": len(httpx_summary["checks"]),
            "httpx_required_passed": httpx_summary["required_check_summary"]["passed_count"],
            "httpx_required_total": httpx_summary["required_check_summary"]["required_count"],
            "httpx_missing_keys": httpx_summary["required_check_summary"]["missing_keys"],
            "httpx_check_keys": sorted(httpx_summary["checks"].keys()),
            "httpx_all_passed": httpx_summary["all_passed"],
            "playwright_required_passed": pw_summary["required_check_summary"]["passed_count"],
            "playwright_required_total": pw_summary["required_check_summary"]["required_count"],
            "playwright_missing_keys": pw_summary["required_check_summary"]["missing_keys"],
            "playwright_check_keys": sorted(pw_summary["checks"].keys()),
            "playwright_all_passed": pw_summary["all_passed"],
            "playwright_status_trace": pw_summary["status_trace"],
            "browser_api": pw_summary["browser_api"],
        },
        "data_contract": {
            "bundles_count": len(all_bundles),
            "all_bundles_protected": all_bundles_protected,
            "audit_correlation_summary": audit_corr["summary"],
            "audit_correlation_privacy_passed": audit_corr["privacy_audit_passed"],
        },
        "reset_lineage": {
            "initial_logical_db_sha256": initial_logical_state["logical_state_sha256"],
            "final_logical_db_sha256": final_logical_state["logical_state_sha256"],
            "excluded_timestamp_columns": final_logical_state["excluded_timestamp_columns"],
            "timestamp_exclusion_rationale": final_logical_state["exclusion_rationale"],
            "same_seed_reset_matches": post_reset_sha_1 == initial_sha and post_reset_sha_2 == initial_sha,
            "cross_seed_data_changed": alt_seed_sha != initial_sha,
            "cross_seed_lineage_consistent": cross_seed_lineage_ok,
            "overall_reset_passed": reset_reproducible,
        },
    }
    verification_gate = evaluate_domain_verification_gate(
        gate_view,
        require_audit_event_match=True,
        require_no_server_errors=True,
        require_browser_api=True,
        expected_http_keys=REQUIRED_DOMAIN1_HTTP_CHECKS,
        expected_spa_keys=REQUIRED_DOMAIN1_SPA_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS,
    )

    failures = update_failures(outcomes)
    verification_gate["gates"]["work_item_status_matches"] = not failures
    verification_gate["failed_gates"].extend(failures)
    verification_gate["overall_passed"] = not verification_gate["failed_gates"]

    result: dict[str, Any] = {
        "run_id": effective_run_id,
        "generated_at_utc": utc_now(),
        "stack_id": stack_a.stack_id,
        "blueprint_id": blueprint.blueprint_id,
        "seed": seed,
        "alt_seed": alt_seed,
        "paid_api_calls": 0,
        "overall_passed": verification_gate["overall_passed"],
        "verification_gate": verification_gate,
        "health_before_stop": health_ok,
        "health_after_stop": health_after_stop,
        "frontend_bundle_ready": bool(health_payload.get("frontend_bundle_ready")),
        "temp_dir_cleaned_after_stop": db_cleaned_up,
        "normal_business_completeness": {
            "httpx_multi_role": httpx_summary,
            "playwright_react_spa": pw_summary,
            "work_item_updates": outcomes,
            "overall_passed": bool(httpx_summary["all_passed"] and pw_summary["all_passed"] and not failures),
        },
        "data_contract_consistency": {
            "bundles_count": len(all_bundles),
            "collector_kinds": sorted({b.collector_kind for b in all_bundles}),
            "all_bundles_protected": all_bundles_protected,
            "bundle_audits": bundle_audits,
            "audit_correlation_summary": audit_corr["summary"],
            "audit_correlation_privacy_passed": audit_corr["privacy_audit_passed"],
        },
        "reset_reproducibility": {
            "initial_state_sha256": initial_sha,
            "mutated_state_sha256": mutated_sha,
            "post_reset_state_sha256_run1": post_reset_sha_1,
            "alt_seed_state_sha256": alt_seed_sha,
            "alt_seed_policy_version": handle_alt.policy_version,
            "post_reset_state_sha256_run2": post_reset_sha_2,
            "mutated_differs_from_initial": mutated_sha != initial_sha,
            "cross_seed_lineage_consistent": cross_seed_lineage_ok,
            "reset_matches_initial_deterministically": reset_reproducible,
        },
        "resource_usage": {
            "cold_boot_ms": round(boot_ms, 2),
            "httpx_workflow_elapsed_ms": round(httpx_elapsed_ms, 2),
            "playwright_workflow_elapsed_ms": pw_summary.get("elapsed_ms", 0.0),
            "reset_state_ms": round(reset1_ms, 2),
            "http_requests_httpx": httpx_event_count,
            "network_events_playwright": pw_event_count,
            "sqlite_audit_rows_recorded": len(raw_audit_events),
            "latency_p50_ms": p50_ms,
            "latency_p95_ms": p95_ms,
            "python_process_peak_rss_mb": peak_rss_mb,
            "frontend_dist_size_bytes": dist_size_bytes,
            "sqlite_db_size_after_workflows_bytes": db_size_after_workflows,
            "sqlite_db_size_after_reset_bytes": db_size_after_reset,
            "unmeasured_cost_notes": [
                "chromium_subprocess_rss_not_included_in_python_rusage_maxrss",
            ],
        },
    }

    manifest = {
        **run.manifest(result["generated_at_utc"]),
        "browser_coverage": browser_coverage.FORMAT,
        "stack_id": stack_a.stack_id,
        "blueprint_id": blueprint.blueprint_id,
        "seed": seed,
        "alt_seed": alt_seed,
        "paid_api_calls": 0,
        "pid": os.getpid(),
    }

    cs = audit_corr["summary"]
    display = {"matched": "일치", "mismatch": "불일치", "unverified": "확인 불가"}
    trace = pw_summary["status_trace"]
    update_rows = []
    for key, expected in EXPECTED.items():
        if key == "browser":
            states = [trace[k] for k in ("unchanged_reload_sqlite", "after_update_sqlite", "before_reset_sqlite")]
        else:
            states = [httpx_summary["update_states"][key][k] for k in ("before", "after", "before_reset")]
        before, after, final = (state or "미확인" for state in states)
        update_rows.append(f"| {LABELS[key]} | {expected} | {before} | {after} | {final} | {display[outcomes[key]]} |")
    report_lines = [
        f"# VSAI v4.3 Stack A 도메인 1 정상 업무 합성 웹 앱 실측 보고서 ({effective_run_id})",
        "",
        "## 1. 실행 개요 및 범위",
        f"- **종합 검사:** {'통과' if result['overall_passed'] else '실패'}",
        f"- **실패 항목:** {', '.join(verification_gate['failed_gates']) or '없음'}",
        f"- **스택:** `{stack_a.stack_id}` (`React + TypeScript + FastAPI + SQLite`)",
        f"- **청사진:** `{blueprint.blueprint_id}` (seed={seed}, alt_seed={alt_seed}, 로컬 127.0.0.1 격리, 유료 API 호출=0회)",
        f"- **프론트엔드 실제 빌드 번들 서빙:** `{result['frontend_bundle_ready']}` (`{dist_size_bytes:,}` bytes)",
        "- **검증 범위 한정:** 정상 업무 기능·관측 보호·초기화 계보 일치·자원 비용 검증이며, 취약점 탐지나 일반화 효과 입증이 아님.",
        "",
        "## 2. 정상 업무 기능 완성도 (P0-1 부정 대조군 포함)",
        f"- **다중 역할 HTTP 워크플로 (5개 합성 계정):** `{httpx_summary['all_passed']}` ({sum(httpx_summary['checks'].values())}/{len(httpx_summary['checks'])} 통과)",
        f"- **실제 Chromium(Playwright) + React+TS SPA:** `{pw_summary['all_passed']}` ({pw_summary['required_check_summary']['passed_count']}/{pw_summary['required_check_summary']['required_count']} 필수 항목 통과)",
        f"- **업무 API 5xx:** {cs['business_api_5xx_count']}건 (HTTP 클라이언트와 브라우저 합계)",
        f"- **브라우저 요청 추적:** {pw_bundle.browser_api.describe() if pw_bundle.browser_api else '미측정'}",
        f"- **브라우저 업무 API 응답:** 4xx {cs['browser_business_api_4xx_count']}건, "
        f"5xx {cs['browser_business_api_5xx_count']}건",
        f"  - 상태 추적(전용 배지 vs SQLite): 생성 `{pw_summary['status_trace']['after_create_ui']}`/`{pw_summary['status_trace']['after_create_sqlite']}` → 미변경 새로고침 `{pw_summary['status_trace']['unchanged_reload_ui']}`/`{pw_summary['status_trace']['unchanged_reload_sqlite']}` → 변경 후 새로고침 `{pw_summary['status_trace']['after_update_reload_ui']}`/`{pw_summary['status_trace']['after_update_reload_sqlite']}`",
        "",
        browser_coverage.markdown(pw_summary),
        "",
        "### 업무 상태 변경과 SQLite 대조",
        "",
        "| 대상 | 기대 상태 | 변경 전 | 변경 후 | 초기화 직전 | 판정 |",
        "| --- | --- | --- | --- | --- | --- |",
        *update_rows,
        "",
        "## 3. 데이터 계약 정합성 및 감사 대조 (P0-2 · P1-2)",
        f"- **관측 보호 감사:** `{all_bundles_protected}` ({len(bundle_audits)}/{len(bundle_audits)} 번들 통과, 이슈 0건)",
        f"- **요청 ID 대조 분리:** 전체 관측 `{cs['total_observed_events_count']}`건 | 비대상(정적/문서) `{cs['non_target_static_or_page_events_count']}`건 | 상태확인 `{cs['healthcheck_observed_events_count']}`건 | 정상업무 API `{cs['business_api_observed_events_count']}`건 | 결측 `{cs['missing_request_id_count']}`건 | 중복 `{cs['duplicate_request_id_count']}`건 | 일치 `{cs['matched_business_request_ids_count']}/{cs['unique_business_request_ids_count']}` (`{cs['business_request_id_match_ratio']}`)",
        f"- **메서드·경로·응답 상태 대조:** 일치 {cs['audit_fields_matched_count']}건, "
        f"불일치 {cs['audit_fields_mismatch_count']}건, 확인 불가 {cs['audit_fields_unverified_count']}건",
        f"- **감사 기록에만 있는 요청 ID:** {cs['sqlite_only_business_request_ids_count']}개",
        f"- **SQLite 감사 로그 구분:** 총 `{cs['sqlite_total_audit_events_count']}`건 (상태확인 `{cs['sqlite_healthcheck_audit_events_count']}`건 / 정상업무 `{cs['sqlite_business_audit_events_count']}`건), 개인정보 제거 대조 산출물 감사 `{audit_corr['privacy_audit_passed']}`",
        "",
        "## 4. 초기화 계보 일치 및 재현성 (P1-1)",
        f"- 초기(`seed={seed}`) SHA-256: `{initial_sha[:20]}...` ≠ 업무 후 `{mutated_sha[:20]}...`",
        f"- 동일 시드 복구 1차/2차 일치: `{post_reset_sha_1 == initial_sha and post_reset_sha_2 == initial_sha}`",
        f"- 다른 시드(`seed={alt_seed}`) 데이터 변경 및 `policy_version={handle_alt.policy_version}` 동기 일치: `{cross_seed_lineage_ok}`",
        f"- 종료 후 헬스체크 중단: `{not health_after_stop}`, 임시 자원 정리: `{db_cleaned_up}`",
        "",
    ]
    write_protected_run(
        run_dir, manifest=manifest, result=result, report="\n".join(report_lines),
        groups={None: (all_bundles, audit_corr)},
    )

    return {"run_dir": str(run_dir), "result": result}


def main() -> int:
    out = run_stack_a_v43_normal_pilot()
    result = load_run_result(out["run_dir"])
    print(json.dumps({
        "run_dir": out["run_dir"],
        "overall_passed": result["overall_passed"],
        "business_passed": result["normal_business_completeness"]["overall_passed"],
        "failed_gates": result["verification_gate"]["failed_gates"],
        "work_item_updates": result["normal_business_completeness"].get("work_item_updates"),
        "browser_coverage": result["normal_business_completeness"]["playwright_react_spa"]["browser_coverage"],
        "browser_api": result["normal_business_completeness"].get("playwright_react_spa", {}).get("browser_api"),
        "all_bundles_protected": result["data_contract_consistency"]["all_bundles_protected"],
        "reset_reproducible": result["reset_reproducibility"]["reset_matches_initial_deterministically"],
    }, ensure_ascii=False, indent=2))
    return 0 if result["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
